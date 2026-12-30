//! PKCS#12 safe contents shared by alias lookup and authenticated updates.

use cms::{content_info::ContentInfo, encrypted_data::EncryptedData};
use const_oid::{db::rfc5912, ObjectIdentifier};
use der::asn1::{Any, BmpString, ContextSpecific, OctetString};
use der::{Decode, Encode, Tag};
use hmac::{Hmac, Mac};
use pkcs12::{cert_type::CertBag, mac_data::MacData, pfx::Pfx, safe_bag::SafeBag};
use x509_cert::Certificate;
use zeroize::Zeroizing;

use crate::{IssuingKey, SignError, SigningKey};

pub(crate) const ID_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ID_ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6");
pub(crate) const FRIENDLY_NAME: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.20");
pub(crate) const LOCAL_KEY_ID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.21");

fn parse_error(error: impl std::fmt::Display) -> SignError {
    SignError::KeystoreParseError(format!("PKCS#12: {error}"))
}

fn verify_mac(mac: &MacData, password: &str, data: &[u8]) -> Result<(), SignError> {
    if mac.iterations <= 0 {
        return Err(parse_error("invalid MAC iteration count"));
    }
    macro_rules! verify {
        ($digest:ty) => {{
            let key = Zeroizing::new(
                pkcs12::kdf::derive_key_utf8::<$digest>(
                    password,
                    mac.mac_salt.as_bytes(),
                    pkcs12::kdf::Pkcs12KeyType::Mac,
                    mac.iterations,
                    <$digest as sha2::Digest>::output_size(),
                )
                .map_err(parse_error)?,
            );
            let mut hmac = Hmac::<$digest>::new_from_slice(&key).map_err(parse_error)?;
            hmac.update(data);
            hmac.verify_slice(mac.mac.digest.as_bytes())
                .map_err(|_| parse_error("incorrect store password or invalid MAC"))
        }};
    }
    match mac.mac.algorithm.oid {
        rfc5912::ID_SHA_1 => verify!(sha1::Sha1),
        rfc5912::ID_SHA_256 => verify!(sha2::Sha256),
        rfc5912::ID_SHA_384 => verify!(sha2::Sha384),
        rfc5912::ID_SHA_512 => verify!(sha2::Sha512),
        oid => Err(parse_error(format!("unsupported MAC algorithm {oid}"))),
    }
}

struct Bag {
    raw: SafeBag,
    alias: Option<String>,
    id: Option<Vec<u8>>,
}

impl Bag {
    fn parse(raw: SafeBag) -> Result<Self, SignError> {
        let attribute = |oid| {
            raw.bag_attributes
                .as_ref()?
                .iter()
                .find(|a| a.oid == oid)?
                .values
                .get(0)
        };
        let alias = attribute(FRIENDLY_NAME)
            .map(|v| v.decode_as::<BmpString>().map(|s| s.to_string()))
            .transpose()
            .map_err(parse_error)?;
        let id = attribute(LOCAL_KEY_ID)
            .map(|v| v.decode_as::<OctetString>().map(|s| s.into_bytes()))
            .transpose()
            .map_err(parse_error)?;
        Ok(Self { raw, alias, id })
    }

    fn is_key(&self) -> bool {
        matches!(
            self.raw.bag_id,
            pkcs12::PKCS_12_KEY_BAG_OID | pkcs12::PKCS_12_PKCS8_KEY_BAG_OID
        )
    }

    fn named(&self, alias: &str) -> bool {
        self.alias
            .as_ref()
            .is_some_and(|name| name.to_lowercase() == alias.to_lowercase())
    }

    fn certificate(&self) -> Result<Vec<u8>, SignError> {
        let bag = ContextSpecific::<CertBag>::from_der(&self.raw.bag_value).map_err(parse_error)?;
        Ok(bag.value.cert_value.into_bytes())
    }
}

struct Safe {
    original: ContentInfo,
    bags: Vec<Bag>,
}

pub(crate) struct Pkcs12Store(Vec<Safe>);

impl Pkcs12Store {
    // A key password is supplied only for read-only access to legacy safes.
    // An update always authenticates the archive using the store password.
    pub(crate) fn parse(
        bytes: &[u8],
        password: &str,
        key_password: Option<&str>,
    ) -> Result<Self, SignError> {
        let pfx = Pfx::from_der(bytes).map_err(parse_error)?;
        if pfx.auth_safe.content_type != ID_DATA {
            return Err(parse_error("unsupported AuthenticatedSafe type"));
        }
        let data = pfx
            .auth_safe
            .content
            .decode_as::<OctetString>()
            .map_err(parse_error)?;
        match pfx.mac_data {
            Some(mac) => verify_mac(&mac, password, data.as_bytes())?,
            None if key_password.is_none() => {
                return Err(parse_error("cannot update a store without a MAC"))
            }
            None => {}
        }
        let infos = Vec::<ContentInfo>::from_der(data.as_bytes()).map_err(parse_error)?;
        let mut safes = Vec::new();
        let mut key_index = 0;
        for original in infos {
            let contents = match original.content_type {
                ID_DATA => original
                    .content
                    .decode_as::<OctetString>()
                    .map_err(parse_error)?
                    .into_bytes(),
                ID_ENCRYPTED_DATA => {
                    let encrypted = original
                        .content
                        .decode_as::<EncryptedData>()
                        .map_err(parse_error)?
                        .enc_content_info;
                    let algorithm = encrypted.content_enc_alg.to_der().map_err(parse_error)?;
                    let params = encrypted
                        .content_enc_alg
                        .parameters
                        .ok_or_else(|| parse_error("missing PBE parameters"))?
                        .to_der()
                        .map_err(parse_error)?;
                    let ciphertext = encrypted
                        .encrypted_content
                        .ok_or_else(|| parse_error("missing encrypted content"))?;
                    let decrypt = |pwd: &str| {
                        Self::decrypt_pkcs12_encryption(
                            &algorithm,
                            &params,
                            pwd,
                            ciphertext.as_bytes(),
                        )
                    };
                    decrypt(password)
                        .or_else(|err| match key_password {
                            Some(pwd) if pwd != password => decrypt(pwd),
                            _ => Err(err),
                        })
                        .map_err(parse_error)?
                }
                _ => return Err(parse_error("unsupported safe content type")),
            };
            let mut bags = Vec::new();
            for raw in Vec::<SafeBag>::from_der(&contents).map_err(parse_error)? {
                if raw.bag_id == pkcs12::PKCS_12_SAFE_CONTENTS_BAG_OID && key_password.is_none() {
                    return Err(parse_error("cannot update nested SafeContents"));
                }
                let mut bag = Bag::parse(raw)?;
                if bag.is_key() {
                    key_index += 1;
                    bag.alias.get_or_insert_with(|| key_index.to_string());
                }
                bags.push(bag);
            }
            safes.push(Safe { original, bags });
        }
        Ok(Self(safes))
    }

    fn bags(&self) -> impl Iterator<Item = &Bag> {
        self.0.iter().flat_map(|safe| &safe.bags)
    }

    pub(crate) fn signing_key(&self, alias: &str, password: &str) -> Result<SigningKey, SignError> {
        let mut keys = self.bags().filter(|b| b.is_key() && b.named(alias));
        let Some(key) = keys.next() else {
            let available = self
                .bags()
                .filter(|b| b.is_key())
                .filter_map(|b| b.alias.clone())
                .collect();
            return Err(SignError::KeyAliasNotFound {
                alias: alias.to_owned(),
                available,
            });
        };
        if keys.next().is_some() {
            return Err(parse_error("ambiguous private key alias"));
        }
        let private_key_der = if key.raw.bag_id == pkcs12::PKCS_12_PKCS8_KEY_BAG_OID {
            Self::decrypt_shrouded_key(&key.raw.bag_value, password)?
        } else {
            Any::from_der(&key.raw.bag_value)
                .map_err(parse_error)?
                .value()
                .to_vec()
        };
        let mut result = SigningKey {
            private_key_der,
            cert_chain: Vec::new(),
        };
        let public_key = IssuingKey::from_pkcs8_der(&result.private_key_der)?.public_key_der()?;
        // JDK safes can contain shared, untagged CA certificates. Match the
        // leaf by public key, preferring localKeyId, then walk its issuers.
        let mut certs = Vec::new();
        for bag in self
            .bags()
            .filter(|b| b.raw.bag_id == pkcs12::PKCS_12_CERT_BAG_OID)
        {
            let der = bag.certificate()?;
            let cert = Certificate::from_der(&der).map_err(parse_error)?;
            let matches = cert
                .tbs_certificate
                .subject_public_key_info
                .to_der()
                .map_err(parse_error)?
                == public_key;
            let priority = (key.id.is_some() && key.id == bag.id, bag.named(alias));
            certs.push((der, cert, matches, priority));
        }
        let mut index = certs
            .iter()
            .enumerate()
            .filter(|(_, c)| c.2)
            .max_by_key(|(_, c)| c.3)
            .map(|(index, _)| index)
            .ok_or(SignError::NoCertificate)?;
        loop {
            let (der, cert, ..) = &certs[index];
            result.cert_chain.push(der.clone());
            let issuer = &cert.tbs_certificate.issuer;
            if issuer == &cert.tbs_certificate.subject {
                break;
            }
            let Some(parent) = certs.iter().position(|(der, candidate, ..)| {
                candidate.tbs_certificate.subject == *issuer
                    && !result.cert_chain.contains(der)
                    && SigningKey::verify_certificate_signature(cert, candidate).is_ok()
            }) else {
                break;
            };
            index = parent;
        }
        Ok(result)
    }

    pub(crate) fn retain_other_entries(
        self,
        alias: &str,
        password: &str,
        force: bool,
    ) -> Result<Vec<ContentInfo>, SignError> {
        if !self.bags().any(|b| b.named(alias)) {
            return Ok(self.0.into_iter().map(|s| s.original).collect());
        }
        if !force {
            return Err(SignError::KeyAliasExists {
                alias: alias.to_owned(),
                path: "PKCS#12 store".into(),
            });
        }
        let mut keys = self.bags().filter(|b| b.is_key() && b.named(alias));
        let target = keys
            .next()
            .ok_or_else(|| parse_error("alias is not a private key entry"))?;
        let id = target.id.clone();
        if keys.next().is_some()
            || self
                .bags()
                .any(|b| b.is_key() && !b.named(alias) && id.is_some() && b.id == id)
        {
            return Err(parse_error("ambiguous private key alias or localKeyId"));
        }
        drop(keys);
        let belongs_to_target = |bag: &Bag| {
            bag.raw.bag_id == pkcs12::PKCS_12_CERT_BAG_OID
                && (id.is_some() && bag.id == id
                    || id.is_none() && bag.id.is_none() && bag.named(alias))
        };
        let shared = self.shared_issuers(belongs_to_target)?;
        let mut infos = Vec::new();
        for mut safe in self.0 {
            let mut changed = false;
            safe.bags.retain_mut(|bag| {
                if bag.is_key() && bag.named(alias) {
                    changed = true;
                    return false;
                }
                if belongs_to_target(bag) {
                    changed = true;
                    if !shared.contains(&bag.raw.bag_value) {
                        return false;
                    }
                    // Keep the issuer as a chain certificate without binding
                    // it to the replacement private key.
                    bag.raw.bag_attributes = None;
                }
                true
            });
            if !changed {
                infos.push(safe.original);
            } else if !safe.bags.is_empty() {
                // SafeBag decodes the explicit [0] wrapper but adds it on
                // encode. Strip exactly that wrapper, keeping ciphertext intact.
                let mut bags = Vec::new();
                for bag in safe.bags {
                    let mut raw = bag.raw;
                    raw.bag_value = Any::from_der(&raw.bag_value)
                        .map_err(parse_error)?
                        .value()
                        .to_vec();
                    bags.push(raw);
                }
                let der = bags.to_der().map_err(parse_error)?;
                safe.original.content = if safe.original.content_type == ID_ENCRYPTED_DATA {
                    let mut encrypted = safe
                        .original
                        .content
                        .decode_as::<EncryptedData>()
                        .map_err(parse_error)?;
                    crate::keystore_write::encrypt_pbes2(
                        &der,
                        password,
                        |algorithm, ciphertext| {
                            encrypted.enc_content_info.content_enc_alg =
                                spki::AlgorithmIdentifierOwned::from_der(&algorithm.to_der()?)?;
                            encrypted.enc_content_info.encrypted_content =
                                Some(OctetString::new(ciphertext)?);
                            Any::encode_from(&encrypted)
                        },
                    )?
                } else {
                    Any::new(Tag::OctetString, der).map_err(parse_error)?
                };
                infos.push(safe.original);
            }
        }
        Ok(infos)
    }

    /// An issuer can be stored only once, as the leaf of a CA key entry.
    /// Preserve that certificate and its ancestors when another chain uses it.
    fn shared_issuers(&self, removing: impl Fn(&Bag) -> bool) -> Result<Vec<Vec<u8>>, SignError> {
        let mut remaining = Vec::new();
        let mut removed = Vec::new();
        for bag in self
            .bags()
            .filter(|b| b.raw.bag_id == pkcs12::PKCS_12_CERT_BAG_OID)
        {
            let cert = Certificate::from_der(&bag.certificate()?).map_err(parse_error)?;
            if removing(bag) {
                removed.push((bag, cert));
            } else {
                remaining.push(cert);
            }
        }
        let mut shared = Vec::new();
        while let Some(index) = removed.iter().position(|(_, issuer)| {
            !remaining.contains(issuer)
                && remaining.iter().any(|cert| {
                    cert.tbs_certificate.issuer == issuer.tbs_certificate.subject
                        && SigningKey::verify_certificate_signature(cert, issuer).is_ok()
                })
        }) {
            let (bag, issuer) = removed.swap_remove(index);
            shared.push(bag.raw.bag_value.clone());
            remaining.push(issuer);
        }
        Ok(shared)
    }

    /// Decrypt a PBES2-encrypted blob using the algorithm identified in
    /// `params_der` (DER-encoded `AlgorithmIdentifier` parameters) and the
    /// given password.  Returns the plaintext as a new `Vec<u8>`.
    fn pbes2_decrypt(
        params_der: &[u8],
        password: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        use der::Decode;
        use pkcs5::EncryptionScheme;
        use pkcs8::pkcs5::pbes2;

        let params = pbes2::Parameters::from_der(params_der)
            .map_err(|e| format!("PBES2 params parse: {e}"))?;
        let scheme = EncryptionScheme::from(params);
        let mut ct = ciphertext.to_vec();
        let pt = scheme
            .decrypt_in_place(password, &mut ct)
            .map_err(|e| format!("decrypt_in_place: {e}"))?;
        Ok(pt.to_vec())
    }

    fn decrypt_pkcs12_encryption(
        algorithm_der: &[u8],
        params_der: &[u8],
        password: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, String> {
        if let Ok(plaintext) = Self::pbes2_decrypt(params_der, password, ciphertext) {
            return Ok(plaintext);
        }
        let algorithm = yasna::parse_der(algorithm_der, p12::AlgorithmIdentifier::parse)
            .map_err(|error| format!("legacy PBE algorithm parse: {error:?}"))?;
        let mut bmp_password = Vec::with_capacity(password.len() * 2 + 2);
        for codepoint in password.encode_utf16() {
            bmp_password.extend_from_slice(&codepoint.to_be_bytes());
        }
        bmp_password.extend_from_slice(&[0, 0]);
        algorithm
            .decrypt_pbe(ciphertext, &bmp_password)
            .ok_or_else(|| "legacy PKCS#12 PBE decrypt failed".to_owned())
    }

    fn decrypt_shrouded_key(bag_value: &[u8], key_password: &str) -> Result<Vec<u8>, SignError> {
        use der::asn1::AnyRef;
        use der::Decode;
        use pkcs8::EncryptedPrivateKeyInfo;

        let wrapper = AnyRef::from_der(bag_value).map_err(|error| {
            SignError::KeystoreParseError(format!("shrouded key wrapper: {error}"))
        })?;
        let encrypted_private_key = wrapper.value();

        if let Ok(encrypted) = EncryptedPrivateKeyInfo::from_der(encrypted_private_key) {
            let mut ciphertext = encrypted.encrypted_data.to_vec();
            if let Ok(private_key) = encrypted
                .encryption_algorithm
                .decrypt_in_place(key_password, &mut ciphertext)
            {
                return Ok(private_key.to_vec());
            }
        }

        let encrypted =
            yasna::parse_der(encrypted_private_key, p12::EncryptedPrivateKeyInfo::parse).map_err(
                |error| {
                    SignError::KeystoreParseError(format!("legacy shrouded key parse: {error:?}"))
                },
            )?;
        let mut password = Vec::with_capacity(key_password.len() * 2 + 2);
        for codepoint in key_password.encode_utf16() {
            password.extend_from_slice(&codepoint.to_be_bytes());
        }
        password.extend_from_slice(&[0, 0]);
        encrypted.decrypt(&password).ok_or_else(|| {
            SignError::KeystoreParseError(
                "shrouded key decryption failed for PBES2 and PKCS#12 PBE".to_owned(),
            )
        })
    }
}
