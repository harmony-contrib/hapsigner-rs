use crate::zip::EocdRecord;
use cms::content_info::ContentInfo;
use cms::signed_data::SignedData;
use der::{Decode, Encode};
use serde_json::Value;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::Path;

use crate::{signing_block, SignError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningBlockEntry {
    pub block_type: u32,
    pub offset: usize,
    pub length: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SigningBlockType {
    Signature,
    ProofOfRotation,
    Profile,
    Property,
    Other(u32),
}

impl SigningBlockEntry {
    pub(crate) fn read(&self, input: &mut (impl Read + Seek)) -> Result<Vec<u8>, SignError> {
        input.seek(SeekFrom::Start(self.offset as u64))?;
        let mut bytes = Vec::new();
        input.take(self.length as u64).read_to_end(&mut bytes)?;
        if bytes.len() != self.length {
            return Err(SignError::InvalidZip("truncated signing sub-block"));
        }
        Ok(bytes)
    }

    pub fn kind(&self) -> SigningBlockType {
        match self.block_type {
            signing_block::BLOCK_ID_SIGNATURE_V1 => SigningBlockType::Signature,
            signing_block::BLOCK_ID_PROOF_OF_ROTATION => SigningBlockType::ProofOfRotation,
            signing_block::BLOCK_ID_PROFILE => SigningBlockType::Profile,
            signing_block::BLOCK_ID_PROPERTY => SigningBlockType::Property,
            value => SigningBlockType::Other(value),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningBlockInfo {
    pub start: usize,
    pub size: usize,
    pub version: u32,
    pub blocks: Vec<SigningBlockEntry>,
}

/// Read-only signing-block and provisioning-profile inspector.
pub struct SigningBlockInspector<'a> {
    hap: &'a [u8],
}

impl<'a> SigningBlockInspector<'a> {
    pub fn new(hap: &'a [u8]) -> Self {
        Self { hap }
    }

    pub fn inspect(&self) -> Result<SigningBlockInfo, SignError> {
        Self::inspect_reader(&mut Cursor::new(self.hap)).map(|(info, _)| info)
    }

    /// Read the ZIP tail and signing-block headers without loading the payload.
    pub fn inspect_file(path: &Path) -> Result<SigningBlockInfo, SignError> {
        Self::inspect_reader(&mut fs_err::File::open(path)?).map(|(info, _)| info)
    }

    pub(crate) fn inspect_reader(
        input: &mut (impl Read + Seek),
    ) -> Result<(SigningBlockInfo, EocdRecord), SignError> {
        let eocd = EocdRecord::read(input)?;
        let footer_pos = eocd
            .cd_offset
            .checked_sub(32)
            .ok_or(SignError::InvalidZip("HAP has no signing block"))?;
        let mut footer = [0; 32];
        input.seek(SeekFrom::Start(footer_pos as u64))?;
        input.read_exact(&mut footer)?;
        let version = read_u32(&footer, 28)?;
        let magic = &footer[12..28];
        if !((magic == signing_block::MAGIC_V2 && version == 2)
            || (magic == signing_block::MAGIC_V3 && version == 3))
        {
            return Err(SignError::InvalidZip("HAP has no signing block"));
        }
        let size = usize::try_from(u64::from_le_bytes(footer[4..12].try_into().unwrap()))
            .map_err(|_| SignError::InvalidZip("invalid signing-block size"))?;
        if size < 32 || size > eocd.cd_offset {
            return Err(SignError::InvalidZip("invalid signing-block size"));
        }
        let start = eocd.cd_offset - size;
        let count = read_u32(&footer, 0)? as usize;
        if count > (size - 32) / 12 {
            return Err(SignError::InvalidZip(
                "signing-block headers extend beyond payload",
            ));
        }
        input.seek(SeekFrom::Start(start as u64))?;
        let mut blocks = Vec::new();
        for _ in 0..count {
            let mut header = [0; 12];
            input.read_exact(&mut header)?;
            let block_type = read_u32(&header, 0)?;
            let length = read_u32(&header, 4)? as usize;
            let relative_offset = read_u32(&header, 8)? as usize;
            if relative_offset < count * 12
                || relative_offset
                    .checked_add(length)
                    .is_none_or(|end| end > size - 32)
            {
                return Err(SignError::InvalidZip(
                    "signing sub-block extends beyond payload",
                ));
            }
            blocks.push(SigningBlockEntry {
                block_type,
                offset: start + relative_offset,
                length,
            });
        }
        Ok((
            SigningBlockInfo {
                start,
                size,
                version,
                blocks,
            },
            eocd,
        ))
    }

    pub fn embedded_profile(&self) -> Result<Value, SignError> {
        Self::read_profile(&mut Cursor::new(self.hap))
    }

    /// Extract only the embedded profile from a signed ZIP file.
    pub fn embedded_profile_file(path: &Path) -> Result<Value, SignError> {
        Self::read_profile(&mut fs_err::File::open(path)?)
    }

    fn read_profile(input: &mut (impl Read + Seek)) -> Result<Value, SignError> {
        let (info, _) = Self::inspect_reader(input)?;
        let profile = info
            .blocks
            .iter()
            .find(|entry| entry.block_type == signing_block::BLOCK_ID_PROFILE)
            .ok_or_else(|| SignError::Config("HAP signing block has no profile".into()))?;
        let bytes = profile.read(input)?;
        let content_info = ContentInfo::from_der(&bytes)
            .map_err(|error| SignError::DerError(format!("profile ContentInfo: {error}")))?;
        let signed_data = SignedData::from_der(
            &content_info
                .content
                .to_der()
                .map_err(|error| SignError::DerError(error.to_string()))?,
        )
        .map_err(|error| SignError::DerError(format!("profile SignedData: {error}")))?;
        let content = signed_data
            .encap_content_info
            .econtent
            .ok_or_else(|| SignError::Config("profile CMS has no embedded content".into()))?;
        serde_json::from_slice(content.value())
            .map_err(|error| SignError::Config(format!("profile JSON: {error}")))
    }
}

fn read_u32(input: &[u8], offset: usize) -> Result<u32, SignError> {
    input
        .get(offset..offset + 4)
        .map(|bytes| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
        .ok_or(SignError::InvalidZip("unexpected end of u32 field"))
}
