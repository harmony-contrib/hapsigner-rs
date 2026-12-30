//! ZIP manipulation for HAP signing: parse, sort, align, insert signing block.
//!
//! Manual ZIP parsing — does not use the `zip` crate, since we need precise
//! control over the local-header extra field for alignment padding.

mod entry;
mod eocd;
use entry::DirectoryFields;
pub(crate) use eocd::EocdRecord;

use std::cmp::Ordering;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use flate2::read::DeflateDecoder;

use crate::{digest, error::SignError, page_info::PageInfoGenerator};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

const LOCAL_FILE_HEADER_SIG: u32 = 0x04034b50;
const CENTRAL_DIR_SIG: u32 = 0x02014b50;
const EOCD_SIG: u32 = 0x06054b50;
const LOCAL_HEADER_FIXED: usize = 30; // bytes before filename
const STREAM_BUFFER_SIZE: usize = digest::CHUNK_SIZE;
const DATA_DESCRIPTOR_FLAG: u16 = 0x0008;
const DATA_DESCRIPTOR_SIG: u32 = 0x08074b50;
const DATA_DESCRIPTOR_LEN: usize = 16;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATE: u16 = 8;
const UTF8_FLAG: u16 = 0x0800;
const PAGES_INFO_NAME: &str = ".pages.info";

/// Alignment for runnable files (.abc, .so): 4096 bytes.
pub const ALIGNMENT_RUNNABLE: usize = 4096;
/// Alignment for normal files: 4 bytes.
pub const ALIGNMENT_NORMAL: usize = 4;

// ---------------------------------------------------------------------------
// Data structures
// ---------------------------------------------------------------------------

/// Feed a physical range without reconstructing or reordering ZIP entries.
pub(crate) fn feed_range(
    input: &mut (impl Read + Seek),
    offset: usize,
    len: usize,
    push: &mut dyn FnMut(&[u8]),
) -> Result<(), SignError> {
    input.seek(SeekFrom::Start(offset as u64))?;
    let mut buffer = vec![0; len.min(STREAM_BUFFER_SIZE)];
    let mut remaining = len;
    while remaining > 0 {
        let n = remaining.min(buffer.len());
        input.read_exact(&mut buffer[..n])?;
        push(&buffer[..n]);
        remaining -= n;
    }
    Ok(())
}

/// A single entry parsed from a ZIP file.
#[derive(Debug, Clone)]
pub struct ZipEntry {
    /// Fixed part of the local header (30 bytes), without filename/extra.
    pub local_header_fixed: [u8; LOCAL_HEADER_FIXED],
    /// The filename bytes as stored in the local header.
    pub filename: Vec<u8>,
    /// Extra field bytes from the local header.
    pub extra: Vec<u8>,
    /// Compressed (or stored) file data.
    pub data: ZipEntryData,
    /// Human-readable name.
    pub name: String,
    /// Compression method (0 = stored, 8 = deflate).
    pub method: u16,
    /// True if the file is runnable (.abc or .so extension).
    pub is_runnable: bool,
    /// Central directory record, relocated when entries are aligned.
    pub cd_entry: Vec<u8>,
}

/// Entry payload storage. File-backed entries let the signer stream large HAPs
/// without retaining the full archive in memory.
#[derive(Debug, Clone)]
pub enum ZipEntryData {
    Memory(Bytes),
    FileRange { offset: u64, len: usize },
}

impl ZipEntryData {
    pub fn len(&self) -> usize {
        match self {
            Self::Memory(bytes) => bytes.len(),
            Self::FileRange { len, .. } => *len,
        }
    }
}

impl ZipEntry {
    fn end_offset(&self, start: usize) -> Result<usize, SignError> {
        start
            .checked_add(LOCAL_HEADER_FIXED + self.filename.len() + self.extra.len())
            .and_then(|n| n.checked_add(self.data.len()))
            .ok_or(SignError::InvalidZip("ZIP entry end overflow"))
    }

    pub(crate) fn compressed_size(&self) -> Result<usize, SignError> {
        Ok(DirectoryFields::parse(&self.cd_entry)?.compressed)
    }

    pub(crate) fn uncompressed_size(&self) -> Result<usize, SignError> {
        Ok(DirectoryFields::parse(&self.cd_entry)?.uncompressed)
    }

    pub(crate) fn is_bitmap(&self) -> bool {
        ZipEntryName::new(&self.name).is_bitmap()
    }

    pub(crate) fn is_native_file(&self) -> bool {
        if self.name.ends_with('/') {
            return false;
        }
        self.name.ends_with(".an") || self.name.starts_with("libs/")
    }

    fn entry_type(&self) -> ZipEntryType {
        ZipEntryName::new(&self.name).entry_type()
    }

    fn cd_filename_len(&self) -> Result<usize, SignError> {
        Ok(HapZip::read_u16(&self.cd_entry, 28)? as usize)
    }

    fn cd_extra_len(&self) -> Result<usize, SignError> {
        Ok(HapZip::read_u16(&self.cd_entry, 30)? as usize)
    }

    fn cd_comment_len(&self) -> Result<usize, SignError> {
        Ok(HapZip::read_u16(&self.cd_entry, 32)? as usize)
    }

    fn set_extra_len(&mut self, new_len: usize) -> Result<(), SignError> {
        if new_len > u16::MAX as usize {
            return Err(SignError::InvalidZip("ZIP entry extra field is too large"));
        }
        if new_len < self.extra.len() || new_len < self.cd_extra_len()? {
            return Err(SignError::InvalidZip("ZIP entry extra field cannot shrink"));
        }

        self.extra.resize(new_len, 0);
        let local_len = (new_len as u16).to_le_bytes();
        self.local_header_fixed[28] = local_len[0];
        self.local_header_fixed[29] = local_len[1];

        self.set_cd_extra_len(new_len)
    }

    fn set_cd_extra_len(&mut self, new_len: usize) -> Result<(), SignError> {
        let fn_len = self.cd_filename_len()?;
        let old_extra_len = self.cd_extra_len()?;
        let comment_len = self.cd_comment_len()?;
        let filename_start = 46;
        let extra_start = filename_start + fn_len;
        let comment_start = extra_start + old_extra_len;
        let cd_end = comment_start + comment_len;
        if cd_end > self.cd_entry.len() {
            return Err(SignError::InvalidZip(
                "central directory entry data out of bounds",
            ));
        }

        let mut cd = Vec::with_capacity(46 + fn_len + new_len + comment_len);
        cd.extend_from_slice(&self.cd_entry[..46]);
        let len = (new_len as u16).to_le_bytes();
        cd[30] = len[0];
        cd[31] = len[1];
        cd.extend_from_slice(&self.cd_entry[filename_start..extra_start]);
        cd.extend_from_slice(&self.cd_entry[extra_start..comment_start]);
        cd.resize(46 + fn_len + new_len, 0);
        cd.extend_from_slice(&self.cd_entry[comment_start..cd_end]);
        self.cd_entry = cd;
        Ok(())
    }

    fn sync_local_and_cd_extra_len(&mut self) -> Result<usize, SignError> {
        let cd_extra_len = self.cd_extra_len()?;
        let local_extra_len = self.extra.len();
        let new_len = cd_extra_len.max(local_extra_len);
        if new_len == local_extra_len && new_len == cd_extra_len {
            return Ok(0);
        }
        self.set_extra_len(new_len)?;
        Ok(new_len - local_extra_len.min(cd_extra_len))
    }
}

struct ZipEntryName<'a> {
    raw: &'a str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ZipEntryType {
    Runnable,
    Bitmap,
    Resource,
}

impl<'a> ZipEntryName<'a> {
    fn new(raw: &'a str) -> Self {
        Self { raw }
    }

    fn is_runnable(&self) -> bool {
        self.has_extension("abc") || self.has_extension("an") || self.raw.starts_with("libs/")
    }

    fn is_bitmap(&self) -> bool {
        self.raw == PAGES_INFO_NAME
    }

    fn entry_type(&self) -> ZipEntryType {
        if self.is_runnable() {
            ZipEntryType::Runnable
        } else if self.is_bitmap() {
            ZipEntryType::Bitmap
        } else {
            ZipEntryType::Resource
        }
    }

    fn has_extension(&self, expected: &str) -> bool {
        Path::new(self.raw)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| extension.eq_ignore_ascii_case(expected))
    }
}

/// A parsed (and optionally aligned) HAP ZIP file.
pub struct HapZip {
    pub entries: Vec<ZipEntry>,
    pub eocd: EocdRecord,
    source: Option<ArchiveSource>,
}

enum ArchiveSource {
    File(PathBuf),
    Nested(tempfile::TempPath),
}

impl ArchiveSource {
    fn open(&self) -> Result<fs_err::File, SignError> {
        let path: &Path = match self {
            Self::File(path) => path,
            Self::Nested(path) => path,
        };
        Ok(fs_err::File::open(path)?)
    }
}

pub(crate) struct PreparedSigningSections {
    pub(crate) content_digest: Vec<u8>,
    cd_size: usize,
    zip64: bool,
    pub(crate) entries_len: usize,
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

impl HapZip {
    /// Read a little-endian u16 from `buf` at `offset`.
    #[inline]
    fn read_u16(buf: &[u8], offset: usize) -> Result<u16, SignError> {
        buf.get(offset..offset + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or(SignError::InvalidZip("unexpected EOF reading u16"))
    }

    /// Read a little-endian u32 from `buf` at `offset`.
    #[inline]
    fn read_u32(buf: &[u8], offset: usize) -> Result<u32, SignError> {
        buf.get(offset..offset + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or(SignError::InvalidZip("unexpected EOF reading u32"))
    }

    /// Parse an unsigned HAP (raw bytes).
    pub fn parse(bytes: &[u8]) -> Result<Self, SignError> {
        Self::parse_bytes(Bytes::copy_from_slice(bytes))
    }

    /// Parse an unsigned HAP from an owned byte buffer without copying entry
    /// payloads. Each entry stores a cheap slice into the original HAP bytes.
    pub fn parse_owned(bytes: Vec<u8>) -> Result<Self, SignError> {
        Self::parse_bytes(Bytes::from(bytes))
    }

    /// Read metadata only. Entry payloads remain file ranges.
    pub fn parse_file(path: &Path) -> Result<Self, SignError> {
        let mut file = fs_err::File::open(path)?;
        let mut zip = Self::parse_reader(&mut file, None)?;
        zip.source = Some(ArchiveSource::File(path.to_path_buf()));
        Ok(zip)
    }

    fn parse_bytes(bytes: Bytes) -> Result<Self, SignError> {
        Self::parse_reader(&mut std::io::Cursor::new(&bytes[..]), Some(&bytes))
    }

    fn parse_reader(
        input: &mut (impl Read + Seek),
        memory: Option<&Bytes>,
    ) -> Result<Self, SignError> {
        let eocd = EocdRecord::read(input)?;
        let mut entries = Vec::new();
        let mut pos = eocd.cd_offset;
        let cd_end = pos + eocd.cd_size;
        for _ in 0..eocd.total_entries {
            if cd_end - pos < 46 {
                return Err(SignError::InvalidZip("central directory entry too short"));
            }
            input.seek(SeekFrom::Start(pos as u64))?;
            let mut cd_entry = vec![0; 46];
            input.read_exact(&mut cd_entry)?;
            if Self::read_u32(&cd_entry, 0)? != CENTRAL_DIR_SIG {
                return Err(SignError::InvalidZip(
                    "central directory signature mismatch",
                ));
            }
            let method = Self::read_u16(&cd_entry, 10)?;
            let name_len = Self::read_u16(&cd_entry, 28)? as usize;
            let len = 46
                + name_len
                + Self::read_u16(&cd_entry, 30)? as usize
                + Self::read_u16(&cd_entry, 32)? as usize;
            if len > cd_end - pos {
                return Err(SignError::InvalidZip(
                    "central directory entry data out of bounds",
                ));
            }
            cd_entry.resize(len, 0);
            input.read_exact(&mut cd_entry[46..])?;
            pos += len;
            let name = String::from_utf8_lossy(&cd_entry[46..46 + name_len]).into_owned();
            let fields = DirectoryFields::parse(&cd_entry)?;
            let offset = fields.offset;
            if offset
                .checked_add(LOCAL_HEADER_FIXED)
                .is_none_or(|end| end > eocd.cd_offset)
            {
                return Err(SignError::InvalidZip("local header offset out of bounds"));
            }
            input.seek(SeekFrom::Start(offset as u64))?;
            let mut local_header_fixed = [0; LOCAL_HEADER_FIXED];
            input.read_exact(&mut local_header_fixed)?;
            if Self::read_u32(&local_header_fixed, 0)? != LOCAL_FILE_HEADER_SIG {
                return Err(SignError::InvalidZip(
                    "local file header signature mismatch",
                ));
            }
            let mut filename = vec![0; Self::read_u16(&local_header_fixed, 26)? as usize];
            let mut extra = vec![0; Self::read_u16(&local_header_fixed, 28)? as usize];
            input.read_exact(&mut filename)?;
            input.read_exact(&mut extra)?;
            let start = offset
                .checked_add(LOCAL_HEADER_FIXED + filename.len() + extra.len())
                .ok_or(SignError::InvalidZip("local header length overflow"))?;
            let end = start
                .checked_add(fields.compressed)
                .filter(|&end| end <= eocd.cd_offset)
                .ok_or(SignError::InvalidZip("file data extends beyond entries"))?;
            let mut len = fields.compressed;
            if Self::read_u16(&local_header_fixed, 6)? & DATA_DESCRIPTOR_FLAG != 0 {
                let wide = fields.wide_sizes
                    || Self::read_u32(&local_header_fixed, 18)? == u32::MAX
                    || Self::read_u32(&local_header_fixed, 22)? == u32::MAX;
                let descriptor = Self::descriptor_len(
                    input,
                    end,
                    eocd.cd_offset - end,
                    &fields,
                    wide,
                    Self::read_u32(&cd_entry, 16)?,
                )?;
                len += descriptor;
            }
            let data = match memory {
                Some(bytes) => ZipEntryData::Memory(bytes.slice(start..start + len)),
                None => ZipEntryData::FileRange {
                    offset: start as u64,
                    len,
                },
            };
            let is_runnable = ZipEntryName::new(&name).is_runnable();
            entries.push(ZipEntry {
                local_header_fixed,
                filename,
                extra,
                data,
                name,
                method,
                is_runnable,
                cd_entry,
            });
        }
        if pos != cd_end {
            return Err(SignError::InvalidZip(
                "central directory size does not match entry count",
            ));
        }
        Ok(Self {
            entries,
            eocd,
            source: None,
        })
    }

    fn descriptor_len(
        input: &mut (impl Read + Seek),
        offset: usize,
        available: usize,
        fields: &DirectoryFields,
        wide: bool,
        crc: u32,
    ) -> Result<usize, SignError> {
        input.seek(SeekFrom::Start(offset as u64))?;
        let mut buf = [0; 24];
        let bytes = &mut buf[..available.min(24)];
        input.read_exact(bytes)?;
        // The signature is optional. Check CRC and both lengths to disambiguate
        // a CRC equal to the signature and small files written in ZIP64 mode.
        for prefix in [4usize, 0] {
            if prefix == 4 && Self::read_u32(bytes, 0)? != DATA_DESCRIPTOR_SIG {
                continue;
            }
            if Self::read_u32(bytes, prefix)? != crc {
                continue;
            }
            let sizes = &bytes[prefix + 4..];
            if (wide || sizes.len() >= 16)
                && eocd::read_size(sizes, 0)? == fields.compressed
                && eocd::read_size(sizes, 8)? == fields.uncompressed
            {
                return Ok(prefix + 20);
            }
            if !wide
                && Self::read_u32(sizes, 0)? as usize == fields.compressed
                && Self::read_u32(sizes, 4)? as usize == fields.uncompressed
            {
                return Ok(prefix + DATA_DESCRIPTOR_LEN - 4);
            }
        }
        Err(SignError::InvalidZip("invalid ZIP data descriptor"))
    }

    /// Sort entries like `developtools_hapsigner` `Zip.sort()`:
    /// uncompressed runnable/bitmap/resource entries first by type and name,
    /// then compressed entries by name.
    pub fn sort_entries(&mut self) {
        self.entries.sort_by(|left, right| {
            match (left.method == METHOD_STORED, right.method == METHOD_STORED) {
                (true, true) => left
                    .entry_type()
                    .cmp(&right.entry_type())
                    .then_with(|| left.name.cmp(&right.name)),
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (false, false) => left.name.cmp(&right.name),
            }
        });
    }

    /// Align entries by padding the local header's extra field.
    ///
    /// Alignment is achieved so that the file data of each entry starts at the
    /// required alignment boundary from the beginning of the output stream.
    pub fn align(&mut self) -> Result<(), SignError> {
        // Mirrors `developtools_hapsigner` `Zip.alignment()`.
        let mut current_offset: usize = 0;
        let mut first_unrunnable_file = true;

        for entry in &mut self.entries {
            entry.relocate(current_offset)?;
            if entry.method != METHOD_STORED && !first_unrunnable_file {
                current_offset = entry.end_offset(current_offset)?;
                continue;
            }

            let alignment =
                if (entry.is_runnable && entry.method == METHOD_STORED) || entry.is_bitmap() {
                    ALIGNMENT_RUNNABLE
                } else if first_unrunnable_file {
                    first_unrunnable_file = false;
                    ALIGNMENT_RUNNABLE
                } else {
                    ALIGNMENT_NORMAL
                };

            entry.sync_local_and_cd_extra_len()?;

            let fn_len = entry.filename.len();
            let header_before_data = LOCAL_HEADER_FIXED + fn_len + entry.extra.len();
            let data_start = current_offset
                .checked_add(header_before_data)
                .ok_or(SignError::InvalidZip("ZIP entry offset overflow"))?;

            let remainder = data_start % alignment;
            let needed_padding = if remainder == 0 {
                0
            } else {
                alignment - remainder
            };

            if needed_padding > 0 {
                let new_extra_len = entry.extra.len() + needed_padding;
                entry.set_extra_len(new_extra_len)?;
            }

            current_offset = entry.end_offset(current_offset)?;
        }
        Ok(())
    }

    /// Prepare an archive exactly like `developtools_hapsigner`
    /// `SignProvider.copyFileAndAlignment`: align runnable entries, derive the
    /// executable-page bitmap from those aligned offsets, replace the bitmap
    /// entry, then sort and align once more before signing.
    pub(crate) fn prepare_for_signing(&mut self) -> Result<(), SignError> {
        self.sort_entries();
        self.align()?;

        let bitmap = PageInfoGenerator::new(self)?.generate_bitmap()?;
        if !bitmap.is_empty() {
            self.replace_page_info(bitmap)?;
            self.sort_entries();
            self.align()?;
        }
        Ok(())
    }

    fn replace_page_info(&mut self, bitmap: Vec<u8>) -> Result<(), SignError> {
        let bitmap_len = u32::try_from(bitmap.len())
            .map_err(|_| SignError::InvalidZip("page-info bitmap is too large"))?;
        let filename = PAGES_INFO_NAME.as_bytes().to_vec();
        let filename_len = u16::try_from(filename.len())
            .map_err(|_| SignError::InvalidZip("page-info filename is too long"))?;
        let crc32 = crc32fast::hash(&bitmap);
        let (dos_time, dos_date) = Self::current_dos_timestamp();

        let mut local_header_fixed = [0u8; LOCAL_HEADER_FIXED];
        local_header_fixed[0..4].copy_from_slice(&LOCAL_FILE_HEADER_SIG.to_le_bytes());
        local_header_fixed[4..6].copy_from_slice(&10u16.to_le_bytes());
        local_header_fixed[6..8].copy_from_slice(&UTF8_FLAG.to_le_bytes());
        local_header_fixed[8..10].copy_from_slice(&METHOD_STORED.to_le_bytes());
        local_header_fixed[10..12].copy_from_slice(&dos_time.to_le_bytes());
        local_header_fixed[12..14].copy_from_slice(&dos_date.to_le_bytes());
        local_header_fixed[14..18].copy_from_slice(&crc32.to_le_bytes());
        local_header_fixed[18..22].copy_from_slice(&bitmap_len.to_le_bytes());
        local_header_fixed[22..26].copy_from_slice(&bitmap_len.to_le_bytes());
        local_header_fixed[26..28].copy_from_slice(&filename_len.to_le_bytes());

        let mut cd_entry = Vec::with_capacity(46 + filename.len());
        cd_entry.extend_from_slice(&CENTRAL_DIR_SIG.to_le_bytes());
        cd_entry.extend_from_slice(&10u16.to_le_bytes());
        cd_entry.extend_from_slice(&10u16.to_le_bytes());
        cd_entry.extend_from_slice(&UTF8_FLAG.to_le_bytes());
        cd_entry.extend_from_slice(&METHOD_STORED.to_le_bytes());
        cd_entry.extend_from_slice(&dos_time.to_le_bytes());
        cd_entry.extend_from_slice(&dos_date.to_le_bytes());
        cd_entry.extend_from_slice(&crc32.to_le_bytes());
        cd_entry.extend_from_slice(&bitmap_len.to_le_bytes());
        cd_entry.extend_from_slice(&bitmap_len.to_le_bytes());
        cd_entry.extend_from_slice(&filename_len.to_le_bytes());
        cd_entry.extend_from_slice(&0u16.to_le_bytes());
        cd_entry.extend_from_slice(&0u16.to_le_bytes());
        cd_entry.extend_from_slice(&0u16.to_le_bytes());
        cd_entry.extend_from_slice(&0u16.to_le_bytes());
        cd_entry.extend_from_slice(&0u32.to_le_bytes());
        cd_entry.extend_from_slice(&0u32.to_le_bytes());
        cd_entry.extend_from_slice(&filename);

        self.entries.retain(|entry| !entry.is_bitmap());
        self.entries.push(ZipEntry {
            local_header_fixed,
            filename,
            extra: Vec::new(),
            data: ZipEntryData::Memory(Bytes::from(bitmap)),
            name: PAGES_INFO_NAME.to_string(),
            method: METHOD_STORED,
            is_runnable: false,
            cd_entry,
        });
        Ok(())
    }

    fn current_dos_timestamp() -> (u16, u16) {
        use time::{Date, Month, OffsetDateTime, Time};

        let now = OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc());
        let date = Date::from_calendar_date(
            now.year().clamp(1980, 2107),
            Month::try_from(now.month() as u8).unwrap_or(Month::January),
            now.day(),
        )
        .unwrap_or(Date::MIN);
        let time = Time::from_hms(now.hour(), now.minute(), now.second()).unwrap_or(Time::MIDNIGHT);
        let dos_time = ((time.hour() as u16) << 11)
            | ((time.minute() as u16) << 5)
            | (time.second() as u16 / 2);
        let dos_date =
            (((date.year() - 1980) as u16) << 9) | ((date.month() as u16) << 5) | date.day() as u16;
        (dos_time, dos_date)
    }

    /// Returns the three byte sections needed for the content digest:
    /// - entries section (all local headers + data)
    /// - central directory section (with updated offsets)
    /// - EOCD section with the CD offset set to the signing block offset.
    #[cfg(test)]
    pub fn sections_for_signing(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let mut entries = Vec::new();
        let sections = self
            .write_entries_and_content_digest(&mut entries, &[])
            .unwrap();
        let cd = self
            .entries
            .iter()
            .flat_map(|entry| entry.cd_entry.iter().copied())
            .collect();
        let end = self
            .eocd
            .encode(
                self.entries.len(),
                sections.cd_size,
                entries.len(),
                sections.zip64,
            )
            .unwrap();
        (entries, cd, end)
    }

    /// Compute the content digest for initial signing without materializing the
    /// local-entry section as one contiguous buffer.
    #[cfg(test)]
    pub fn content_digest_for_signing(&self) -> Result<Vec<u8>, SignError> {
        self.content_digest_for_signing_with_optional_blocks(&[])
    }

    /// Compute the content digest for initial signing, including HAP optional
    /// signing block values exactly as `HapUtils.computeDigests` does.
    #[cfg(test)]
    pub fn content_digest_for_signing_with_optional_blocks(
        &self,
        optional_block_values: &[&[u8]],
    ) -> Result<Vec<u8>, SignError> {
        Ok(self
            .write_entries_and_content_digest(&mut std::io::sink(), optional_block_values)?
            .content_digest)
    }

    #[cfg(test)]
    pub fn with_signing_block(&self, signing_block: &[u8]) -> Result<Vec<u8>, SignError> {
        let mut out = Vec::new();
        self.write_with_signing_block(&mut out, signing_block)?;
        Ok(out)
    }

    #[cfg(test)]
    pub fn write_with_signing_block<W: Write>(
        &self,
        writer: &mut W,
        signing_block: &[u8],
    ) -> Result<(), SignError> {
        let sections = self.write_entries_and_content_digest(writer, &[])?;
        self.write_signing_block_and_directory(writer, signing_block, sections)
    }

    #[cfg(test)]
    pub(crate) fn write_entries_and_content_digest<W: Write>(
        &self,
        writer: &mut W,
        optional_block_values: &[&[u8]],
    ) -> Result<PreparedSigningSections, SignError> {
        self.write_entries_and_content_digest_with_algorithm(
            writer,
            optional_block_values,
            crate::ContentDigestAlgorithm::Sha256,
        )
    }

    pub(crate) fn write_entries_and_content_digest_with_algorithm<W: Write>(
        &self,
        writer: &mut W,
        optional_block_values: &[&[u8]],
        algorithm: crate::ContentDigestAlgorithm,
    ) -> Result<PreparedSigningSections, SignError> {
        let entries_len = self.entries_len()?;
        let cd_size = self
            .entries
            .iter()
            .map(|entry| entry.cd_entry.len())
            .sum::<usize>();
        // Choose the trailer before hashing. Include the known optional blocks
        // and reserve a chunk for the CMS signature near the ZIP32 boundary.
        let projected = optional_block_values
            .iter()
            .fold(entries_len.saturating_add(cd_size), |len, value| {
                len.saturating_add(value.len())
            });
        let zip64 = self.eocd.zip64
            || self.entries.len() >= u16::MAX as usize
            || projected.saturating_add(digest::CHUNK_SIZE) >= u32::MAX as usize;
        let eocd_for_signing = self
            .eocd
            .encode(self.entries.len(), cd_size, entries_len, zip64)?;

        let mut source_file = self.open_source()?;
        let mut read_buffer = vec![0u8; STREAM_BUFFER_SIZE];

        let mut digest = digest::HapDigestComputer::with_algorithm(
            &[entries_len, cd_size, eocd_for_signing.len()],
            algorithm,
        )?;
        digest.try_update_section_pieces(entries_len, |push| {
            for entry in &self.entries {
                writer.write_all(&entry.local_header_fixed)?;
                push(&entry.local_header_fixed);
                writer.write_all(&entry.filename)?;
                push(&entry.filename);
                writer.write_all(&entry.extra)?;
                push(&entry.extra);
                self.write_entry_data_and_push(
                    writer,
                    entry,
                    &mut source_file,
                    &mut read_buffer,
                    push,
                )?;
            }
            Ok::<(), SignError>(())
        })?;
        digest.update_section_pieces(cd_size, |push| {
            for entry in &self.entries {
                push(&entry.cd_entry);
            }
        });
        digest.update_section(&eocd_for_signing);
        for value in optional_block_values {
            digest.update_optional_block(value);
        }

        Ok(PreparedSigningSections {
            content_digest: digest.finalize(),
            cd_size,
            zip64,
            entries_len,
        })
    }

    pub(crate) fn write_signing_block_and_directory<W: Write>(
        &self,
        writer: &mut W,
        signing_block: &[u8],
        sections: PreparedSigningSections,
    ) -> Result<(), SignError> {
        let cd_offset = sections
            .entries_len
            .checked_add(signing_block.len())
            .ok_or(SignError::InvalidZip(
                "ZIP central directory offset overflow",
            ))?;
        let end = self.eocd.encode(
            self.entries.len(),
            sections.cd_size,
            cd_offset,
            sections.zip64,
        )?;
        writer.write_all(signing_block)?;
        for entry in &self.entries {
            writer.write_all(&entry.cd_entry)?;
        }
        writer.write_all(&end)?;
        Ok(())
    }

    pub(crate) fn entries_len(&self) -> Result<usize, SignError> {
        self.entries
            .iter()
            .try_fold(0, |offset, entry| entry.end_offset(offset))
    }

    pub(crate) fn entry_data_offset(&self, entry_index: usize) -> Result<usize, SignError> {
        let entry = self
            .entries
            .get(entry_index)
            .ok_or(SignError::InvalidZip("ZIP entry index out of bounds"))?;
        let offset = DirectoryFields::parse(&entry.cd_entry)?.offset;
        Ok(entry.end_offset(offset)? - entry.data.len())
    }

    pub(crate) fn code_sign_data_size(&self) -> Result<usize, SignError> {
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.is_runnable && entry.method == METHOD_STORED {
                continue;
            }
            if entry.is_bitmap() {
                continue;
            }
            let data_offset = self.entry_data_offset(index)?;
            if data_offset == LOCAL_HEADER_FIXED + entry.filename.len() + entry.extra.len() {
                return Ok(0);
            }
            if data_offset % ALIGNMENT_RUNNABLE != 0 {
                return Err(SignError::InvalidZip(
                    "code signing data size is not 4096-byte aligned",
                ));
            }
            return Ok(data_offset);
        }
        Ok(0)
    }

    pub(crate) fn try_for_each_entry_section_prefix_piece(
        &self,
        limit: usize,
        push: &mut dyn FnMut(&[u8]),
    ) -> Result<(), SignError> {
        let mut observed = 0usize;
        let mut source_file = self.open_source()?;
        let mut read_buffer = vec![0u8; STREAM_BUFFER_SIZE];

        for entry in &self.entries {
            Self::push_prefix_piece(&mut observed, limit, &entry.local_header_fixed, push);
            Self::push_prefix_piece(&mut observed, limit, &entry.filename, push);
            Self::push_prefix_piece(&mut observed, limit, &entry.extra, push);
            if observed >= limit {
                break;
            }
            self.push_entry_data_prefix(
                &mut observed,
                limit,
                entry,
                &mut source_file,
                &mut read_buffer,
                push,
            )?;
            if observed >= limit {
                break;
            }
        }

        if observed != limit {
            return Err(SignError::InvalidZip(
                "entry section prefix is shorter than requested",
            ));
        }
        Ok(())
    }

    pub(crate) fn native_entry_names(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|entry| entry.is_native_file())
            .map(|entry| entry.name.clone())
            .collect()
    }

    pub(crate) fn open_source(&self) -> Result<Option<fs_err::File>, SignError> {
        self.source.as_ref().map(ArchiveSource::open).transpose()
    }

    fn entry(&self, name: &str) -> Result<&ZipEntry, SignError> {
        self.entries
            .iter()
            .find(|entry| entry.name == name)
            .ok_or(SignError::InvalidZip("ZIP entry not found"))
    }

    fn entry_reader(&self, entry: &ZipEntry) -> Result<Box<dyn Read>, SignError> {
        let len = entry.compressed_size()?;
        let reader: Box<dyn Read> = match &entry.data {
            ZipEntryData::Memory(bytes) => Box::new(std::io::Cursor::new(bytes.slice(..len))),
            ZipEntryData::FileRange { offset, .. } => {
                let mut file = self
                    .open_source()?
                    .ok_or(SignError::InvalidZip("missing ZIP source file"))?;
                file.seek(SeekFrom::Start(*offset))?;
                Box::new(file.take(len as u64))
            }
        };
        match entry.method {
            METHOD_STORED => Ok(reader),
            METHOD_DEFLATE => Ok(Box::new(DeflateDecoder::new(reader))),
            _ => Err(SignError::InvalidZip(
                "unsupported ZIP compression method for code signing",
            )),
        }
    }

    pub(crate) fn read_uncompressed_entry(&self, name: &str) -> Result<Vec<u8>, SignError> {
        let mut data = Vec::new();
        self.try_for_each_uncompressed_entry_piece(name, &mut |bytes| {
            data.extend_from_slice(bytes)
        })?;
        Ok(data)
    }

    pub(crate) fn uncompressed_entry_size(&self, name: &str) -> Result<usize, SignError> {
        self.entry(name)?.uncompressed_size()
    }

    pub(crate) fn try_for_each_uncompressed_entry_piece(
        &self,
        name: &str,
        push: &mut dyn FnMut(&[u8]),
    ) -> Result<(), SignError> {
        let entry = self.entry(name)?;
        let mut reader = self.entry_reader(entry)?;
        let mut remaining = entry.uncompressed_size()?;
        let mut buffer = vec![0; remaining.min(STREAM_BUFFER_SIZE)];
        while remaining != 0 {
            let n = remaining.min(buffer.len());
            reader.read_exact(&mut buffer[..n])?;
            push(&buffer[..n]);
            remaining -= n;
        }
        if reader.read(&mut [0])? != 0 {
            return Err(SignError::InvalidZip(
                "uncompressed ZIP entry size does not match metadata",
            ));
        }
        Ok(())
    }

    pub(crate) fn is_elf(&self, entry: &ZipEntry) -> Result<bool, SignError> {
        if entry.uncompressed_size()? < 4 {
            return Ok(false);
        }
        let mut magic = [0; 4];
        self.entry_reader(entry)?.read_exact(&mut magic)?;
        Ok(&magic == b"\x7fELF")
    }

    /// A compressed nested ZIP needs a seekable backing store for its directory
    /// and parallel inner readers. Keep it alive only while this HNP is in use.
    pub(crate) fn open_hnp(&self, name: &str) -> Result<Self, SignError> {
        let parse = || {
            if self.source.is_none() {
                return Self::parse_owned(self.read_uncompressed_entry(name)?);
            }
            let entry = self.entry(name)?;
            let size = entry.uncompressed_size()? as u64;
            let mut reader = self.entry_reader(entry)?.take(size.saturating_add(1));
            let mut temporary = tempfile::NamedTempFile::new()?;
            if std::io::copy(&mut reader, &mut temporary)? != size {
                return Err(SignError::InvalidZip("nested ZIP size mismatch"));
            }
            let mut zip = Self::parse_reader(&mut temporary, None)?;
            zip.source = Some(ArchiveSource::Nested(temporary.into_temp_path()));
            Ok(zip)
        };
        parse().map_err(|error| SignError::InvalidHnp {
            name: name.to_owned(),
            message: error.to_string(),
        })
    }

    fn push_prefix_piece(
        observed: &mut usize,
        limit: usize,
        piece: &[u8],
        push: &mut dyn FnMut(&[u8]),
    ) {
        if *observed >= limit {
            return;
        }
        let remaining = limit - *observed;
        let take = remaining.min(piece.len());
        push(&piece[..take]);
        *observed += take;
    }

    fn push_entry_data_prefix(
        &self,
        observed: &mut usize,
        limit: usize,
        entry: &ZipEntry,
        source_file: &mut Option<fs_err::File>,
        buffer: &mut [u8],
        push: &mut dyn FnMut(&[u8]),
    ) -> Result<(), SignError> {
        if *observed >= limit {
            return Ok(());
        }
        let remaining_limit = limit - *observed;
        let to_read = remaining_limit.min(entry.data.len());
        match &entry.data {
            ZipEntryData::Memory(bytes) => {
                push(&bytes[..to_read]);
                *observed += to_read;
                Ok(())
            }
            ZipEntryData::FileRange { offset, .. } => {
                let Some(file) = source_file.as_mut() else {
                    return Err(SignError::InvalidZip(
                        "file-backed ZIP entry is missing a source path",
                    ));
                };
                file.seek(SeekFrom::Start(*offset))?;
                let mut remaining = to_read;
                while remaining > 0 {
                    let chunk_len = remaining.min(buffer.len());
                    file.read_exact(&mut buffer[..chunk_len])?;
                    push(&buffer[..chunk_len]);
                    *observed += chunk_len;
                    remaining -= chunk_len;
                }
                Ok(())
            }
        }
    }

    fn write_entry_data_and_push<W>(
        &self,
        writer: &mut W,
        entry: &ZipEntry,
        source_file: &mut Option<fs_err::File>,
        buffer: &mut [u8],
        push: &mut dyn FnMut(&[u8]),
    ) -> Result<(), SignError>
    where
        W: Write,
    {
        match &entry.data {
            ZipEntryData::Memory(bytes) => {
                writer.write_all(bytes)?;
                push(bytes);
                Ok(())
            }
            ZipEntryData::FileRange { offset, len } => {
                let Some(file) = source_file.as_mut() else {
                    return Err(SignError::InvalidZip(
                        "file-backed ZIP entry is missing a source path",
                    ));
                };
                file.seek(SeekFrom::Start(*offset))?;
                let mut remaining = *len;
                while remaining > 0 {
                    let to_read = remaining.min(buffer.len());
                    file.read_exact(&mut buffer[..to_read])?;
                    writer.write_all(&buffer[..to_read])?;
                    push(&buffer[..to_read]);
                    remaining -= to_read;
                }
                Ok(())
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ── Alignment constants ──────────────────────────────────────────────

    #[test]
    fn test_alignment_runnable_is_4096() {
        assert_eq!(ALIGNMENT_RUNNABLE, 4096);
    }

    #[test]
    fn test_alignment_normal_is_4() {
        assert_eq!(ALIGNMENT_NORMAL, 4);
    }

    // ── Helper: build a minimal single-entry stored ZIP in memory ────────

    /// Build a minimal ZIP with a single stored (uncompressed) file.
    ///
    /// Returns raw ZIP bytes that `HapZip::parse` should accept.
    fn make_zip_bytes(filename: &[u8], data: &[u8]) -> Vec<u8> {
        let fn_len = filename.len() as u16;
        let data_len = data.len() as u32;

        let mut zip: Vec<u8> = Vec::new();

        // ── Local file header ──
        zip.extend_from_slice(&0x04034b50u32.to_le_bytes()); // signature
        zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
        zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc32
        zip.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        zip.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        zip.extend_from_slice(&fn_len.to_le_bytes()); // filename length
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra length
        zip.extend_from_slice(filename); // filename
        zip.extend_from_slice(data); // file data

        let cd_offset = zip.len() as u32;

        // ── Central directory entry ──
        let cd_start = zip.len();
        zip.extend_from_slice(&0x02014b50u32.to_le_bytes()); // signature
        zip.extend_from_slice(&20u16.to_le_bytes()); // version made by
        zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
        zip.extend_from_slice(&0u16.to_le_bytes()); // flags
        zip.extend_from_slice(&0u16.to_le_bytes()); // method: stored
        zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
        zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc32
        zip.extend_from_slice(&data_len.to_le_bytes()); // compressed size
        zip.extend_from_slice(&data_len.to_le_bytes()); // uncompressed size
        zip.extend_from_slice(&fn_len.to_le_bytes()); // filename length
        zip.extend_from_slice(&0u16.to_le_bytes()); // extra length
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment length
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk number start
        zip.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
        zip.extend_from_slice(&0u32.to_le_bytes()); // external attributes
        zip.extend_from_slice(&0u32.to_le_bytes()); // local header offset = 0
        zip.extend_from_slice(filename); // filename

        let cd_size = (zip.len() - cd_start) as u32;

        // ── End of central directory ──
        zip.extend_from_slice(&0x06054b50u32.to_le_bytes()); // signature
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk number
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk with start of CD
        zip.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        zip.extend_from_slice(&1u16.to_le_bytes()); // total entries
        zip.extend_from_slice(&cd_size.to_le_bytes()); // CD size
        zip.extend_from_slice(&cd_offset.to_le_bytes()); // CD offset
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment length

        zip
    }

    fn make_zip_bytes_with_data_descriptors(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut zip = Vec::new();
        let mut central_directory_entries = Vec::new();

        for (filename, data) in entries {
            let local_offset = zip.len() as u32;
            let fn_len = filename.len() as u16;
            let data_len = data.len() as u32;
            let crc32 = crc32fast::hash(data);

            zip.extend_from_slice(&0x04034b50u32.to_le_bytes()); // signature
            zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
            zip.extend_from_slice(&DATA_DESCRIPTOR_FLAG.to_le_bytes()); // flags
            zip.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
            zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
            zip.extend_from_slice(&0u32.to_le_bytes()); // crc32 in descriptor
            zip.extend_from_slice(&0u32.to_le_bytes()); // compressed size in descriptor
            zip.extend_from_slice(&0u32.to_le_bytes()); // uncompressed size in descriptor
            zip.extend_from_slice(&fn_len.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes()); // extra length
            zip.extend_from_slice(filename);
            zip.extend_from_slice(data);
            zip.extend_from_slice(&DATA_DESCRIPTOR_SIG.to_le_bytes());
            zip.extend_from_slice(&crc32.to_le_bytes());
            zip.extend_from_slice(&data_len.to_le_bytes());
            zip.extend_from_slice(&data_len.to_le_bytes());

            let mut cd = Vec::new();
            cd.extend_from_slice(&0x02014b50u32.to_le_bytes()); // signature
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&DATA_DESCRIPTOR_FLAG.to_le_bytes()); // flags
            cd.extend_from_slice(&0u16.to_le_bytes()); // method: stored
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod time
            cd.extend_from_slice(&0u16.to_le_bytes()); // mod date
            cd.extend_from_slice(&crc32.to_le_bytes());
            cd.extend_from_slice(&data_len.to_le_bytes());
            cd.extend_from_slice(&data_len.to_le_bytes());
            cd.extend_from_slice(&fn_len.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra length
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment length
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk number start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attributes
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attributes
            cd.extend_from_slice(&local_offset.to_le_bytes());
            cd.extend_from_slice(filename);
            central_directory_entries.extend_from_slice(&cd);
        }

        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(&central_directory_entries);
        let cd_size = central_directory_entries.len() as u32;
        let total_entries = entries.len() as u16;

        zip.extend_from_slice(&0x06054b50u32.to_le_bytes()); // signature
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk number
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk with start of CD
        zip.extend_from_slice(&total_entries.to_le_bytes());
        zip.extend_from_slice(&total_entries.to_le_bytes());
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment length

        zip
    }

    fn descriptor_signature_after_entry_data(bytes: &[u8], filename: &[u8]) -> u32 {
        let eocd = EocdRecord::read(&mut std::io::Cursor::new(bytes)).expect("EOCD");
        let mut pos = eocd.cd_offset;
        for _ in 0..eocd.total_entries {
            assert_eq!(
                HapZip::read_u32(bytes, pos).expect("CD sig"),
                CENTRAL_DIR_SIG
            );
            let comp_size = HapZip::read_u32(bytes, pos + 20).expect("compressed size") as usize;
            let fn_len = HapZip::read_u16(bytes, pos + 28).expect("filename length") as usize;
            let extra_len = HapZip::read_u16(bytes, pos + 30).expect("extra length") as usize;
            let comment_len = HapZip::read_u16(bytes, pos + 32).expect("comment length") as usize;
            let local_offset = HapZip::read_u32(bytes, pos + 42).expect("local offset") as usize;
            let cd_filename = &bytes[pos + 46..pos + 46 + fn_len];
            if cd_filename == filename {
                let local_fn_len = HapZip::read_u16(bytes, local_offset + 26)
                    .expect("local filename length") as usize;
                let local_extra_len = HapZip::read_u16(bytes, local_offset + 28)
                    .expect("local extra length") as usize;
                let descriptor_offset =
                    local_offset + LOCAL_HEADER_FIXED + local_fn_len + local_extra_len + comp_size;
                return HapZip::read_u32(bytes, descriptor_offset).expect("descriptor signature");
            }
            pos += 46 + fn_len + extra_len + comment_len;
        }
        panic!("entry not found: {}", String::from_utf8_lossy(filename));
    }

    fn make_elf64_with_executable_segment() -> Vec<u8> {
        let mut elf = vec![0u8; 0x2100];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        let ph = 64;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
        elf[ph + 8..ph + 16].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 16..ph + 24].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 24..ph + 32].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph + 32..ph + 40].copy_from_slice(&0x1100u64.to_le_bytes());
        elf[ph + 40..ph + 48].copy_from_slice(&0x1100u64.to_le_bytes());
        elf[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        elf
    }

    // ── HapZip::parse ────────────────────────────────────────────────────

    #[test]
    fn test_parse_empty_slice_returns_error() {
        let result = HapZip::parse(&[]);
        assert!(result.is_err(), "parsing empty bytes must return Err");
    }

    #[test]
    fn test_parse_too_short_returns_error() {
        let result = HapZip::parse(&[0u8; 10]);
        assert!(result.is_err(), "parsing 10 bytes must return Err");
    }

    #[test]
    fn test_parse_random_bytes_returns_error() {
        let junk = b"this is not a zip file at all!!";
        let result = HapZip::parse(junk);
        assert!(result.is_err(), "parsing random bytes must return Err");
    }

    #[test]
    fn test_parse_minimal_zip_succeeds() {
        let bytes = make_zip_bytes(b"test.txt", b"hello");
        let result = HapZip::parse(&bytes);
        assert!(
            result.is_ok(),
            "valid minimal ZIP must parse successfully: {:?}",
            result.err()
        );
    }

    #[test]
    fn test_parse_returns_correct_entry_count() {
        let bytes = make_zip_bytes(b"data.json", b"{}");
        let hap = HapZip::parse(&bytes).expect("parse must succeed");
        assert_eq!(hap.entries.len(), 1, "should have exactly 1 entry");
    }

    #[test]
    fn test_parse_preserves_filename() {
        let bytes = make_zip_bytes(b"ets/modules.abc", b"PAND");
        let hap = HapZip::parse(&bytes).expect("parse must succeed");
        assert_eq!(hap.entries[0].name, "ets/modules.abc");
    }

    #[test]
    fn test_parse_zero_length_file_uses_cd_compressed_size() {
        let bytes = make_zip_bytes(b"empty.txt", b"");
        let hap = HapZip::parse(&bytes).expect("zero-length file must parse successfully");
        assert_eq!(hap.entries[0].data.len(), 0);
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn zip64_directory_offsets_are_promoted_and_relocated_without_truncation() {
        let mut entry = HapZip::parse(&make_zip_bytes(b"entry", b"foo"))
            .unwrap()
            .entries
            .remove(0);
        let large = (1usize << 32) + 73;
        entry.relocate(large).unwrap();
        assert_eq!(
            DirectoryFields::parse(&entry.cd_entry).unwrap().offset,
            large
        );
        entry.relocate(37).unwrap();
        assert_eq!(DirectoryFields::parse(&entry.cd_entry).unwrap().offset, 37);

        // Only uncompressed size is saturated. A new 64-bit offset belongs
        // directly after it, before the following extra field and comment.
        let mut entry = HapZip::parse(&make_zip_bytes(b"entry", b"foo"))
            .unwrap()
            .entries
            .remove(0);
        entry.cd_entry[24..28].fill(0xff);
        entry.cd_entry[30..32].copy_from_slice(&16u16.to_le_bytes());
        entry.cd_entry[32..34].copy_from_slice(&3u16.to_le_bytes());
        entry.cd_entry.extend_from_slice(&[1, 0, 8, 0]);
        entry
            .cd_entry
            .extend_from_slice(&(large as u64).to_le_bytes());
        entry.cd_entry.extend_from_slice(b"\x55\x54\0\0end");
        entry.relocate(large + 1).unwrap();
        let fields = DirectoryFields::parse(&entry.cd_entry).unwrap();
        assert_eq!(fields.uncompressed, large);
        assert_eq!(fields.compressed, 3);
        assert_eq!(fields.offset, large + 1);
        assert!(entry.cd_entry.ends_with(b"\x55\x54\0\0end"));
        entry.cd_entry[53..55].copy_from_slice(&8u16.to_le_bytes());
        assert!(DirectoryFields::parse(&entry.cd_entry).is_err());
    }

    #[test]
    fn zip64_data_descriptor_uses_both_64_bit_sizes() {
        for signature in [true, false] {
            let mut input = make_zip_bytes_with_data_descriptors(&[(b"foo", b"abc")]);
            let descriptor = 30 + 3 + 3;
            let mut tail = input.split_off(descriptor + 16);
            input.truncate(descriptor);
            input[4..6].copy_from_slice(&45u16.to_le_bytes());
            input[18..26].fill(0xff);
            input[28..30].copy_from_slice(&20u16.to_le_bytes());
            let mut extra = vec![1, 0, 16, 0];
            extra.extend_from_slice(&3u64.to_le_bytes());
            extra.extend_from_slice(&3u64.to_le_bytes());
            input.splice(33..33, extra);
            if signature {
                input.extend_from_slice(&DATA_DESCRIPTOR_SIG.to_le_bytes());
            }
            input.extend_from_slice(&crc32fast::hash(b"abc").to_le_bytes());
            input.extend_from_slice(&3u64.to_le_bytes());
            input.extend_from_slice(&3u64.to_le_bytes());
            let offset = tail.len() - 6;
            tail[offset..offset + 4].copy_from_slice(&(input.len() as u32).to_le_bytes());
            input.extend_from_slice(&tail);
            let mut zip = HapZip::parse(&input).unwrap();
            assert_eq!(zip.entries[0].data.len(), if signature { 27 } else { 23 });
            zip.prepare_for_signing().unwrap();
            let output = zip.with_signing_block(&[0; 32]).unwrap();
            let parsed = HapZip::parse(&output).unwrap();
            assert_eq!(parsed.read_uncompressed_entry("foo").unwrap(), b"abc");
            assert_eq!(parsed.entries[0].data.len(), zip.entries[0].data.len());
        }
    }

    #[test]
    fn test_signing_preserves_data_descriptor_when_local_header_flag_is_set() {
        let bytes = make_zip_bytes_with_data_descriptors(&[
            (b"module.json", b"{}"),
            (b"resources.index", b"resource-index"),
        ]);
        let mut hap = HapZip::parse(&bytes).expect("data-descriptor ZIP must parse");
        assert_eq!(hap.entries[0].data.len(), 2 + DATA_DESCRIPTOR_LEN);

        hap.align().expect("align");
        let signed = hap
            .with_signing_block(&[0x5Au8; 128])
            .expect("memory signed archive");

        assert_eq!(
            descriptor_signature_after_entry_data(&signed, b"module.json"),
            DATA_DESCRIPTOR_SIG,
            "signer must preserve the data descriptor required by hapsigner/app_packing_tool ZIP entries"
        );
        assert_eq!(
            descriptor_signature_after_entry_data(&signed, b"resources.index"),
            DATA_DESCRIPTOR_SIG,
            "every bit-3 entry must keep its descriptor after alignment and signing block insertion"
        );
    }

    #[test]
    fn prepare_for_signing_adds_hapsigner_compatible_abc_page_info() {
        // `PageInfoGenerator.generateBitMap`: four bits per 4K page, with bit
        // one set for every page occupied by an ABC file.
        let abc = make_zip_bytes(b"ets/modules.abc", &[0xAB; 8193]);
        let resource = make_zip_bytes(b"module.json", b"{}");
        let mut hap = HapZip::parse(&abc).expect("ABC ZIP");
        hap.entries
            .extend(HapZip::parse(&resource).expect("resource ZIP").entries);

        hap.prepare_for_signing().expect("prepare HAP");

        assert_eq!(
            hap.entries
                .iter()
                .map(|entry| entry.name.as_str())
                .collect::<Vec<_>>(),
            ["ets/modules.abc", ".pages.info", "module.json"]
        );
        let bitmap = hap
            .read_uncompressed_entry(PAGES_INFO_NAME)
            .expect("page-info bitmap");
        assert_eq!(bitmap, [0x20, 0x22, 0, 0, 0, 0, 0, 0]);
        let page_info_index = hap
            .entries
            .iter()
            .position(ZipEntry::is_bitmap)
            .expect("page-info entry");
        assert_eq!(
            hap.entry_data_offset(page_info_index).expect("data offset") % ALIGNMENT_RUNNABLE,
            0
        );
    }

    #[test]
    fn prepare_for_signing_marks_only_executable_elf_segments() {
        // `ElfFile.filterExecPHeaders` contributes PF_X file ranges, rather
        // than marking every page of a native library executable.
        let native = make_zip_bytes(
            b"libs/arm64-v8a/libfixture.so",
            &make_elf64_with_executable_segment(),
        );
        let resource = make_zip_bytes(b"module.json", b"{}");
        let mut hap = HapZip::parse(&native).expect("native ZIP");
        hap.entries
            .extend(HapZip::parse(&resource).expect("resource ZIP").entries);

        hap.prepare_for_signing().expect("prepare HAP");

        let bitmap = hap
            .read_uncompressed_entry(PAGES_INFO_NAME)
            .expect("page-info bitmap");
        assert_eq!(bitmap, [0, 0x11, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn prepare_for_signing_replaces_existing_page_info() {
        let abc = make_zip_bytes(b"ets/modules.abc", &[0xAB; 4096]);
        let resource = make_zip_bytes(b"module.json", b"{}");
        let mut hap = HapZip::parse(&abc).expect("ABC ZIP");
        hap.entries
            .extend(HapZip::parse(&resource).expect("resource ZIP").entries);

        hap.prepare_for_signing().expect("first preparation");
        hap.prepare_for_signing().expect("second preparation");

        assert_eq!(
            hap.entries.iter().filter(|entry| entry.is_bitmap()).count(),
            1,
            "Zip.addBitMap removes the previous .pages.info entry before insertion"
        );
    }

    #[test]
    fn test_parse_owned_matches_slice_parse_sections_and_output() {
        let bytes = make_zip_bytes(b"ets/modules.abc", &[0x7Au8; 8193]);
        let mut borrowed = HapZip::parse(&bytes).expect("borrowed parse");
        let mut owned = HapZip::parse_owned(bytes).expect("owned parse");
        borrowed.sort_entries();
        owned.sort_entries();
        borrowed.align().expect("align");
        owned.align().expect("align");

        assert_eq!(
            borrowed.sections_for_signing(),
            owned.sections_for_signing()
        );

        let signing_block = vec![0xCDu8; 128];
        let mut borrowed_out = Vec::new();
        let mut owned_out = Vec::new();
        borrowed
            .write_with_signing_block(&mut borrowed_out, &signing_block)
            .expect("borrowed output");
        owned
            .write_with_signing_block(&mut owned_out, &signing_block)
            .expect("owned output");
        assert_eq!(borrowed_out, owned_out);
    }

    #[test]
    fn test_parse_file_matches_memory_parse_digest_and_output() {
        let bytes = make_zip_bytes(b"ets/modules.abc", &[0x7Au8; 8193]);
        let temp = tempfile::NamedTempFile::new().expect("temp file");
        std::fs::write(temp.path(), &bytes).expect("write temp zip");

        let mut memory = HapZip::parse(&bytes).expect("memory parse");
        let mut file = HapZip::parse_file(temp.path()).expect("file parse");
        memory.sort_entries();
        file.sort_entries();
        memory.align().expect("align");
        file.align().expect("align");

        assert_eq!(
            memory.content_digest_for_signing().expect("memory digest"),
            file.content_digest_for_signing().expect("file digest")
        );

        let signing_block = vec![0xCDu8; 128];
        let mut memory_out = Vec::new();
        let mut file_out = Vec::new();
        memory
            .write_with_signing_block(&mut memory_out, &signing_block)
            .expect("memory output");
        file.write_with_signing_block(&mut file_out, &signing_block)
            .expect("file output");
        assert_eq!(memory_out, file_out);

        let mut streamed_once = Vec::new();
        let sections = file
            .write_entries_and_content_digest(&mut streamed_once, &[])
            .expect("file-backed one-pass entries digest");
        assert_eq!(
            sections.content_digest,
            memory.content_digest_for_signing().expect("memory digest")
        );
        file.write_signing_block_and_directory(&mut streamed_once, &signing_block, sections)
            .expect("file-backed one-pass output");
        assert_eq!(streamed_once, memory_out);
    }

    #[test]
    fn test_parse_recognises_abc_as_runnable() {
        let bytes = make_zip_bytes(b"ets/modules.abc", b"PAND\x00\x00");
        let hap = HapZip::parse(&bytes).expect("parse must succeed");
        assert!(
            hap.entries[0].is_runnable,
            ".abc file must be marked runnable"
        );
    }

    #[test]
    fn test_parse_recognises_so_as_runnable() {
        let bytes = make_zip_bytes(b"libs/libfoo.so", b"\x7fELF");
        let hap = HapZip::parse(&bytes).expect("parse must succeed");
        assert!(
            hap.entries[0].is_runnable,
            ".so file must be marked runnable"
        );
    }

    #[test]
    fn test_parse_json_file_not_runnable() {
        let bytes = make_zip_bytes(b"module.json", b"{}");
        let hap = HapZip::parse(&bytes).expect("parse must succeed");
        assert!(
            !hap.entries[0].is_runnable,
            ".json file must not be marked runnable"
        );
    }

    // ── sort_entries ────────────────────────────────────────────────────

    #[test]
    fn test_sort_puts_abc_before_json() {
        // Build a two-entry ZIP: json first, then abc. After sort, abc should be first.
        // We approximate by checking sort_by_key order directly on a constructed HapZip.

        let abc_bytes = make_zip_bytes(b"ets/modules.abc", b"PAND");
        let json_bytes = make_zip_bytes(b"module.json", b"{}");

        let mut hap_abc = HapZip::parse(&abc_bytes).expect("abc parse");
        let hap_json = HapZip::parse(&json_bytes).expect("json parse");

        // Manually combine entries: json first, abc second
        hap_abc.entries = vec![hap_json.entries[0].clone(), hap_abc.entries[0].clone()];
        hap_abc.sort_entries();

        assert!(
            hap_abc.entries[0].is_runnable,
            "after sort, first entry must be the runnable .abc file"
        );
        assert!(
            !hap_abc.entries[1].is_runnable,
            "after sort, second entry must be the non-runnable .json file"
        );
    }

    // ── align ────────────────────────────────────────────────────────────

    #[test]
    fn test_align_abc_pads_to_4096() {
        let bytes = make_zip_bytes(b"ets/modules.abc", b"PAND\x00\x00\x00\x00");
        let mut hap = HapZip::parse(&bytes).expect("parse must succeed");
        hap.align().expect("align");

        // After alignment, data must start at a multiple of 4096.
        // Data offset = LOCAL_HEADER_FIXED(30) + filename.len() + extra.len()
        let e = &hap.entries[0];
        let data_offset = 30 + e.filename.len() + e.extra.len();
        assert_eq!(
            data_offset % 4096,
            0,
            "aligned .abc data offset ({data_offset}) must be a multiple of 4096"
        );
    }

    #[test]
    fn test_align_json_pads_to_4() {
        let bytes = make_zip_bytes(b"module.json", b"{}");
        let mut hap = HapZip::parse(&bytes).expect("parse must succeed");
        hap.align().expect("align");

        let e = &hap.entries[0];
        let data_offset = 30 + e.filename.len() + e.extra.len();
        assert_eq!(
            data_offset % 4,
            0,
            "aligned .json data offset ({data_offset}) must be a multiple of 4"
        );
    }

    // ── sections_for_signing / with_signing_block ─────────────────────

    #[test]
    fn test_sections_for_signing_returns_nonempty_entries_section() {
        let bytes = make_zip_bytes(b"test.txt", b"payload");
        let mut hap = HapZip::parse(&bytes).expect("parse");
        hap.sort_entries();
        hap.align().expect("align");
        let (entries_bytes, cd_bytes, eocd_for_signing) = hap.sections_for_signing();
        assert!(
            !entries_bytes.is_empty(),
            "entries section must not be empty"
        );
        assert!(!cd_bytes.is_empty(), "CD section must not be empty");
        assert!(
            !eocd_for_signing.is_empty(),
            "EOCD section must not be empty"
        );
        let cd_offset = u32::from_le_bytes(eocd_for_signing[16..20].try_into().unwrap());
        assert_eq!(
            cd_offset as usize,
            entries_bytes.len(),
            "signing digest EOCD must use developtools_hapsigner's pre-insertion CD offset"
        );
    }

    #[test]
    fn test_with_signing_block_increases_output_size() {
        let bytes = make_zip_bytes(b"test.txt", b"payload");
        let hap = HapZip::parse(&bytes).expect("parse");
        let signing_block = vec![0xFFu8; 128];
        let signed = hap
            .with_signing_block(&signing_block)
            .expect("memory signed archive");
        assert!(
            signed.len() > bytes.len(),
            "signed output must be larger than the unsigned input"
        );
    }

    #[test]
    fn test_streaming_signing_block_writer_matches_vec_output() {
        let bytes = make_zip_bytes(b"test.txt", b"payload");
        let hap = HapZip::parse(&bytes).expect("parse");
        let signing_block = vec![0xFFu8; 128];
        let signed = hap
            .with_signing_block(&signing_block)
            .expect("memory signed archive");
        let mut streamed = Vec::new();

        hap.write_with_signing_block(&mut streamed, &signing_block)
            .expect("streaming signed output");

        assert_eq!(streamed, signed);
    }

    #[test]
    fn test_streaming_signing_digest_matches_materialized_sections() {
        let bytes = make_zip_bytes(b"ets/modules.abc", &[0xAB; 8193]);
        let mut hap = HapZip::parse(&bytes).expect("parse");
        hap.sort_entries();
        hap.align().expect("align");

        let expected = {
            let (entries_bytes, cd_bytes, eocd_for_signing) = hap.sections_for_signing();
            digest::compute_hap_digest(&entries_bytes, &[], &cd_bytes, &eocd_for_signing)
        };

        assert_eq!(hap.content_digest_for_signing().expect("digest"), expected);
    }

    #[test]
    fn test_optional_block_values_participate_in_signing_digest() {
        let bytes = make_zip_bytes(b"ets/modules.abc", b"payload");
        let mut hap = HapZip::parse(&bytes).expect("parse");
        hap.sort_entries();
        hap.align().expect("align");

        let without_optional = hap.content_digest_for_signing().expect("digest");
        let profile = b"profile-block-from-hapsigner";
        let with_optional = hap
            .content_digest_for_signing_with_optional_blocks(&[profile.as_slice()])
            .expect("digest with optional block");

        assert_ne!(without_optional, with_optional);
    }
}
