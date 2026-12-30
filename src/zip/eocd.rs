//! Single-disk ZIP end records. The ZIP64 EOCD, locator and classic EOCD
//! together form the last logical section of the HAP content digest.

use std::io::{Read, Seek, SeekFrom};

use super::{HapZip, EOCD_SIG};
use crate::SignError;
use crate::SignError::InvalidZip;

const ZIP64_EOCD: u32 = 0x06064b50;
const LOCATOR: u32 = 0x07064b50;
const ZIP64_LEN: usize = 56;
const LOCATOR_LEN: usize = 20;
const EOCD_LEN: usize = 22;

#[derive(Debug, Clone)]
pub(crate) struct EocdRecord {
    pub total_entries: usize,
    pub cd_size: usize,
    pub cd_offset: usize,
    pub zip64: bool,
    raw: Vec<u8>,
}

pub(super) fn read_size(bytes: &[u8], offset: usize) -> Result<usize, SignError> {
    let field = bytes
        .get(offset..offset + 8)
        .ok_or(InvalidZip("truncated ZIP64 field"))?;
    usize::try_from(u64::from_le_bytes(field.try_into().unwrap()))
        .map_err(|_| InvalidZip("ZIP64 field exceeds platform limits"))
}

impl EocdRecord {
    pub(crate) fn read(input: &mut (impl Read + Seek)) -> Result<Self, SignError> {
        let len = usize::try_from(input.seek(SeekFrom::End(0))?)
            .map_err(|_| InvalidZip("ZIP exceeds platform limits"))?;
        if len < EOCD_LEN {
            return Err(InvalidZip("file too small to be a ZIP"));
        }
        let base = len.saturating_sub(EOCD_LEN + u16::MAX as usize + LOCATOR_LEN + ZIP64_LEN);
        input.seek(SeekFrom::Start(base as u64))?;
        let mut tail = vec![0; len - base];
        input.read_exact(&mut tail)?;
        let end = (0..=tail.len() - EOCD_LEN)
            .rev()
            .find(|&pos| {
                tail[pos..pos + 4] == EOCD_SIG.to_le_bytes()
                    && HapZip::read_u16(&tail, pos + 20).map(usize::from).ok()
                        == Some(tail.len() - pos - EOCD_LEN)
            })
            .ok_or(InvalidZip("ZIP EOCD was not found"))?;
        let classic = &tail[end..];
        if HapZip::read_u32(classic, 4)? != 0 {
            return Err(InvalidZip("multi-disk ZIP is unsupported"));
        }
        let on_disk = HapZip::read_u16(classic, 8)?;
        let count = HapZip::read_u16(classic, 10)?;
        let size = HapZip::read_u32(classic, 12)?;
        let offset = HapZip::read_u32(classic, 16)?;
        let zip64 = end >= LOCATOR_LEN && HapZip::read_u32(&tail, end - LOCATOR_LEN)? == LOCATOR;
        let (start, total_entries, cd_size, cd_offset) = if zip64 {
            let start = end
                .checked_sub(LOCATOR_LEN + ZIP64_LEN)
                .ok_or(InvalidZip("truncated ZIP64 EOCD"))?;
            let locator = &tail[end - LOCATOR_LEN..end];
            if HapZip::read_u32(locator, 4)? != 0
                || HapZip::read_u32(locator, 16)? != 1
                || read_size(locator, 8)? != base + start
            {
                return Err(InvalidZip("invalid ZIP64 EOCD locator"));
            }
            let record = &tail[start..end - LOCATOR_LEN];
            if HapZip::read_u32(record, 0)? != ZIP64_EOCD || read_size(record, 4)? != ZIP64_LEN - 12
            {
                return Err(InvalidZip("invalid or unsupported ZIP64 EOCD"));
            }
            let n = read_size(record, 32)?;
            let bytes = read_size(record, 40)?;
            let pos = read_size(record, 48)?;
            if read_size(record, 16)? != 0 || read_size(record, 24)? != n {
                return Err(InvalidZip("multi-disk ZIP64 is unsupported"));
            }
            if (on_disk != u16::MAX && on_disk as usize != n)
                || (count != u16::MAX && count as usize != n)
                || (size != u32::MAX && size as usize != bytes)
                || (offset != u32::MAX && offset as usize != pos)
            {
                return Err(InvalidZip("inconsistent ZIP32 and ZIP64 end records"));
            }
            (start, n, bytes, pos)
        } else {
            if on_disk != count || offset == u32::MAX || size == u32::MAX {
                return Err(InvalidZip("multi-disk ZIP or missing ZIP64 EOCD locator"));
            }
            (end, count as usize, size as usize, offset as usize)
        };
        if cd_offset.checked_add(cd_size) != Some(base + start) || total_entries > cd_size / 46 {
            return Err(InvalidZip("invalid ZIP central-directory range"));
        }
        Ok(Self {
            total_entries,
            cd_size,
            cd_offset,
            zip64,
            raw: tail.split_off(start),
        })
    }

    /// Rewind the two absolute pointers without changing versions, comments
    /// or the sentinel choices of an externally produced archive.
    pub(crate) fn for_digest(&self, signing_offset: usize) -> Vec<u8> {
        let mut bytes = self.raw.clone();
        let end = if self.zip64 {
            bytes[48..56].copy_from_slice(&(signing_offset as u64).to_le_bytes());
            bytes[64..72].copy_from_slice(&((signing_offset + self.cd_size) as u64).to_le_bytes());
            ZIP64_LEN + LOCATOR_LEN
        } else {
            0
        };
        if bytes[end + 16..end + 20] != u32::MAX.to_le_bytes() {
            bytes[end + 16..end + 20].copy_from_slice(&(signing_offset as u32).to_le_bytes());
        }
        bytes
    }

    pub(super) fn encode(
        &self,
        count: usize,
        cd_size: usize,
        offset: usize,
        zip64: bool,
    ) -> Result<Vec<u8>, SignError> {
        let classic = if self.zip64 {
            ZIP64_LEN + LOCATOR_LEN
        } else {
            0
        };
        let comment = &self.raw[classic + EOCD_LEN..];
        let mut bytes = Vec::new();
        if zip64 {
            let record_offset = offset
                .checked_add(cd_size)
                .ok_or(InvalidZip("ZIP64 EOCD offset overflow"))?;
            bytes.extend_from_slice(&ZIP64_EOCD.to_le_bytes());
            bytes.extend_from_slice(&44u64.to_le_bytes());
            bytes.extend_from_slice(&45u16.to_le_bytes());
            bytes.extend_from_slice(&45u16.to_le_bytes());
            bytes.extend_from_slice(&0u64.to_le_bytes());
            bytes.extend_from_slice(&(count as u64).to_le_bytes());
            bytes.extend_from_slice(&(count as u64).to_le_bytes());
            bytes.extend_from_slice(&(cd_size as u64).to_le_bytes());
            bytes.extend_from_slice(&(offset as u64).to_le_bytes());
            bytes.extend_from_slice(&LOCATOR.to_le_bytes());
            bytes.extend_from_slice(&0u32.to_le_bytes());
            bytes.extend_from_slice(&(record_offset as u64).to_le_bytes());
            bytes.extend_from_slice(&1u32.to_le_bytes());
        }
        let count = u16::try_from(count).unwrap_or(u16::MAX);
        let size = u32::try_from(cd_size).unwrap_or(u32::MAX);
        // Always use a sentinel in ZIP64. The inserted block can move the
        // directory across the 32-bit boundary after the digest is signed.
        let offset = if zip64 {
            u32::MAX
        } else {
            u32::try_from(offset).map_err(|_| InvalidZip("ZIP32 directory offset overflow"))?
        };
        bytes.extend_from_slice(&EOCD_SIG.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&offset.to_le_bytes());
        bytes.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        bytes.extend_from_slice(comment);
        Ok(bytes)
    }
}
