//! ZIP64 extended information (0x0001). Values occur in specification
//! order, only for the corresponding saturated central-directory fields.

use super::{eocd::read_size, HapZip, ZipEntry};
use crate::{SignError, SignError::InvalidZip};

const ZIP64_EXTRA: u16 = 1;

pub(super) struct DirectoryFields {
    pub compressed: usize,
    pub uncompressed: usize,
    pub offset: usize,
    pub wide_sizes: bool,
    extra: Option<usize>,
    offset_field: usize,
}

impl DirectoryFields {
    pub fn parse(cd: &[u8]) -> Result<Self, SignError> {
        let uncompressed = HapZip::read_u32(cd, 24)?;
        let compressed = HapZip::read_u32(cd, 20)?;
        let offset = HapZip::read_u32(cd, 42)?;
        let disk = HapZip::read_u16(cd, 34)?;
        let wide_sizes = compressed == u32::MAX || uncompressed == u32::MAX;
        if !wide_sizes && offset != u32::MAX && disk == 0 {
            return Ok(Self {
                compressed: compressed as usize,
                uncompressed: uncompressed as usize,
                offset: offset as usize,
                wide_sizes,
                extra: None,
                offset_field: 42,
            });
        }
        let (extra, end) = find_extra(cd)?.ok_or(InvalidZip("missing ZIP64 extra field"))?;
        let mut pos = extra + 4;
        let mut resolve = |value| {
            if value != u32::MAX {
                return Ok(value as usize);
            }
            let size = read_size(&cd[..end], pos)?;
            pos += 8;
            Ok::<_, SignError>(size)
        };
        let uncompressed = resolve(uncompressed)?;
        let compressed = resolve(compressed)?;
        let offset = resolve(offset)?;
        if disk != 0 && (disk != u16::MAX || HapZip::read_u32(&cd[..end], pos)? != 0) {
            return Err(InvalidZip("multi-disk ZIP entry is unsupported"));
        }
        let offset_field = extra
            + 4
            + 8 * usize::from(HapZip::read_u32(cd, 24)? == u32::MAX)
            + 8 * usize::from(HapZip::read_u32(cd, 20)? == u32::MAX);
        Ok(Self {
            compressed,
            uncompressed,
            offset,
            wide_sizes,
            extra: Some(extra),
            offset_field,
        })
    }
}

fn find_extra(cd: &[u8]) -> Result<Option<(usize, usize)>, SignError> {
    let mut pos = 46 + HapZip::read_u16(cd, 28)? as usize;
    let limit = pos + HapZip::read_u16(cd, 30)? as usize;
    let bytes = cd
        .get(..limit)
        .ok_or(InvalidZip("truncated central directory extra fields"))?;
    while pos + 4 <= limit {
        let kind = HapZip::read_u16(bytes, pos)?;
        let end = pos + 4 + HapZip::read_u16(bytes, pos + 2)? as usize;
        if end > limit {
            return Err(InvalidZip("truncated central directory extra field"));
        }
        if kind == ZIP64_EXTRA {
            return Ok(Some((pos, end)));
        }
        pos = end;
    }
    Ok(None)
}

impl ZipEntry {
    pub(super) fn relocate(&mut self, offset: usize) -> Result<(), SignError> {
        let wide = HapZip::read_u32(&self.cd_entry, 42)? == u32::MAX;
        if !wide && offset < u32::MAX as usize {
            self.cd_entry[42..46].copy_from_slice(&(offset as u32).to_le_bytes());
            return Ok(());
        }
        let fields = DirectoryFields::parse(&self.cd_entry)?;
        if wide {
            self.cd_entry[fields.offset_field..fields.offset_field + 8]
                .copy_from_slice(&(offset as u64).to_le_bytes());
            return Ok(());
        }

        // Sorting or alignment can move a formerly ZIP32 local header past
        // 4 GiB. Insert the offset before the optional disk number and keep
        // other extra fields, alignment padding and the file comment intact.
        let extra_len = self.cd_extra_len()?;
        let (pos, added) = if let Some(extra) = fields.extra {
            let size = HapZip::read_u16(&self.cd_entry, extra + 2)?
                .checked_add(8)
                .ok_or(InvalidZip("ZIP64 extra field is too large"))?;
            self.cd_entry[extra + 2..extra + 4].copy_from_slice(&size.to_le_bytes());
            (fields.offset_field, 8)
        } else {
            let pos = 46 + self.cd_filename_len()?;
            self.cd_entry.splice(pos..pos, [1, 0, 8, 0]);
            (pos + 4, 12)
        };
        let new_len = u16::try_from(extra_len + added)
            .map_err(|_| InvalidZip("ZIP64 extra field is too large"))?;
        self.cd_entry
            .splice(pos..pos, (offset as u64).to_le_bytes());
        self.cd_entry[30..32].copy_from_slice(&new_len.to_le_bytes());
        self.cd_entry[42..46].copy_from_slice(&u32::MAX.to_le_bytes());
        let version = HapZip::read_u16(&self.cd_entry, 6)?.max(45);
        self.cd_entry[6..8].copy_from_slice(&version.to_le_bytes());
        self.local_header_fixed[4..6].copy_from_slice(&version.to_le_bytes());
        Ok(())
    }
}
