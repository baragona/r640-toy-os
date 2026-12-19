#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
//! Bind a boot-owned read-only payload to the file service's ordered index.
//! The boot source must be trusted. Bounds checks do not authenticate data.

type ImageFile<'a> = (&'a str, &'a [u8]);

pub fn bind_files<'data, 'table>(
    index: &[(&'data str, u64)],
    payload: &'data [u8],
    storage: &'table mut [ImageFile<'data>],
) -> Option<&'table [ImageFile<'data>]> {
    const RECORD_BYTES: usize = 16;
    let bytes = index.len().checked_mul(RECORD_BYTES)?;
    let (records, contents) = payload.split_at_checked(bytes)?;
    if storage.len() != index.len() {
        return None;
    }
    let mut end = 0;
    for ((&(path, size), record), file) in index.iter().zip(records.chunks_exact(RECORD_BYTES)).zip(storage.iter_mut()) {
        let (offset, length) = record.split_at(8);
        let start = usize::try_from(u64::from_le_bytes(offset.try_into().ok()?)).ok()?;
        if length != size.to_le_bytes() || start > end {
            return None;
        }
        let limit = start.checked_add(usize::try_from(size).ok()?)?;
        // New data is contiguous. An alias can only refer to previous bytes.
        if start < end && limit > end {
            return None;
        }
        *file = (path, contents.get(start..limit)?);
        end = end.max(limit);
    }
    (end == contents.len()).then_some(storage)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_and_empty_files_borrow_the_original_storage() {
        let index = [("/a", 2), ("/b", 0), ("/c", 1), ("/d", 2)];
        let mut bytes = [0u8; 67];
        bytes[8] = 2;
        bytes[16] = 2;
        bytes[32] = 2;
        bytes[40] = 1;
        bytes[56] = 2;
        bytes[64..].copy_from_slice(b"abc");
        let mut table = [("", &[][..]); 4];
        let files = bind_files(&index, &bytes, &mut table).unwrap();
        assert_eq!(files[0], ("/a", &b"ab"[..]));
        assert_eq!(files[1], ("/b", &b""[..]));
        assert_eq!(files[2], ("/c", &b"c"[..]));
        assert!(core::ptr::eq(files[0].1, files[3].1));
    }

    #[test]
    fn reject_bad_lengths_offsets_gaps_and_unclaimed_bytes() {
        let index = [("/a", 2)];
        for (offset, length, total) in [(0, 2, 15), (0, 2, 17), (0, 2, 19),
                                        (0, 1, 18), (1, 2, 19), (u64::MAX, 2, 18)] {
            let mut bytes = [0u8; 19];
            bytes[..8].copy_from_slice(&offset.to_le_bytes());
            bytes[8] = length;
            assert!(bind_files(&index, &bytes[..total], &mut [("", &[])]).is_none());
        }
        assert!(bind_files(&index, &[0; 18], &mut []).is_none());
    }
}
