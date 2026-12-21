#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
//! Bind a boot-owned read-only payload to the file service's ordered index.
//! The boot source must be trusted. Bounds checks do not authenticate data.

type ImageFile<'a> = (&'a str, &'a [u8]);

pub(crate) fn bind_files<'data, 'table>(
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

/// Keep raw layer storage in the monitor. Only visible regular files receive
/// IDs, so a replaced or deleted extent cannot be requested by its old index.
pub(crate) fn bind_directory<'data, 'table>(
    directory: &toy_abi::image_directory::ImageDirectoryView<'_>,
    payload: &'data [u8],
    mut paths: &'data mut [u8],
    storage: &'table mut [ImageFile<'data>],
) -> Option<&'table [ImageFile<'data>]> {
    let mut count = 0;
    for file in directory.regular_files() {
        if count >= toy_abi::guest_layout::CMDLINE_BASE { return None; }
        let start = usize::try_from(file.offset).ok()?;
        let end = usize::try_from(file.offset.checked_add(file.size)?).ok()?;
        *storage.get_mut(count)? = (file.absolute_path(&mut paths)?, payload.get(start..end)?);
        count += 1;
    }
    storage.get(..count)
}

#[test]
fn runtime_file_ids_exclude_hidden_extents_and_non_files() {
    use toy_abi::image_directory::{write_directory, ImageDirectoryView, ImageEntry, ImageKind};
    let entry = |path: &'static [u8], kind| ImageEntry {
        path, kind, mode: 0o644, uid: 0, gid: 0, inode: 1, mtime: 0, link: b"", pax: b"",
    };
    let alias = ImageKind::Regular { offset: 6, size: 2 };
    let entries = [
        entry(b"a", alias),
        entry(b"b", ImageKind::Directory),
        entry(b"c", ImageKind::Fifo),
        entry(b"d", alias),
        entry(b"e", ImageKind::Regular { offset: 8, size: 0 }),
    ];
    let mut directory = [0; 512];
    let len = write_directory(entries.into_iter(), &mut directory).unwrap();
    let view = ImageDirectoryView::parse(&directory[..len], 8).unwrap();
    let payload = b"hiddenok";
    let mut names = [0; 6];
    let mut storage = [("", &[][..]); 4];
    let files = bind_directory(&view, payload, &mut names, &mut storage).unwrap();
    assert_eq!(files, &[("/a", &b"ok"[..]), ("/d", b"ok"), ("/e", b"")]);
    assert!(core::ptr::eq(files[0].1, files[1].1));
    assert!(bind_directory(&view, b"short", &mut [0; 6], &mut [("", &[][..]); 3]).is_none());
    assert!(bind_directory(&view, payload, &mut [0; 5], &mut [("", &[][..]); 3]).is_none());
    assert!(bind_directory(&view, payload, &mut [0; 6], &mut [("", &[][..]); 2]).is_none());
}

/// Owned by a private service namespace until its last mapping is withdrawn.
/// File IDs follow the same visible regular-file order as the service.
pub(super) struct RuntimeFiles {
    bytes: [u8; toy_abi::resource_manager_calls::IMPORT_BYTES],
    writable_pages: u64,
    writable_files: u64,
    ipv4: [u8; 4],
    listen_port: u16,
    directory_len: usize,
    used: usize,
}

impl RuntimeFiles {
    pub(super) const EMPTY: Self = Self {
        bytes: [0; toy_abi::resource_manager_calls::IMPORT_BYTES],
        writable_pages: 0,
        writable_files: 0,
        ipv4: [0; 4],
        listen_port: 0,
        directory_len: 0,
        used: 0,
    };

    pub(super) fn install(&mut self, directory: &[u8], payload: &[u8], limits: toy_abi::image_handoff::ImageLimits) -> Option<()> {
        let toy_abi::image_handoff::ImageLimits { writable_pages, writable_files, ipv4, listen_port, .. } = limits;
        if usize::try_from(writable_files).ok()? > toy_abi::guest_layout::RUNTIME_TMPFS_FILES { return None; }
        if writable_pages > toy_abi::guest_layout::RUNTIME_TMPFS_PAGES as u64 { return None; }
        if self.is_mounted() { return None; }
        let view = toy_abi::image_directory::ImageDirectoryView::parse(directory, payload.len() as u64)?;
        if view.regular_files().count() > toy_abi::guest_layout::CMDLINE_BASE { return None; }
        let used = directory.len().checked_add(payload.len())?;
        let (index, contents) = self.bytes.get_mut(..used)?.split_at_mut(directory.len());
        index.copy_from_slice(directory);
        contents.copy_from_slice(payload);
        self.directory_len = directory.len();
        self.writable_pages = writable_pages;
        self.writable_files = writable_files;
        self.ipv4 = ipv4;
        self.listen_port = listen_port.map_or(0, core::num::NonZeroU16::get);
        self.used = used;
        Some(())
    }

    pub(super) fn has_link(&self) -> bool { self.is_mounted() && self.ipv4 != [0; 4] }

    pub(super) fn is_mounted(&self) -> bool { self.used != 0 }

    pub(super) fn file(&self, index: usize) -> Option<ImageFile<'_>> {
        let (directory, payload) = self.bytes[..self.used].split_at(self.directory_len);
        let view = toy_abi::image_directory::ImageDirectoryView::parse(directory, payload.len() as u64)?;
        let file = view.regular_files().nth(index)?;
        let start = usize::try_from(file.offset).ok()?;
        let end = usize::try_from(file.offset.checked_add(file.size)?).ok()?;
        Some((core::str::from_utf8(file.path).ok()?, payload.get(start..end)?))
    }

    // Copy only directory metadata into the service before VM entry.
    pub(super) fn publish_directory(&self, workspace: &[core::sync::atomic::AtomicU8]) {
        use core::sync::atomic::Ordering::Relaxed;
        let bytes = self.directory_len.to_le_bytes().into_iter()
            .chain((self.used - self.directory_len).to_le_bytes())
            .chain(self.writable_pages.to_le_bytes())
            .chain(self.writable_files.to_le_bytes())
            .chain(self.ipv4)
            .chain(self.listen_port.to_le_bytes())
            .chain(self.bytes[..self.directory_len].iter().copied());
        for (target, value) in workspace.iter().zip(bytes) { target.store(value, Relaxed); }
    }

    pub(super) fn clear(&mut self) {
        self.bytes[..self.used].fill(0);
        self.used = 0;
        self.writable_pages = 0;
        self.writable_files = 0;
        self.ipv4 = [0; 4];
        self.listen_port = 0;
        self.directory_len = 0;
    }
}
