// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Storage types and sizing shared by the filesystem and guest linker mappings.
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
pub(crate) mod tmpfs_file_storage;
pub(crate) mod tmpfs;

pub(crate) use tmpfs::TEMP_BLOCKS;

pub(crate) fn is_file_page_mapped(page: usize) -> bool {
    use crate::shared_memory_mappings::{SharedMappings, guest_memory_layout::SOCKET_ENDPOINTS};
    SharedMappings::socket_endpoint(page % SOCKET_ENDPOINTS)
        .socket_control()
        .mapped_files()[page / SOCKET_ENDPOINTS]
        .load(core::sync::atomic::Ordering::Acquire) != 0
}

#[allow(dead_code)]
pub(crate) mod package { include!(env!("WORKLOAD_FILES")); }
// Hardware backing is in the owning service VM's private zero-filled ELF
// segments. Host fixtures own allocations with the same layout.
#[cfg(not(test))]
pub(crate) type FileBacking<T> = &'static T;
#[cfg(test)]
pub(crate) type FileBacking<T> = Box<T>;

// Store full paths up to the syscall copy limit. Smaller images keep their
// original per-entry allocations unless the workload requests longer paths.
pub(crate) const DIRECTORY_BYTES: usize = LAUNCH.container_tmpfs_path_bytes.resolve(112, 256);
const _: () = assert!(DIRECTORY_BYTES >= 112);
// A memfd label has a seven-byte proc prefix and up to 249 name bytes.
const FILE_PATH_BYTES: usize = 256;

mod image_filesystem;
pub(crate) use image_filesystem::{DirectoryStorage, ImageDirectory, SpecialEntry};

pub(crate) fn in_tree(path: &[u8], root: &[u8]) -> bool {
    path.strip_prefix(root).is_some_and(|tail| tail.is_empty() || tail.starts_with(b"/"))
}

pub(crate) fn rebase(name: &mut [u8], len: &mut usize, source: &[u8], dest: &[u8], apply: bool) -> bool {
    if !in_tree(&name[..*len], source) { return true; }
    let end = dest.len() + (*len - source.len());
    if end > name.len() { return false; }
    if apply {
        name.copy_within(source.len()..*len, dest.len());
        name[..dest.len()].copy_from_slice(dest);
        *len = end;
    }
    true
}
