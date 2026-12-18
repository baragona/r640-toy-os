// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Storage types and sizing shared by the filesystem and guest linker mappings.
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
#[path = "in_memory_database_file.rs"]
mod in_memory_database_file;
#[path = "tmpfs_file_storage.rs"]
pub(crate) mod tmpfs_file_storage;
#[path = "tmpfs.rs"]
pub(crate) mod tmpfs;

pub(crate) use tmpfs::TEMP_BLOCKS;
#[allow(dead_code)]
pub(crate) mod package { include!(env!("WORKLOAD_FILES")); }
pub(crate) const HAS_RAM_FILES: bool = LAUNCH.database_file;
pub(crate) const RAM_FILE_CAPACITY: usize = if HAS_RAM_FILES { 64 * 1024 } else { 0 };
pub(crate) type DatabaseFile = in_memory_database_file::DatabaseStorage<RAM_FILE_CAPACITY>;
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
const FILE_PATH_BYTES: usize = if DIRECTORY_BYTES > 192 { DIRECTORY_BYTES } else { 192 };

#[path = "image_filesystem.rs"]
mod image_filesystem;
pub use image_filesystem::{ImageDirectory, IndexPart};
#[cfg(any(test, service_index))]
pub use image_filesystem::PackedIndex;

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
