// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Storage types and sizing shared by the filesystem and guest linker mappings.
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
use crate::shared_memory_mappings::guest_memory_layout::PROCESS_TABLES;
#[path = "in_memory_database_file.rs"]
mod in_memory_database_file;
#[path = "tmpfs_file_storage.rs"]
pub(crate) mod tmpfs_file_storage;
#[path = "tmpfs.rs"]
pub(crate) mod tmpfs;

pub(crate) use tmpfs::TEMP_BLOCKS;
#[allow(dead_code)]
pub(crate) mod package { include!(env!("WORKLOAD_FILES")); }
pub(crate) const SQLITE_FILES: bool = matches!(LAUNCH.linux_executable.expect("LINUX_EXECUTABLE required").as_bytes(), b"sqlite3")
    || LAUNCH.database_file;
pub(crate) const RAM_FILE_CAPACITY: usize = if SQLITE_FILES { 64 * 1024 } else { 0 };
pub(crate) type DatabaseFile = in_memory_database_file::DatabaseStorage<RAM_FILE_CAPACITY>;
// Hardware backing is in the owning service VM's private zero-filled ELF
// segments. Host fixtures own allocations with the same layout.
#[cfg(not(test))]
pub(crate) type FileBacking<T> = &'static T;
#[cfg(test)]
pub(crate) type FileBacking<T> = Box<T>;

// Store full paths up to the syscall copy limit. Smaller images keep their
// original per-entry allocations unless the workload requests longer paths.
pub(crate) const DIRECTORY_BYTES: usize = crate::shared_memory_mappings::guest_memory_layout::budget(
    LAUNCH.container_tmpfs_path_bytes, 112, 256);
const _: () = assert!(DIRECTORY_BYTES >= 112);
const FILE_PATH_BYTES: usize = if DIRECTORY_BYTES > 192 { DIRECTORY_BYTES } else { 192 };

// Record locks are per process. Size the bitmap to the descriptor tables
// instead of making a machine word the limit on concurrent children.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct LockOwners([u8; PROCESS_TABLES.div_ceil(8)]);

impl LockOwners {
    pub(crate) const EMPTY: Self = Self([0; PROCESS_TABLES.div_ceil(8)]);

    pub(crate) fn set(&mut self, process: usize, held: bool) {
        let bit = 1 << (process % 8);
        let byte = &mut self.0[process / 8];
        if held { *byte |= bit; } else { *byte &= !bit; }
    }

    pub(crate) fn other(mut self, process: usize) -> Option<u32> {
        self.set(process, false);
        let i = self.0.iter().position(|&b| b != 0)?;
        Some(i as u32 * 8 + self.0[i].trailing_zeros())
    }
}
pub(crate) const WAL_LOCKS: usize = 9;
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
