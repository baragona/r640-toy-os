// SPDX-License-Identifier: GPL-2.0-only
// Tmpfs sizing: build-time metadata budgets and mount paths for the container's writable temporary directories.
#![forbid(unsafe_code)]

// Inode metadata lives on the service stack. A mounted database used 188
// named files and four anonymous ones before most application tables existed.
// A small writable directory can use a smaller metadata budget without
// changing the byte quota or reserving database-sized tables on the stack.
use crate::shared_memory_mappings::guest_memory_layout::{LAUNCH, tmpfs_directory_count};
pub(crate) const MOUNTED_FILES: usize = crate::shared_memory_mappings::guest_memory_layout::tmpfs_file_count(LAUNCH.container_tmpfs_files, LAUNCH.container_tmpfs_mib);
use toy_abi::guest_layout::RUNTIME_TMPFS_PAGES;
const IMAGE_TEMP_FILES: usize = if RUNTIME_TMPFS_PAGES != 0 {
    toy_abi::guest_layout::RUNTIME_TMPFS_FILES
} else if LAUNCH.container_tmpfs_path.is_some() {
    if crate::shared_memory_mappings::guest_memory_layout::LARGE_SERVICE_STACK { 2 * MOUNTED_FILES } else { MOUNTED_FILES }
} else if crate::shared_memory_mappings::guest_memory_layout::CORE_THREADS > 1 {
    // Writable metadata capacity for concurrent startup handshakes.
    144
} else if LAUNCH.auxiliary.has_fork_group() || LAUNCH.container || LAUNCH.container_runtime_dir.is_some() { 24 }
else { 0 };
// File-operation tests need temporary files even for a read-only guest.
// Keep the image quotas unchanged for ELF layout and mapping checks.
pub(crate) const TEMP_FILES: usize = if cfg!(test) && IMAGE_TEMP_FILES == 0 { 24 } else { IMAGE_TEMP_FILES };
// The builder passes a mount only to its owning service.
pub(crate) fn extra_mount() -> Option<&'static [u8]> {
    LAUNCH.container_tmpfs_path.map(str::as_bytes).filter(|p| !p.is_empty())
}
pub(crate) fn runtime_directory() -> Option<&'static [u8]> {
    LAUNCH.container_runtime_dir.map(str::as_bytes).filter(|path| !path.is_empty())
}
pub(crate) fn directory_key(mut path: &[u8]) -> &[u8] {
    while path.len() > 1 && path.ends_with(b"/") { path = &path[..path.len() - 1]; }
    path
}
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum TmpfsRoot { Temporary, SharedMemory }

impl TmpfsRoot {
    pub(crate) const ALL: [Self; 2] = [Self::Temporary, Self::SharedMemory];

    pub(crate) fn path(self) -> &'static [u8] {
        match self {
            Self::Temporary => b"/tmp",
            Self::SharedMemory => b"/dev/shm",
        }
    }

    // Unlike writable image directories, this mount starts empty.
    pub(crate) fn covers_image(path: &[u8]) -> bool {
        TEMP_FILES != 0 && path.strip_prefix(Self::SharedMemory.path())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
    }

    pub(crate) fn lookup(path: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|root| root.path() == directory_key(path))
    }
}

pub(crate) fn mount_for_child(path: &[u8]) -> Option<&'static [u8]> {
    TmpfsRoot::ALL.into_iter().map(TmpfsRoot::path)
        .chain(extra_mount()).chain(runtime_directory())
        .find(|root| path.strip_prefix(*root).is_some_and(|tail| tail.starts_with(b"/")))
}
// A mounted tree can shard its files across many small cache directories.
pub(crate) const TEMP_DIRS: usize = if LAUNCH.container_tmpfs_path.is_some() {
    tmpfs_directory_count(MOUNTED_FILES, LAUNCH.container_tmpfs_dirs)
} else if TEMP_FILES == 0 { 4 } else if crate::shared_memory_mappings::guest_memory_layout::CORE_THREADS > 1 { 40 } else { 16 };
#[cfg(large_tmpfs)]
pub(crate) const TEMP_BLOCKS: usize = match usize::from_str_radix(LAUNCH.container_tmpfs_mib.expect("CONTAINER_TMPFS_MIB required"), 10) {
    Ok(mib) => mib * 256,
    Err(_) => panic!("invalid tmpfs quota"),
};
#[cfg(not(large_tmpfs))]
pub(crate) const TEMP_BLOCKS: usize = if RUNTIME_TMPFS_PAGES != 0 || IMAGE_TEMP_FILES == 0 { 0 } else { 192 };
pub(crate) const BACKING_BLOCKS: usize = if RUNTIME_TMPFS_PAGES != 0 && !cfg!(large_tmpfs) { RUNTIME_TMPFS_PAGES * 8 } else if cfg!(test) && TEMP_BLOCKS == 0 { 64 } else { TEMP_BLOCKS };
