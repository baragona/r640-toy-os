// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: guest_layout.ld reserves the storage sections and their aligned symbols.
#![cfg_attr(not(test), allow(unsafe_code))]
// Use spare index space for path bytes at link time, leaving more room
// below the service entry point for the service stack and its guard page.
#[cfg(service_index)]
mod index {
    use crate::file_storage::package::PACKAGE_META as FILES;
    use crate::file_storage::{IndexPart, PackedIndex};
    use crate::shared_memory_mappings::guest_memory_layout::{index_entries, index_path_bytes};
    const PARTS: (&[(&str, u64)], &[(&str, u64)]) = FILES.split_at(index_entries(FILES));

    #[link_section = ".image_index"]
    static FRONT: PackedIndex<{ PARTS.0.len() }, { index_path_bytes(PARTS.0) }> =
        PackedIndex::new(PARTS.0);
    static BACK: PackedIndex<{ PARTS.1.len() }, { index_path_bytes(PARTS.1) }> =
        PackedIndex::new(PARTS.1);
    pub(crate) const INDEX: [IndexPart; 2] = [FRONT.view(), BACK.view()];
}
#[cfg(service_index)]
pub(crate) use index::INDEX;

// Private zero-filled database and rollback journal in the service guest.
#[cfg(role = "service")]
#[cfg_attr(not(test), link_section = ".service_files")]
pub(crate) static DB_FILES: [crate::file_storage::DatabaseFile; 2] = [const { crate::file_storage::DatabaseFile::new() }; 2];

#[cfg(all(role = "service", not(test), not(large_tmpfs)))]
#[link_section = ".temporary_blocks"]
pub(crate) static TEMPORARY_BLOCKS: crate::file_storage::tmpfs_file_storage::TmpfsStorage<{ crate::file_storage::TEMP_BLOCKS }> =
    crate::file_storage::tmpfs_file_storage::TmpfsStorage::empty();

#[cfg(all(role = "service", not(test)))]
pub(crate) fn temporary_blocks() -> &'static crate::file_storage::tmpfs_file_storage::TmpfsStorage<{ crate::file_storage::TEMP_BLOCKS }> {
    #[cfg(not(large_tmpfs))]
    { &TEMPORARY_BLOCKS }
    #[cfg(large_tmpfs)]
    {
        unsafe extern "C" {
            static container_storage: crate::file_storage::tmpfs_file_storage::TmpfsStorage<{ crate::file_storage::TEMP_BLOCKS }>;
        }
        // SAFETY: guest_layout.ld reserves the page-aligned zero-filled segment
        // for this service. Block contains only zero-valid atomics.
        unsafe { &container_storage }
    }
}
