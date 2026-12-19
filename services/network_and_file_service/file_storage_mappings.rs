// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: guest_layout.ld reserves the storage sections and their aligned symbols.
#![cfg_attr(not(test), allow(unsafe_code))]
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
