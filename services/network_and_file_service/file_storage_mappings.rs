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
pub(crate) fn temporary_blocks() -> &'static crate::file_storage::tmpfs_file_storage::TmpfsStorage<{ crate::file_storage::tmpfs::BACKING_BLOCKS }> {
    #[cfg(not(large_tmpfs))]
    {
        use toy_abi::guest_layout::{RUNTIME_TMPFS_PAGES, SERVICE_DIRECTORY_BYTES};
        use crate::file_storage::{tmpfs::BACKING_BLOCKS, tmpfs_file_storage::TmpfsStorage};

        const _: () = assert!(RUNTIME_TMPFS_PAGES == 0 ||
            size_of::<TmpfsStorage<BACKING_BLOCKS>>() == RUNTIME_TMPFS_PAGES * (4096 + 128));
        let base = if RUNTIME_TMPFS_PAGES != 0 {
            core::ptr::addr_of!(service_directory).cast::<u8>().wrapping_add(SERVICE_DIRECTORY_BYTES)
        } else {
            core::ptr::addr_of!(TEMPORARY_BLOCKS).cast()
        };
        // SAFETY: the runtime pool follows the directory in page-aligned
        // private storage. Otherwise BACKING_BLOCKS equals TEMP_BLOCKS.
        // Both ranges are zeroed before entry and contain only atomics.
        unsafe { &*base.cast::<TmpfsStorage<BACKING_BLOCKS>>() }
    }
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

#[cfg(not(test))]
unsafe extern "C" {
    static mut service_directory: [u8; toy_abi::guest_layout::SERVICE_PRIVATE_BYTES];
}

// Service-private scratch has the same lifetime as this guest. The monitor
// fills the header and directory before entry and never maps the payload here.
#[cfg(not(test))]
mod runtime_directory {
    use core::mem::{MaybeUninit, size_of};
    use core::sync::atomic::{AtomicBool, Ordering};
    use crate::file_storage::{DirectoryStorage, ImageDirectory, SpecialEntry};
    use toy_abi::{guest_layout::SERVICE_DIRECTORY_BYTES, image_directory::{ImageDirectoryView, ROW_BYTES},
        resource_manager_calls::IMPORT_BYTES};

    const ENTRIES: usize = IMPORT_BYTES / ROW_BYTES;

    #[repr(C)]
    struct DirectoryWorkspace {
        length: usize,
        payload_bytes: u64,
        writable_pages: u64,
        writable_files: usize,
        ipv4: [u8; 4],
        listen_port: u16,
        directory: [u8; IMPORT_BYTES],
        paths: [u8; IMPORT_BYTES + 2 * ENTRIES],
        special: [MaybeUninit<SpecialEntry>; ENTRIES],
        links: [MaybeUninit<(&'static [u8], &'static [u8])>; ENTRIES],
        files: [MaybeUninit<(&'static str, u64)>; ENTRIES],
        directories: [MaybeUninit<(usize, &'static str)>; ENTRIES],
        executables: [MaybeUninit<&'static str>; ENTRIES],
    }

    const _: () = assert!(size_of::<DirectoryWorkspace>() <= SERVICE_DIRECTORY_BYTES);

    fn initialize<T: Copy>(items: &mut [MaybeUninit<T>], value: T) -> &mut [T] {
        for item in &mut *items { item.write(value); }
        // SAFETY: every element was initialized above with a valid T.
        unsafe { items.assume_init_mut() }
    }

    pub(crate) fn take_directory() -> Option<(ImageDirectory, u64, usize)> {
        static TAKEN: AtomicBool = AtomicBool::new(false);
        assert!(!TAKEN.swap(true, Ordering::Relaxed));
        let location = core::ptr::addr_of_mut!(super::service_directory).cast::<DirectoryWorkspace>();
        // SAFETY: the linker reserves this aligned workspace at the beginning
        // of private service storage, below the stack. Only integers and bytes
        // need initialization at entry. TAKEN makes this borrow unique.
        let workspace = unsafe { &mut *location };
        if workspace.length == 0 { return None; }
        crate::ethernet_ipv4_udp::set_local_ipv4(workspace.ipv4);
        crate::ethernet_ipv4_udp::set_listen_port(workspace.listen_port);
        let directory = ImageDirectoryView::parse(
            &workspace.directory[..workspace.length], workspace.payload_bytes,
        ).expect("invalid service directory");
        let storage = DirectoryStorage {
            paths: &mut workspace.paths,
            special: initialize(&mut workspace.special, SpecialEntry::default()),
            links: initialize(&mut workspace.links, (b"", b"")),
            files: initialize(&mut workspace.files, ("", 0)),
            directories: initialize(&mut workspace.directories, (0, "")),
            executables: initialize(&mut workspace.executables, ""),
        };
        Some((storage.mount(&directory, b"/").expect("invalid image metadata"), workspace.writable_pages, workspace.writable_files))
    }
}

#[cfg(not(test))]
pub(crate) use runtime_directory::take_directory;
