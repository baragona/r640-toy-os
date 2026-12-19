// SPDX-License-Identifier: GPL-2.0-only
//! Read image companions from the volume that supplied the EFI executable.
// SAFETY: File handles are local to a synchronous read before ExitBootServices.
#![allow(unsafe_code)]

use core::ptr::null_mut;
use uefi_raw::protocol::file_system::{FileAttribute, FileMode, FileProtocolV1, SimpleFileSystemProtocol};
use uefi_raw::{table::boot::BootServices, Handle, Status};

struct OpenFile(*mut FileProtocolV1);

impl Drop for OpenFile {
    fn drop(&mut self) {
        // SAFETY: a successful open transfers one live handle to this guard.
        let close = unsafe { (*self.0).close };
        // SAFETY: the guard closes its handle exactly once while boot services are live.
        let _ = unsafe { close(self.0) };
    }
}

fn success(status: Status) -> Result<(), Status> {
    if status == Status::SUCCESS { Ok(()) } else { Err(status) }
}

impl OpenFile {
    fn root(services: &BootServices, device: Handle) -> Result<Self, Status> {
        let mut interface = null_mut();
        // SAFETY: the caller supplies the current boot device and live services.
        success(unsafe { (services.handle_protocol)(device, &SimpleFileSystemProtocol::GUID, &mut interface) })?;
        let volume = interface.cast::<SimpleFileSystemProtocol>();
        if volume.is_null() { return Err(Status::UNSUPPORTED); }
        // SAFETY: firmware returned this non-null interface for the requested GUID.
        let open_volume = unsafe { (*volume).open_volume };
        let mut root = null_mut();
        // SAFETY: root receives a file handle owned by this scope on success.
        success(unsafe { open_volume(volume, &mut root) })?;
        Self::checked(root)
    }

    fn checked(handle: *mut FileProtocolV1) -> Result<Self, Status> {
        if handle.is_null() { Err(Status::DEVICE_ERROR) } else { Ok(Self(handle)) }
    }

    fn payload(&self, name: &str) -> Result<Self, Status> {
        // Generated companion names are root-relative FAT 8.3 basenames.
        let mut path = [0u16; 14];
        path[0] = u16::from(b'\\');
        if name.is_empty() || name.len() > path.len() - 2 {
            return Err(Status::INVALID_PARAMETER);
        }
        for (unit, byte) in path[1..].iter_mut().zip(name.bytes()) {
            if !byte.is_ascii_alphanumeric() && byte != b'.' {
                return Err(Status::INVALID_PARAMETER);
            }
            *unit = u16::from(byte);
        }
        let mut file = null_mut();
        // SAFETY: self owns an open root directory.
        let open = unsafe { (*self.0).open };
        // SAFETY: path is NUL-terminated UTF-16 and file is a live output pointer.
        success(unsafe { open(self.0, &mut file, path.as_ptr(), FileMode::READ, FileAttribute::empty()) })?;
        Self::checked(file)
    }

    fn read(&mut self, out: &mut [u8]) -> Result<usize, Status> {
        let mut size = out.len();
        // SAFETY: the guard owns the open file.
        let read = unsafe { (*self.0).read };
        // SAFETY: out is exclusively borrowed for the full supplied length.
        success(unsafe { read(self.0, &mut size, out.as_mut_ptr().cast()) })?;
        Ok(size)
    }
}

pub(crate) fn read_payload(services: &BootServices, device: Handle, name: &str, mut out: &mut [u8]) -> Result<(), Status> {
    let root = OpenFile::root(services, device)?;
    let mut file = root.payload(name)?;
    while !out.is_empty() {
        let chunk = out.len().min(1024 * 1024);
        let count = file.read(&mut out[..chunk])?;
        if count == 0 { return Err(Status::LOAD_ERROR); }
        out = out.get_mut(count..).ok_or(Status::LOAD_ERROR)?;
    }
    if file.read(&mut [0])? != 0 { return Err(Status::LOAD_ERROR); }
    Ok(())
}
