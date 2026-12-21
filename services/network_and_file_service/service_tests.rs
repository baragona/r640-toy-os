// SPDX-License-Identifier: GPL-2.0-only
//! File and descriptor tests under the same launch budget as the monitor mapping tests.
#![forbid(unsafe_code)]
#![allow(dead_code, unused_imports)]
use toy_ipc::{guest_memory_layout, service_request_encoding};
use shared_memory_mappings;
use guest_memory_layout::LAUNCH;
mod open_descriptions;
mod open_files;
mod file_storage;
mod descriptor_layout;
mod ethernet_ipv4_udp;
mod event_loop_descriptors;

/// The monitor checks its mappings against the actual service layout.
pub const TEMP_STORAGE_BYTES: usize = core::mem::size_of::<file_storage::tmpfs_file_storage::TmpfsStorage<{ file_storage::TEMP_BLOCKS }>>();

#[test]
fn immutable_file_checks_access_mode_offset_eof_and_missing_paths() {
    let mut files = open_files::OpenFiles::new();
    let cwd = (-100_i64) as u64;
    let path = b"/etc/passwd";
    assert_eq!(files.open(cwd, path, 1), -30);
    assert_eq!(files.open(cwd, b"/www/missing.txt", 0), -2);
    assert_eq!(files.open(cwd, path, 0x80000), open_files::FILE_FD as i64);
    let mut st = [0xff; service_request_encoding::STAT_BYTES];
    assert_eq!(files.stat(open_files::FILE_FD, b"", 0x1000, &mut st), 0);
    assert_eq!(u32::from_le_bytes(st[24..28].try_into().unwrap()), 0o100444);
    let mut bytes = [0; 64];
    assert_eq!(files.read(open_files::FILE_FD, &mut bytes[..5]), Ok(5));
    let n = files.read(open_files::FILE_FD, &mut bytes[5..]).unwrap() + 5;
    assert_eq!(u64::from_le_bytes(st[48..56].try_into().unwrap()), n as u64);
    assert_eq!(&bytes[..n], b"toy:x:65534:65534:Toy user:/tmp:/bin/sh\n");
    assert_eq!(files.read(open_files::FILE_FD, &mut bytes), Ok(0));
    assert_eq!(files.close(open_files::FILE_FD), 0);
    assert_eq!(files.read(open_files::FILE_FD, &mut bytes), Err(-9));
}

#[test]
fn directory_records_fit_entirely_and_eof_is_stable() {
    let mut files = open_files::OpenFiles::with_test_entries(&[("/www/hello.txt", 35)]);
    let fd = files.open((-100i64) as u64, b"/www", 0x10000) as u64;
    let mut buf = [0; 128];
    assert_eq!(files.entries(fd, &mut buf[..8]), Err(-22));
    let n = files.entries(fd, &mut buf).unwrap();
    let mut names = Vec::new();
    let mut pos = 0;
    while pos < n {
        let size = u16::from_ne_bytes(buf[pos + 16..pos + 18].try_into().unwrap()) as usize;
        assert!(size >= 24 && size % 8 == 0 && pos + size <= n);
        names.push(buf[pos + 19..pos + size].split(|&c| c == 0).next().unwrap());
        pos += size;
    }
    assert_eq!(names, [b".".as_slice(), b"..", b"hello.txt"]);
    assert_eq!(files.entries(fd, &mut buf), Ok(0));
    assert_eq!(files.read(fd, &mut buf), Err(-21));
}

#[test]
fn readonly_file_supports_zip_style_end_relative_seeks() {
    let mut files = open_files::OpenFiles::new();
    let fd = files.open((-100i64) as u64, b"/etc/passwd", 0) as u64;
    let len = b"toy:x:65534:65534:Toy user:/tmp:/bin/sh\n".len() as i64;
    assert_eq!(files.seek(fd, -2, 2), len - 2);
    let mut buf = [0; 2];
    assert_eq!(files.read(fd, &mut buf), Ok(2));
    assert_eq!(&buf, b"h\n");
    assert_eq!(files.seek(fd, -len - 1, 1), -22);
    assert_eq!(files.seek(fd, 100, 0), 100);
    assert_eq!(files.read(fd, &mut buf), Ok(0));
}

#[test]
fn epoll_preserves_the_token_and_drops_watches_when_descriptors_are_reused() {
    let mut events = event_loop_descriptors::EventDescriptors::new();
    let ep = events.create(0) as u64;
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let mut request = [0u8; 12];
    request[..4].copy_from_slice(&1u32.to_le_bytes());
    request[4..].copy_from_slice(&0x123456789abcdef0u64.to_le_bytes());
    assert_eq!(events.ctl(ep, 1, reader, &request, false), 0);
    let mut reply = [0u8; 12];
    assert_eq!(events.wait(ep, &mut reply, |_| 0), 0);
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.wait(ep, &mut reply, |_| 0), 1);
    assert_eq!(reply, request);
    assert_eq!(events.close(reader), 0);
    assert_eq!(events.counter(1, 0), reader as i64);
    assert_eq!(events.wait(ep, &mut reply, |_| 0), 0);
    assert_eq!(events.write(writer, b"x"), -32);
}

#[test]
fn edge_triggered_socket_is_rearmed_after_drain() {
    let mut e = event_loop_descriptors::EventDescriptors::new();
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&0x80000001u32.to_le_bytes());
    assert_eq!(e.ctl(ep, 1, 4, &event, true), 0);
    let mut out = [0; 12];
    assert_eq!(e.wait(ep, &mut out, |_| 1), 1);
    assert_eq!(e.wait(ep, &mut out, |_| 1), 0);
    e.drained(4, 1);
    assert_eq!(e.wait(ep, &mut out, |_| 1), 1);
}

#[test]
fn record_locks_conflict_and_close_releases_the_owner() {
    let mut files = open_files::OpenFiles::new();
    let fd = files.create_temp((-100i64) as u64, b"/tmp/records", 0x42, 0o600).unwrap() as u64;
    let mut lock = [0; 32];
    lock[..2].copy_from_slice(&1i16.to_ne_bytes());
    lock[8..16].copy_from_slice(&0x40000001i64.to_ne_bytes());
    lock[16..24].copy_from_slice(&1i64.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
    files.select_process(1).unwrap();
    let second = files.create_temp((-100i64) as u64, b"/tmp/records", 2, 0o600).unwrap() as u64;
    assert_eq!(files.record_lock(second, false, &mut lock), -11);
    let mut unlock = [0; 32];
    unlock[..2].copy_from_slice(&2i16.to_ne_bytes());
    files.select_process(0).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut unlock), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(second, false, &mut lock), 0);
    assert_eq!(files.record_lock(second, false, &mut unlock), 0);
    files.select_process(0).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
    assert_eq!(files.close(fd), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(second, false, &mut lock), 0);
}
