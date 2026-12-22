// SPDX-License-Identifier: GPL-2.0-only
// Host unit tests for open_files.rs: open, stat, directories, tmpfs, rename and descriptor behavior.
#![forbid(unsafe_code)]
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
use super::*;

struct NoSocketPaths;

impl SocketPaths for NoSocketPaths {
    fn named_paths(&self) -> impl Iterator<Item = (usize, &[u8])> {
        core::iter::empty()
    }
}

#[test]
fn ordinary_files_can_use_the_entire_descriptor_budget() {
    let mut files = OpenFiles::new();
    let mut handles = Vec::new();
    for _ in 0..crate::descriptor_layout::N {
        let fd = files.open(u64::from(AT_FDCWD), b"/dev/null", 0);
        assert!(fd >= 0, "failed after {} opens: {fd}", handles.len());
        handles.push(fd as u64);
    }
    for fd in handles {
        assert_eq!(files.close(fd), 0);
    }
}

#[test]
fn readlink_distinguishes_missing_and_packaged_executables() {
    for (entries, expected) in [(&[("/python", 1)][..], -22), (&[][..], -2)] {
        let files = OpenFiles::with_test_entries(entries);
        assert_eq!(files.readlink(b"/python"), expected);
    }
}

#[test]
fn packaged_stat_preserves_the_linux_record_layout() {
    let mut files = OpenFiles::new();
    let mut record = [0xff; 144];
    assert_eq!(files.readlink(b""), -2);
    for (index, (_, data)) in package::FILES.iter().enumerate() {
        let name = package::FILES[index].0.as_bytes();
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0x80000), Some(Ok(index as u64)));
        // Ruby opens its script with O_RDONLY | O_CLOEXEC | O_NONBLOCK.
        let link = package::IMAGE_LINKS.binary_search_by_key(&name, |&(path, _)| path);
        let nofollow = if link.is_ok() { Err(-40) } else { Ok(index as u64) };
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0xa0000), Some(nofollow));
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0x80800), Some(Ok(index as u64)));
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 0x80802), Some(Err(-13)));
        assert_eq!(files.package_open(u64::from(AT_FDCWD), name, 2), Some(Err(-13)));
        assert_eq!(files.package_open(3, name, 0), None);
        if let Ok(i) = link {
            let target = package::IMAGE_LINKS[i].1;
            let mut out = vec![0; target.len()];
            assert_eq!(files.link_target(name, &mut out), Some(target.len()));
            assert_eq!(out, target);
        } else {
            assert_eq!(files.readlink(name), -22);
        }
        assert_eq!(files.package_stat(index as u64, &mut record), 0);
        let mut expected = [0u8; 144];
        expected[..8].copy_from_slice(&2u64.to_le_bytes());
        expected[8..16].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        expected[16..24].copy_from_slice(&1u64.to_le_bytes());
        let mode = if name == package::EXECUTABLE_PATH
            || package::EXECUTABLES.iter().any(|path| path.as_bytes() == name)
            || !crate::shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() && crate::shared_memory_mappings::guest_memory_layout::FORK_VM_COUNT != 0 && package::FORK_PROGRAMS.iter()
            .any(|&(path, _)| path.as_bytes() == name) { 0o100555u32 } else { 0o100444 };
        assert_eq!(files.access(u64::from(AT_FDCWD), name, 5), if mode == 0o100555 { 0 } else { -13 });
        assert_eq!(files.access(u64::from(AT_FDCWD), name, 2), 0);
        expected[24..28].copy_from_slice(&mode.to_le_bytes());
        expected[48..56].copy_from_slice(&(data.len() as u64).to_le_bytes());
        expected[56..64].copy_from_slice(&4096u64.to_le_bytes());
        assert_eq!(record, expected);
        let end = u32::try_from(data.len()).unwrap();
        assert_eq!(files.package_seek_position(index, 0, 0, 2), Ok(end));
        assert_eq!(files.package_seek_position(index, 4, -3, 1), Ok(1));
        assert_eq!(files.package_seek_position(index, 0, -1, 0), Err(-22));
        assert_eq!(files.package_seek_position(index, u32::MAX, 1, 1), Err(-75));
    }
    assert_eq!(files.package_stat(package::FILES.len() as u64, &mut record), -9);
}

#[test]
fn stat_reports_implicit_packaged_directories_at_component_boundaries() {
    let mut files = OpenFiles::new();
    let Some((path, _)) = package::PACKAGE_META.iter().find(|(p, _)| {
        p.rsplit_once('/').is_some_and(|(parent, _)| parent.len() > 1 && FileNode::lookup(parent.as_bytes()).is_none())
    }) else { return };
    let (parent, leaf) = path.rsplit_once('/').unwrap();
    let back = parent.rsplit('/').next().unwrap();
    let rpath = format!("{parent}/../{back}/{leaf}");
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.package_open(cwd, rpath.as_bytes(), 0), files.package_open(cwd, path.as_bytes(), 0));
    for bad in [format!("{path}/../{leaf}"), format!("{parent}/missing-component/../{leaf}")] {
        assert_eq!(files.package_open(cwd, bad.as_bytes(), 0), None);
    }
    let fd = files.open(cwd, parent.as_bytes(), 0x10000);
    assert!(fd >= FILE_FD as i64);
    let mut names = std::collections::BTreeSet::new();
    let mut entries = [0u8; 320];
    loop {
        let n = files.entries(fd as u64, &mut entries).unwrap();
        if n == 0 { break; }
        let mut offset = 0;
        while offset < n {
            let record = &entries[offset..n];
            let len = u16::from_le_bytes(record[16..18].try_into().unwrap()) as usize;
            let name = record[19..len].split(|&b| b == 0).next().unwrap();
            assert!(names.insert(name.to_vec()));
            offset += len;
        }
    }
    assert!(names.contains(b".".as_slice()) && names.contains(b"..".as_slice()));
    assert!(names.contains(leaf.as_bytes()));
    assert_eq!(files.close(fd as u64), 0);
    let mut stat = [0; 144];
    for name in [parent.to_string(), format!("{parent}/")] {
        assert_eq!(files.stat(u64::from(AT_FDCWD), name.as_bytes(), 0x100, &mut stat), 0);
        let link = package::IMAGE_LINKS.iter().any(|&(path, _)| path == name.as_bytes());
        let mode = if link { 0o120777 } else { 0o40555 };
        assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), mode);
    }
    let absent = format!("{parent}-absent");
    assert_eq!(files.stat(u64::from(AT_FDCWD), absent.as_bytes(), 0, &mut stat), -2);
}

#[test]
fn independent_append_descriptors_write_at_the_current_end() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/log";
    let a = files.create_temp(cwd, path, 0x441, 0o644).unwrap() as u64;
    let b = files.create_temp(cwd, path, 0x402, 0).unwrap() as u64;
    assert_eq!(files.write(a, b"a"), Ok(1));
    assert_eq!(files.write(b, b"b"), Ok(1));
    assert_eq!(files.write(a, b"c"), Ok(1));
    let mut bytes = [0; 3];
    assert_eq!(files.pread(b, 0, &mut bytes), Ok(3));
    assert_eq!(&bytes, b"abc");
}

#[test]
fn client_can_reopen_a_runtime_file_for_nonblocking_reads() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/runtime.log";
    let writer = files.create_temp(cwd, path, 0x41, 0o600).unwrap() as u64;
    assert_eq!(files.write(writer, b"ready"), Ok(5));
    let reader = files.create_temp(cwd, path, 0x800, 0).unwrap();
    assert!(reader >= 0, "nonblocking open returned {reader}");
    let mut bytes = [0; 5];
    assert_eq!(files.read(reader as u64, &mut bytes), Ok(5));
    assert_eq!(&bytes, b"ready");
    assert_eq!(files.status_flags(reader as u64).unwrap() & 0x800, 0x800);
}

#[test]
fn runtime_pid_file_has_two_paths_and_is_separate_from_tmp() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let fd = files.create_temp(cwd, b"/var/run/service.pid", 0x42, 0o644).unwrap() as u64;
    assert_eq!(files.pwrite(fd, 0, b"32"), Ok(2));
    assert_eq!(files.write(fd, b"4"), Ok(1));
    let reader = files.create_temp(cwd, b"/run/service.pid", 0, 0).unwrap() as u64;
    let mut contents = [0; 2];
    assert_eq!(files.read(reader, &mut contents), Ok(2));
    assert_eq!(&contents, b"42");
    assert_eq!(files.create_temp(cwd, b"/tmp/service.pid", 0, 0), None);
    assert_eq!(files.unlink(b"/run/service.pid"), 0);
    assert_eq!(files.create_temp(cwd, b"/var/run/service.pid", 0, 0), None);
}

#[test]
fn configuration_in_subdirectory_can_be_created_truncated_and_reopened() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/server/runtime.conf";
    let flags = 0x80241; // O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC
    assert_eq!(files.mkdir(b"/tmp/server", 0o700), 0);
    let fd = files.create_temp(cwd, path, flags, 0o644).unwrap();
    assert_eq!(fd as u64, FILE_FD);
    assert_eq!(files.fchmod(fd as u64, 0o640), 0);
    let mut stat = [0; 144];
    assert_eq!(files.stat(cwd, path, 0, &mut stat), 0);
    assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), 0o100640);
    assert_eq!(files.write(fd as u64, &[42; 6476]), Ok(6476));
    assert_eq!(files.read(fd as u64, &mut [0]), Err(-9));
    assert_eq!(files.close(fd as u64), 0);
    let reader = files.create_temp(cwd, path, 0, 0).unwrap() as u64;
    assert_eq!(files.read(reader, &mut [0; 4]), Ok(4));
    assert_eq!(files.create_temp(cwd, path, flags, 0o600), Some(fd + 1));
    assert_eq!(files.read(reader, &mut [0]), Ok(0));
}

#[test]
fn whole_file_write_lock_is_owned_by_the_process() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let fd = files.create_temp(cwd, b"/tmp/lock-test", 0x42, 0o600).unwrap() as u64;
    let mut lock = [0; 32];
    lock[..2].copy_from_slice(&1i16.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock), -11);
    let mut unlock = [0; 32];
    unlock[..2].copy_from_slice(&2i16.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut unlock), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock), -11);
    files.select_process(0).unwrap();
    let alias = files.duplicate(fd, 0, false) as u64;
    assert_eq!(files.close(alias), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
    files.drop_process_files();
    files.select_process(0).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
}

#[test]
fn unnamed_tmpfs_files_are_independent_and_reusable() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let flags = O_TMPFILE | 2 | 0x80000;
    let first = u64::try_from(files.create_temp(cwd, b"/tmp/", flags, 0o600).unwrap()).unwrap();
    let second = u64::try_from(files.create_temp(cwd, b"/tmp", flags, 0o600).unwrap()).unwrap();
    let mut stat = [0; 144];
    assert_eq!(files.stat(first, b"", AT_EMPTY_PATH, &mut stat), 0);
    assert_eq!(&stat[16..24], &[0; 8]);
    assert_eq!(files.write(first, b"first"), Ok(5));
    assert_eq!(files.read(second, &mut [0]), Ok(0));
    assert_eq!(files.seek(first, 0, 0), 0);
    let mut data = [0; 5];
    assert_eq!(files.read(first, &mut data), Ok(5));
    assert_eq!(&data, b"first");
    assert_eq!(files.close(first), 0);
    assert_eq!(files.close(second), 0);
    for _ in 0..=TEMP_FILES {
        let fd = files.create_temp(cwd, b"/tmp", flags, 0o600).unwrap();
        assert_eq!(files.close(u64::try_from(fd).unwrap()), 0);
    }
}

#[test]
fn unlinked_temporary_inode_and_cursor_survive_fork() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let name = b"/tmp/heartbeat";
    // Importers probe optional source files under HOME using O_RDONLY | O_CLOEXEC.
    let read_flags = 0x80000;
    assert_eq!(files.create_temp(cwd, name, read_flags, 0), None);
    assert_eq!(files.open(cwd, name, read_flags), -2);
    let flags = 0x20000 | 0xc2;
    let fd = files.create_temp(cwd, name, flags, 0o600).unwrap() as u64;
    assert_eq!(fd, FILE_FD);
    assert_eq!(files.create_temp(cwd, name, flags, 0o600), Some(-17));
    files.write(fd, b"abc").unwrap();
    assert_eq!(files.unlink(name), 0);
    assert_eq!(files.unlink(name), -2);
    files.inherit(DescriptorFork::new(0, 3).unwrap());
    files.select_process(3).unwrap();
    assert_eq!(files.seek(fd, 0, 0), 0);
    let mut buf = [0u8; 1];
    assert_eq!(files.read(fd, &mut buf), Ok(1));
    assert_eq!(&buf, b"a");
    let mut times = [0; 32];
    times[16..24].copy_from_slice(&19i64.to_le_bytes());
    assert_eq!(files.update_file_time(fd, None, &times), 0);
    assert_eq!(files.close(fd), 0);
    files.select_process(0).unwrap();
    assert_eq!(files.read(fd, &mut buf), Ok(1));
    assert_eq!(&buf, b"b");
    let mut stat = [0; 144];
    assert_eq!(files.stat(fd, b"", AT_EMPTY_PATH, &mut stat), 0);
    assert_eq!(&stat[88..96], &19i64.to_le_bytes());
    assert_eq!(files.close(fd), 0);
}

#[test]
fn proc_listing_resumes_after_an_earlier_process_exits() {
    let mut files = OpenFiles::new();
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/proc", 0x10000)).unwrap();
    let mut read = |pids: &[u32], out: &mut [u8]| {
        files.directory_entries(fd, out, core::iter::empty(), core::iter::empty(), pids)
    };
    let mut buf = [0; 32];
    let live = [1, 78, 0, 78, 12345];
    assert_eq!(read(&live, &mut buf[..8]), Err(-22));
    for expected in [b".".as_slice(), b"..", b"1", b"78"] {
        assert_eq!(read(&live, &mut buf), Ok(24));
        assert_eq!(buf[19..].split(|&b| b == 0).next().unwrap(), expected);
    }
    assert_eq!(read(&[1, 0, 0, 0, 12345], &mut buf), Ok(32));
    assert_eq!(&buf[19..25], b"12345\0");
}

#[test]
fn service_restart_restores_the_image_working_directory() {
    let mut files = OpenFiles::new();
    let cwd = package::WORKING_DIRECTORY;
    assert_eq!(files.directory(), cwd);
    assert_eq!(files.change_directory(b"/"), 0);
    assert_eq!(files.change_directory(cwd), 0);
    assert_eq!(files.change_directory(b"/tmp"), 0);
    files.reset_process(0).unwrap();
    assert_eq!(files.directory(), cwd);
}

#[test]
fn removed_child_cwd_cannot_follow_reused_directory_entry() {
    let mut files = OpenFiles::new();
    let events = NoSocketPaths;
    let path = b"/tmp/project";
    assert_eq!(files.mkdir(path, 0o700), 0);
    assert_eq!(files.change_directory(path), 0);
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    assert_eq!(files.change_directory(b".."), 0);
    assert_eq!(files.directory(), b"/tmp");
    assert_eq!(files.process_directory(1), Some(path.as_slice()));
    assert_eq!(files.remove_directory(path, &events), 0);
    assert_eq!(files.mkdir(path, 0o700), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.process_directory(1), None);
    assert_eq!(files.change_directory(b".."), -2);
    assert_eq!(files.change_directory(b"missing/.."), -2);
    assert!(files.directory().is_empty());
    assert_eq!(files.change_directory(path), 0);
    assert_eq!(files.directory(), path);
    files.reset_process(1).unwrap();
    assert_eq!(files.remove_directory(path, &events), 0);
}

#[test]
fn child_inherits_directory_and_can_change_it_independently() {
    let mut files = OpenFiles::with_test_entries(&[("/www/hello.txt", 35)]);
    assert_eq!(files.change_directory(b"/www"), 0);
    assert_eq!(files.change_directory(b"hello.txt/.."), -20);
    assert_eq!(files.change_directory(b"missing/.."), -2);
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.directory(), b"/www");
    assert_eq!(files.change_directory(b"./../.."), 0);
    assert_eq!(files.directory(), b"/");
    files.select_process(0).unwrap();
    assert_eq!(files.directory(), b"/www");
}

#[test]
fn access_checks_existence_and_executable_discovery() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/tool";
    assert_eq!(files.access(cwd, path, 0), -2);
    let fd = files.create_temp(cwd, path, 0x42, 0).unwrap();
    assert!(fd >= 0);
    assert_eq!(files.access(cwd, path, 6), 0);
    assert_eq!(files.access(cwd, path, 1), -13);
    assert_eq!(files.access(cwd, path, 8), -22);
    for mode in [0o001, 0o010, 0o100] {
        assert_eq!(files.fchmod(fd as u64, mode), 0);
        assert_eq!(files.access(cwd, path, 7), 0);
    }
    assert_eq!(files.close(fd as u64), 0);
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.access(cwd, path, 6), -2);
}

#[test]
fn temporary_directory_mode_survives_duplicate_mkdir() {
    let mut files = OpenFiles::new();
    let path = b"/tmp/runtime";
    files.umask(0o027);
    assert_eq!(files.mkdir(path, 0o777), 0);
    assert_eq!(files.mkdir(path, 0o700), -17);
    let mut stat = [0; 144];
    assert_eq!(files.stat(AT_FDCWD.into(), path, 0, &mut stat), 0);
    assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), 0o40750);
}

#[test]
fn temporary_working_directory_supports_chmod_and_nested_logs() {
    let mut files = OpenFiles::new();
    assert_eq!(FileNode::Tmpfs(TmpfsRoot::Temporary).mode(), 0o41777);
    assert_eq!(files.mkdir(b"/tmp/service/logs", 0o755), -2);
    assert_eq!(files.mkdir(b"/tmp/service", 0o700), 0);
    assert_eq!(files.chmod_path(b"/tmp/service", 0o755), Some(0));
    assert_eq!(files.chown_path(b"/tmp/service", 65534, u32::MAX), 0);
    assert_eq!(files.chown_path(b"/tmp/service", 0, 65534), -1);
    assert_eq!(files.chown_path(b"/tmp/missing", 65534, 65534), -2);
    assert_eq!(files.mkdir(b"/tmp/service/logs", 0o700), 0);
    assert_eq!(files.mkdir(b"/tmp/service/../outside", 0o700), -2);
    let mut stat = [0; 144];
    for (path, mode) in [(b"/tmp/service".as_slice(), 0o40755u32), (b"/tmp/service/logs", 0o40700)] {
        assert_eq!(files.stat(AT_FDCWD.into(), path, 0, &mut stat), 0);
        assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), mode);
    }
}

#[test]
fn replacing_a_fork_vm_releases_only_that_fork_vms_record_locks() {
    let mut files = OpenFiles::new();
    let parent = 0;
    let fork_vm = PROCESS_TABLES - 1;
    let inode = FileNode::Temporary(0).inode();
    let check = |files: &mut OpenFiles, owner, start: u64, query| {
        let mut bytes = [0; 32];
        bytes[0] = u8::from(query || start != 2);
        bytes[8..16].copy_from_slice(&start.to_ne_bytes());
        bytes[16] = 1;
        assert_eq!(files.locks.apply(inode, owner, query, &mut bytes), 0);
        (bytes[0], u32::from_ne_bytes(bytes[24..28].try_into().unwrap()))
    };
    check(&mut files, parent, 2, false);
    check(&mut files, fork_vm, 2, false);
    check(&mut files, fork_vm, 3, false);
    check(&mut files, parent, 4, false);
    assert_eq!(check(&mut files, parent, 2, true), (0, fork_vm as u32 + 1));
    assert_eq!(check(&mut files, fork_vm, 2, true), (0, 1));
    files.inherit(DescriptorFork::new(parent, fork_vm).unwrap());
    assert_eq!(check(&mut files, parent, 2, true).0, 2);
    assert_eq!(check(&mut files, fork_vm, 2, true), (0, 1));
    assert_eq!(check(&mut files, parent, 3, true).0, 2);
    assert_eq!(check(&mut files, fork_vm, 4, true), (1, 1));
}

#[test]
fn temporary_file_survives_closing_all_process_descriptors() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.open(cwd, b"/db", 0), -2);
    let fd = files.create_temp(cwd, b"/tmp/records", 0x42, 0o600).unwrap();
    let fd = u64::try_from(fd).unwrap();
    assert_eq!(files.pwrite(fd, 0, b"record"), Ok(6));
    assert_eq!(files.close(fd), 0);
    files.select_process(3).unwrap();
    let reader = u64::try_from(files.create_temp(cwd, b"/tmp/records", 0, 0).unwrap()).unwrap();
    let mut data = [0; 6];
    assert_eq!(files.pread(reader, 0, &mut data), Ok(6));
    assert_eq!(&data, b"record");
}

#[test]
fn urandom_reads_partial_words_and_reports_character_device() {
    let mut files = OpenFiles::new();
    let fd = files.open(u64::from(AT_FDCWD), b"/dev/urandom", 0x80000);
    assert!(fd >= 0);
    let mut stat = [0; 144];
    assert_eq!(files.stat(fd as u64, b"", AT_EMPTY_PATH, &mut stat), 0);
    assert_eq!(u32::from_le_bytes(stat[24..28].try_into().unwrap()), 0o20444);
    let mut bytes = [0xab; 19];
    assert_eq!(files.read(fd as u64, &mut bytes[1..18]), Ok(17));
    assert_eq!((bytes[0], bytes[18]), (0xab, 0xab));
    assert_eq!(files.read(fd as u64, &mut []), Ok(0));
}

#[test]
fn concurrent_fork_vm_spawn_files_remain_readable_after_close() {
    if crate::shared_memory_mappings::guest_memory_layout::FORK_VM_COUNT == 0 { return; }
    let mut files = OpenFiles::new();
    let (fork_vms, steps) = if crate::shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() { (1, 16) } else { (2, 64) };
    for fork_vm in 0..fork_vms {
        for step in 0..steps {
            let path = format!("/tmp/worker-{fork_vm}-arg-{step}");
            let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0xc2, 0o600).unwrap();
            assert!(fd >= 0);
            let size = if step % 4 == 0 { 513 } else { 1 };
            assert_eq!(files.write(fd as u64, &[step; 513][..size]), Ok(size));
            assert_eq!(files.close(fd as u64), 0);
        }
    }
    for fork_vm in 0..fork_vms {
        let last = steps - 1;
        let path = format!("/tmp/worker-{fork_vm}-arg-{last}");
        let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0, 0).unwrap();
        let mut byte = [0];
        assert_eq!(files.read(fd as u64, &mut byte), Ok(1));
        assert_eq!(byte, [last]);
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn passenger_instance_files_share_the_temporary_storage_budget() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    for dir in ["/tmp/passenger.test", "/tmp/passenger.test/agents.s", "/tmp/passenger.test/apps.s",
                "/tmp/passenger.test/web_server_info", "/tmp/passenger.test/spawn"] {
        assert_eq!(files.mkdir(dir.as_bytes(), 0o700), 0);
    }
    let names = ["properties.json", "lock", "watchdog.pid", "core.pid", "full_admin_password.txt",
                 "creation_finalized", "web_server_info/control_process.pid", "read_only_admin_password.txt"];
    for (index, name) in names.iter().enumerate() {
        let path = format!("/tmp/passenger.test/{name}");
        let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0);
        assert_eq!(files.write(fd as u64, &[index as u8]), Ok(1));
        assert_eq!(files.close(fd as u64), 0);
    }
    for (index, name) in names.iter().enumerate() {
        let path = format!("/tmp/passenger.test/{name}");
        let fd = files.create_temp(u64::from(AT_FDCWD), path.as_bytes(), 0, 0).unwrap();
        let mut byte = [0xff];
        assert_eq!(files.read(fd as u64, &mut byte), Ok(1));
        assert_eq!(byte, [index as u8]);
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn flock_follows_open_file_descriptions_through_fork_and_last_close() {
    if TEMP_FILES == 0 { return; }
    let mut f = OpenFiles::new();
    let path = b"/tmp/lock";
    let a = f.create_temp(u64::from(AT_FDCWD), path, 0x42, 0o600).unwrap() as u64;
    assert_eq!(f.flock(a, 2).0, 0);
    f.inherit(DescriptorFork::new(0, 1).unwrap());
    assert_eq!(f.close(a), 0);
    let b = f.create_temp(u64::from(AT_FDCWD), path, 2, 0).unwrap() as u64;
    assert_eq!(f.flock(b, 1 | 4).0, -11);
    f.select_process(1).unwrap();
    assert_eq!(f.flock(a, 1).0, 0);
    f.select_process(0).unwrap();
    assert_eq!(f.flock(b, 1).0, 0);
    assert_eq!(f.flock(b, 2 | 4).0, -11);
    f.select_process(1).unwrap();
    assert_eq!(f.close(a), 0);
    f.select_process(0).unwrap();
    assert_eq!(f.flock(b, 2).0, 0);
    assert_eq!(f.flock(b, 8).0, 0);
}

#[test]
fn separate_image_roots_have_their_own_names_lengths_and_working_directory() {
    let a = OpenFiles::for_image(ImageDirectory { special: &[], links: &[], executables: &[], files: &[("/first/file", 7)], empty_dirs: &[], cwd: b"/first" }, WritableStorage::new());
    let b = OpenFiles::for_image(ImageDirectory { special: &[], links: &[], executables: &[], files: &[("/second/file", 19)], empty_dirs: &[], cwd: b"/second" }, WritableStorage::new());
    for (root, own, other, directory, length) in [
        (&a, b"/first/file".as_slice(), b"/second/file".as_slice(), b"/first".as_slice(), 7),
        (&b, b"/second/file".as_slice(), b"/first/file".as_slice(), b"/second".as_slice(), 19),
    ] {
        assert_eq!(root.directory(), directory);
        assert_eq!(root.package_open(u64::from(AT_FDCWD), own, 0), Some(Ok(0)));
        assert_eq!(root.package_open(u64::from(AT_FDCWD), other, 0), None);
        assert_eq!(root.package_seek_position(0, 0, 0, 2), Ok(length));
    }
}

#[test]
fn two_filesystems_can_write_the_same_path_independently() {
    let cwd = u64::from(AT_FDCWD);
    let mut first = OpenFiles::new();
    let mut second = OpenFiles::new();
    let mut surviving = Vec::new();
    for path in [b"/tmp/main".as_slice(), b"/tmp/journal", b"/tmp/same"] {
        let open = |files: &mut OpenFiles| -> u64 {
            let fd = files.create_temp(cwd, path, 0x42, 0o600).unwrap();
            u64::try_from(fd).unwrap()
        };
        let a = open(&mut first);
        let b = open(&mut second);
        assert_eq!(first.pwrite(a, 0, b"one"), Ok(3));
        assert_eq!(second.pwrite(b, 0, b"two"), Ok(3));
        let mut data = [0; 3];
        assert_eq!(first.pread(a, 0, &mut data), Ok(3));
        assert_eq!(&data, b"one");
        assert_eq!(first.close(a), 0);
        assert_eq!(second.pread(b, 0, &mut data), Ok(3));
        assert_eq!(&data, b"two");
        surviving.push(b);
    }
    drop(first);
    for fd in surviving {
        let mut data = [0; 3];
        assert_eq!(second.pread(fd, 0, &mut data), Ok(3));
        assert_eq!(&data, b"two");
        assert_eq!(second.close(fd), 0);
    }
}

#[test]
fn temporary_descriptor_supports_sparse_database_sized_offsets() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/sparse", 0x42, 0o600).unwrap() as u64;
    let end = 1500 * 1024 * 1024;
    assert_eq!(files.truncate(fd, end), 0);
    assert_eq!(files.pwrite(fd, end - 1, &[42]), Ok(1));
    let mut bytes = [1; 2];
    assert_eq!(files.pread(fd, end - 2, &mut bytes), Ok(2));
    assert_eq!(bytes, [0, 42]);
    assert_eq!(files.truncate(fd, end - 1), 0);
    assert_eq!(files.truncate(fd, end), 0);
    assert_eq!(files.pread(fd, end - 2, &mut bytes), Ok(2));
    assert_eq!(bytes, [0, 0]);
}

#[test]
fn writable_root_lists_immediate_children_and_resumes_from_cookie() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.mkdir(b"/tmp/data", 0o700), 0);
    for path in [b"/tmp/data/hidden".as_slice(), b"/tmp/visible"] {
        let fd = files.create_temp(cwd, path, 0x42, 0o600).unwrap();
        assert!(fd >= 0);
        assert_eq!(files.close(fd as u64), 0);
    }
    let root = u64::try_from(files.open(cwd, b"/tmp", 0x10000)).unwrap();
    let mut names = Vec::new();
    let mut buf = [0; 32];
    loop {
        let n = files.entries(root, &mut buf).unwrap();
        if n == 0 { break; }
        let record = &buf[19..n];
        names.push(record[..record.iter().position(|&b| b == 0).unwrap()].to_vec());
    }
    assert_eq!(names, [b".".as_slice(), b"..", b"data", b"visible"]);
}

#[test]
fn replacing_a_file_preserves_both_open_inodes() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let events = NoSocketPaths;
    let cwd = u64::from(AT_FDCWD);
    let src = files.create_temp(cwd, b"/tmp/src", 0x42, 0o600).unwrap() as u64;
    let dst = files.create_temp(cwd, b"/tmp/dst", 0x42, 0o600).unwrap() as u64;
    assert_eq!(files.write(src, b"A"), Ok(1));
    assert_eq!(files.write(dst, b"B"), Ok(1));
    assert_eq!(files.rename(b"/tmp/src\0/tmp/missing/entry\0", &events), -2);
    assert_eq!(files.rename(b"/tmp/src\0/tmp/dst\0", &events), 0);
    assert_eq!(files.create_temp(cwd, b"/tmp/src", 0, 0), None);
    let reopened = files.create_temp(cwd, b"/tmp/dst", 0, 0).unwrap() as u64;
    for (fd, expected) in [(src, b'A'), (dst, b'B'), (reopened, b'A')] {
        let mut data = [0];
        assert_eq!(files.pread(fd, 0, &mut data), Ok(1));
        assert_eq!(data[0], expected);
    }
}

#[test]
fn trailing_slashes_do_not_leak_directory_entries() {
    let mut files = OpenFiles::new();
    let events = NoSocketPaths;
    for _ in 0..=TEMP_DIRS {
        assert_eq!(files.mkdir(b"/tmp/.cache", 0o700), 0);
        assert_eq!(files.mkdir(b"/tmp/.cache/sub", 0o700), 0);
        assert_eq!(files.remove_directory(b"/tmp/.cache/", &events), -39);
        assert_eq!(files.remove_directory(b"/tmp/.cache/sub//", &events), 0);
        assert_eq!(files.remove_directory(b"/tmp/.cache/", &events), 0);
        assert_eq!(files.remove_directory(b"/tmp/.cache", &events), -2);
    }
}

#[test]
fn writable_directory_lookup_tracks_roots_children_and_removal() {
    let mut files = OpenFiles::new();
    let events = NoSocketPaths;
    if let Some(root) = extra_mount() {
        assert_eq!(files.temporary_directory_index(root), Some(0));
    }
    let path = b"/tmp/lookup-child";
    assert_eq!(files.mkdir(path, 0o700), 0);
    let index = files.temporary_directory_index(path).unwrap();
    assert!(files.temporary_directories[index].matches(path));
    assert_eq!(files.temporary_directory_index(b"/tmp2/lookup-child"), None);
    assert_eq!(files.remove_directory(path, &events), 0);
    assert_eq!(files.temporary_directory_index(path), None);
}

#[test]
fn mounted_cache_directories_are_bounded_and_reusable() {
    if extra_mount().is_none() { return; }
    let mut files = OpenFiles::new();
    let events = NoSocketPaths;
    // The mount point itself occupies the first directory slot.
    let limit = LAUNCH.container_tmpfs_dirs.resolve(MOUNTED_FILES / 2, usize::MAX);
    for index in 1..limit {
        assert_eq!(files.mkdir(format!("/tmp/{index:02x}").as_bytes(), 0o700), 0);
    }
    assert_eq!(files.mkdir(b"/tmp/overflow", 0o700), -28);
    assert_eq!(files.remove_directory(b"/tmp/01", &events), 0);
    assert_eq!(files.mkdir(b"/tmp/reused", 0o700), 0);
}

#[test]
fn configured_mount_keeps_its_own_directory_entries() {
    let Some(root) = extra_mount() else { return; };
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let nested = [root, b"/nested"].concat();
    assert_eq!(files.mkdir(&nested, 0o700), 0);
    for (parent, value) in [(nested.as_slice(), b'A'), (b"/tmp".as_slice(), b'B')] {
        let path = [parent, b"/record"].concat();
        let fd = files.create_temp(cwd, &path, 0x42, 0o600).unwrap() as u64;
        assert_eq!(files.write(fd, &[value]), Ok(1));
        assert_eq!(files.close(fd), 0);
    }
    for (parent, expected) in [(nested.as_slice(), b'A'), (b"/tmp".as_slice(), b'B')] {
        let path = [parent, b"/record"].concat();
        let fd = files.create_temp(cwd, &path, 0, 0).unwrap() as u64;
        let mut value = [0];
        assert_eq!(files.read(fd, &mut value), Ok(1));
        assert_eq!(value[0], expected);
        assert_eq!(files.close(fd), 0);
    }
    let events = NoSocketPaths;
    let cross = [nested.as_slice(), b"/record\0/tmp/record\0"].concat();
    assert_eq!(files.rename(&cross, &events), -18);
    let fd = files.open(cwd, root, 0x10000) as u64;
    let mut entries = [0; 256];
    let n = files.entries(fd, &mut entries).unwrap();
    assert!(entries[..n].windows(7).any(|s| s == b"nested\0"));
    assert!(!entries[..n].windows(7).any(|s| s == b"record\0"));
}

#[test]
fn mounted_service_can_create_and_reopen_its_startup_files() {
    let Some(root) = extra_mount() else { return; };
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let paths: Vec<_> = (0..TEMP_FILES).map(|i| [root, format!("/file-{i}").as_bytes()].concat()).collect();
    for path in &paths {
        let fd = files.create_temp(cwd, path, 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "create returned {fd}");
        assert_eq!(files.close(fd as u64), 0);
    }
    let overflow = [root, b"/overflow"].concat();
    assert_eq!(files.create_temp(cwd, &overflow, 0xc2, 0o600), Some(-28));
    for path in paths.iter().rev() {
        let fd = files.create_temp(cwd, path, 0, 0).unwrap();
        assert!(fd >= 0);
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn mounted_directory_supports_startup_writability_probe() {
    let Some(root) = extra_mount() else { return; };
    let cwd = u64::from(AT_FDCWD);
    let mut files = OpenFiles::new();
    assert_eq!(files.readlink(root), -22);
    let directory = [root, b"/"].concat();
    assert_eq!(files.stat(cwd, &directory, 0, &mut [0; 144]), 0);
    assert_eq!(files.change_directory(&directory), 0);
    assert_eq!(files.directory(), root);
    assert_eq!(files.change_directory(b"/"), 0);
    let probe = [root, b"/is_writable"].concat();
    let fd = files.create_temp(cwd, &probe, 0x1e8, 0o640).unwrap();
    assert!(fd >= 0);
    assert_eq!(files.sync(fd as u64), 0);
    assert_eq!(files.close(fd as u64), 0);
    assert_eq!(files.access(cwd, &probe, 4), 0);
    let fd = files.create_temp(cwd, &probe, 0, 0).unwrap() as u64;
    assert_eq!(files.fchmod(fd, 0o004), 0);
    assert_eq!(files.access(cwd, &probe, 4), 0);
    assert_eq!(files.close(fd), 0);
    assert_eq!(files.unlink(&probe), 0);
}

#[test]
fn merged_directory_order_preserves_file_indexes() {
    let image = ImageDirectory {
        special: &[], links: &[],
        executables: &[],
        files: &[("/b", 7), ("/e", 9)],
        empty_dirs: &[(0, "/a/"), (2, "/c/"), (3, "/d/"), (5, "/f/")],
        cwd: b"/",
    };
    assert!(image.entries().eq([("/a/", 0), ("/b", 0), ("/c/", 0), ("/d/", 0), ("/e", 1), ("/f/", 0)]));
    assert_eq!(image.entry(6), None);
}

#[test]
fn empty_packaged_directory_lists_only_dot_entries() {
    let mut files = OpenFiles::for_image(
        ImageDirectory { special: &[], links: &[], executables: &[], files: &[], empty_dirs: &[(0, "/etc/service.d/")], cwd: b"/" },
        WritableStorage::new(),
    );
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/etc/service.d", 0x10000)).unwrap();
    assert_eq!(files.directory_name(fd), Some(b"/etc/service.d".as_slice()));
    let mut entry = [0; 24];
    for name in [b".\0".as_slice(), b"..\0"] {
        assert_eq!(files.entries(fd, &mut entry), Ok(entry.len()));
        assert_eq!(entry[18], 4);
        assert_eq!(&entry[19..19 + name.len()], name);
    }
    assert_eq!(files.entries(fd, &mut entry), Ok(0));
}

#[test]
fn mounted_peer_child_can_use_spare_handles_for_regular_files() {
    if !crate::shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() || extra_mount().is_none() { return; }
    let mut files = OpenFiles::new();
    files.select_process(crate::shared_memory_mappings::guest_memory_layout::fork_vm_table(0)).unwrap();
    for i in 0..=OPEN_FILES {
        let name = format!("/tmp/data-{i}");
        let fd = files.create_temp(u64::from(AT_FDCWD), name.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "open file {i} returned {fd}");
    }
}

#[test]
fn mounted_directory_can_open_with_table_files_still_live() {
    let Some(root) = extra_mount() else { return; };
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    for i in 0..24 {
        let name = format!("/tmp/table-{i}");
        let fd = files.create_temp(cwd, name.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "table {i} returned {fd}");
    }
    let dir = files.open(cwd, root, 0x10000);
    assert!(dir >= 0, "directory open returned {dir}");
    assert_eq!(files.sync(dir as u64), 0);
}

#[test]
fn duplicate_flags_are_private_and_only_last_close_reclaims_the_description() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let fd = u64::try_from(files.open(cwd, b"/dev/null", 2)).unwrap();
    let copy = u64::try_from(files.duplicate(fd, 0, true)).unwrap();
    assert_eq!(files.cloexec(fd).copied(), Some(false));
    assert_eq!(files.cloexec(copy).copied(), Some(true));
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    files.drop_process_files();
    files.select_process(1).unwrap();
    assert_eq!(files.close(fd), 0);
    assert_eq!(files.descriptions.iter().flatten().count(), 1);
    assert_eq!(files.write(copy, b"ok"), Ok(2));
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    assert!(files.descriptions.iter().all(Option::is_none));
    assert_eq!(files.close(copy), -9);
}

#[test]
fn open_description_pool_recycles_after_a_child_drops_its_table() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    // Fill the process table, then keep its descriptions live only in the child.
    let mut count = 0;
    loop {
        let fd = files.open(cwd, b"/dev/null", 2);
        if fd == -24 { break; }
        assert!(fd >= 0 && count < HANDLE_COUNT);
        count += 1;
    }
    assert!(count >= crate::descriptor_layout::N);
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    files.reset_process(0).unwrap();
    assert_eq!(files.descriptions.iter().flatten().count(), count);
    files.reset_process(1).unwrap();
    assert!(files.descriptions.iter().all(Option::is_none));
    for _ in 0..count { assert!(files.open(cwd, b"/dev/null", 2) >= 0); }
    assert_eq!(files.open(cwd, b"/dev/null", 2), -24);
}

#[test]
fn large_mount_can_add_schema_files_after_initialization() {
    let Some(root) = extra_mount() else { return; };
    if !crate::shared_memory_mappings::guest_memory_layout::LARGE_SERVICE_STACK { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    for i in 0..320 {
        let name = format!("{}/metadata-{i}", core::str::from_utf8(root).unwrap());
        let fd = files.create_temp(cwd, name.as_bytes(), 0xc2, 0o600).unwrap();
        assert!(fd >= 0, "file {i} returned {fd}");
        assert_eq!(files.close(fd as u64), 0);
    }
}

#[test]
fn exec_closes_only_marked_file_entries_in_the_selected_process() {
    let mut files = OpenFiles::new();
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/dev/null", 2)).unwrap();
    let copy = u64::try_from(files.duplicate(fd, 0, true)).unwrap();
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    files.close_on_exec();
    assert_eq!(files.close(copy), -9);
    assert_eq!(files.write(fd, b"child"), Ok(5));
    files.select_process(0).unwrap();
    assert_eq!(files.write(copy, b"parent"), Ok(6));
    assert_eq!(files.cloexec(copy).copied(), Some(true));
}

#[test]
fn file_allocation_respects_image_aliases_in_the_same_process() {
    if HIGH_FILE_FDS.is_empty() { return; }
    let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(pages.leak());
    let mut files = OpenFiles::with_packages(pool);
    let table = pool.table(0).unwrap();
    let source = table.open(1, false).unwrap();
    let fd = HIGH_FILE_FDS.start;
    assert_eq!(files.available_fd(fd, true), Some(fd));
    assert_eq!(table.duplicate_at(source, fd, false), Some(fd as i64));
    assert_ne!(files.available_fd(fd, true), Some(fd));
    files.select_process(1).unwrap();
    assert_eq!(files.available_fd(fd, true), Some(fd));
    files.select_process(0).unwrap();
    assert!(table.close(fd));
    assert_eq!(files.available_fd(fd, true), Some(fd));
}

#[test]
fn executable_discovery_uses_the_image_manifest() {
    let files = OpenFiles::for_image(ImageDirectory {
        special: &[], links: &[],
        files: &[("/bin/helper", 7), ("/bin/input", 7)],
        executables: &["/bin/helper"],
        empty_dirs: &[],
        cwd: b"/",
    }, WritableStorage::new());
    assert_eq!(files.program_path(1), Some(b"/bin/helper".as_slice()));
    for invalid in [0, 2, u32::MAX] { assert_eq!(files.program_path(invalid), None); }
    assert_eq!(files.access(u64::from(AT_FDCWD), b"/bin/helper", 1), 0);
    assert_eq!(files.access(u64::from(AT_FDCWD), b"/bin/input", 1), -13);
}

#[test]
fn sorted_image_lookup_matches_merged_directory_order() {
    let image = ImageDirectory {
        special: &[], links: &[],
        files: &[("/lib-old", 0), ("/lib/a", 1), ("/lib/b", 2), ("/lib2/c", 3)],
        executables: &[],
        empty_dirs: &[(0, "/empty/"), (2, "/lib/0/"), (6, "/z/")],
        cwd: b"/",
    };
    // The merged range spans empty directories, files and subtrees.
    assert_eq!(image.after_subtree(3, b"/lib/"), 5);
    assert_eq!(image.entry(5).unwrap().0, "/lib2/c");
    for name in ["/", "/empty", "/lib", "/lib/0", "/lib-old", "/lib/a", "/lib/b", "/lib2/c", "/lib2", "/z", "/zz"] {
        let path = name.as_bytes();
        assert_eq!(image.search_file(path).ok(), image.files.iter().position(|(p, _)| *p == name));
        for query in [name.to_string(), format!("{name}/")] {
            let start = image.search_file(query.as_bytes()).unwrap_or_else(|i| i);
            assert_eq!(image.first_child_from(path, start), image.first_child(path), "{query}");
        }
        assert_eq!(image.first_child(path), image.entries().position(|(p, _)|
            p.strip_prefix(name).is_some_and(|suffix| suffix.starts_with('/'))));
    }
}

#[test]
fn packaged_directory_cursor_skips_subtrees_across_duplicate_handles() {
    let mut files = OpenFiles::for_image(ImageDirectory {
        special: &[], links: &[],
        executables: &[],
        files: &[("/a", 1), ("/dir-old", 1), ("/dir/a/1", 1), ("/dir/a/2", 1),
            ("/dir/a/3", 1), ("/dir/b", 1), ("/dir/d", 1), ("/dir2/e", 1)],
        empty_dirs: &[(6, "/dir/c/")],
        cwd: b"/",
    }, WritableStorage::new());
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/dir", 0x10000)).unwrap();
    let copy = u64::try_from(files.duplicate(fd, 0, false)).unwrap();
    let mut entry = [0; 24];
    for (index, name) in [".", "..", "a", "b", "c", "d"].iter().enumerate() {
        let handle = [fd, copy][index % 2];
        assert_eq!(files.entries(handle, &mut entry[..16]), Err(-22));
        assert_eq!(files.entries(handle, &mut entry), Ok(24));
        assert_eq!(&entry[19..19+name.len()], name.as_bytes());
        if *name == "a" {
            // Two dot entries plus the five raw entries before /dir/b.
            assert_eq!(i64::from_ne_bytes(entry[8..16].try_into().unwrap()), 7);
        }
        assert_eq!(entry[19+name.len()], 0);
    }
    assert_eq!(files.entries(copy, &mut entry), Ok(0));
    assert_eq!(files.seek(fd, 0, 0), 0);
    assert_eq!(files.entries(copy, &mut entry), Ok(24));
    assert_eq!(&entry[19..21], b".\0");
}


#[test]
fn script_header_requires_executable_storage_and_preserves_offset() {
    let mut files = OpenFiles::new();
    let path = b"/tmp/runner";
    let mut bytes = [0; 16];
    assert_eq!(files.script_header(path, &mut bytes), Err(-2));
    let fd = files.create_temp(u64::from(AT_FDCWD), path, 0x42, 0o600).unwrap();
    assert!(fd >= 0);
    let fd = fd as u64;
    assert_eq!(files.write(fd, b"#!/bin/sh\necho hi\n"), Ok(18));
    assert_eq!(files.script_header(path, &mut bytes), Err(-13));
    assert_eq!(files.fchmod(fd, 0o700), 0);
    assert_eq!(files.script_header(path, &mut bytes), Ok(16));
    assert_eq!(&bytes, b"#!/bin/sh\necho h");
    assert_eq!(files.read(fd, &mut bytes), Ok(0));
}

#[test]
fn mounted_tree_uses_configured_path_and_inode_budgets() {
    if extra_mount().is_none() { return; }
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let limit = LAUNCH.container_tmpfs_path_bytes.resolve(112, 256);
    let mut parent = b"/tmp/".to_vec();
    parent.resize(limit - 8, b'd');
    assert_eq!(files.mkdir(&parent, 0o700), 0);
    for i in 0..TEMP_FILES {
        let path = [parent.as_slice(), format!("/{i:07}").as_bytes()].concat();
        let fd = files.create_temp(cwd, &path, 0x42, 0o600).unwrap();
        assert!(fd >= 0, "file {i}: {fd}");
        assert_eq!(files.close(fd as u64), 0);
    }
    assert_eq!(files.create_temp(cwd, b"/tmp/overflow", 0x42, 0o600), Some(-28));
}

#[test]
fn tmpfs_shared_and_reserved_locks_are_independent() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/cache.db", 0x42, 0o600).unwrap() as u64;
    let lock = |kind: i16, offset: i64, len: i64| {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&kind.to_ne_bytes());
        bytes[8..16].copy_from_slice(&(0x40000000 + offset).to_ne_bytes());
        bytes[16..24].copy_from_slice(&len.to_ne_bytes());
        bytes
    };
    assert_eq!(files.record_lock(fd, false, &mut lock(0, 0, 1)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(0, 2, 510)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(2, 0, 1)), 0);
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, -0x40000000, 0)), -11);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 2, 1)), -11);
    let mut shared = lock(1, 2, 510);
    assert_eq!(files.record_lock(fd, true, &mut shared), 0);
    assert_eq!(shared[0], 0);
    assert_eq!(shared[16..24], 510i64.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 1, 1)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 2, 510)), -11);
    files.select_process(0).unwrap();
    let mut query = lock(1, 1, 1);
    assert_eq!(files.record_lock(fd, true, &mut query), 0);
    assert_eq!(query[0], 1);
    assert_eq!(files.close(fd), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 2, 510)), 0);
}

#[test]
fn tmpfs_wal_index_locks_report_the_conflicting_range() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/cache.db-shm", 0x42, 0o600).unwrap() as u64;
    let lock = |kind: i16, start: i64, len: i64| {
        let mut bytes = [0; 32];
        bytes[..2].copy_from_slice(&kind.to_ne_bytes());
        bytes[8..16].copy_from_slice(&start.to_ne_bytes());
        bytes[16..24].copy_from_slice(&len.to_ne_bytes());
        bytes
    };
    let mut query = lock(1, 128, 1);
    assert_eq!(files.record_lock(fd, true, &mut query), 0);
    assert_eq!(query[0], 2);
    assert_eq!(files.record_lock(fd, false, &mut lock(0, 128, 1)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 120, 3)), 0);
    files.inherit(DescriptorFork::new(0, 1).unwrap());
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 123, 5)), 0);
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 128, 1)), -11);
    let mut query = lock(0, 121, 1);
    assert_eq!(files.record_lock(fd, true, &mut query), 0);
    assert_eq!(query[0], 1);
    assert_eq!(query[8..16], 120i64.to_ne_bytes());
    files.select_process(0).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(2, 0, 0)), 0);
    files.select_process(1).unwrap();
    assert_eq!(files.record_lock(fd, false, &mut lock(1, 120, 9)), 0);
}

#[test]
fn mounted_image_unlink_hides_name_across_recreation_but_preserves_open_index() {
    let mut files = OpenFiles::for_image(ImageDirectory {
        special: &[], links: &[],
        executables: &[], empty_dirs: &[], cwd: b"/",
        files: &[("/etc/static", 1), ("/tmp/sub/generated", 17)],
    }, WritableStorage::new());
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/sub/generated";
    let mut record = [0; 144];
    assert_eq!(files.package_open(cwd, path, 0), Some(Ok(1)));
    assert_ne!(files.unlink(b"/etc/static"), 0);
    assert_eq!(files.package_open(cwd, b"/etc/static", 0), Some(Ok(0)));
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.unlink(path), -2);
    assert_eq!(files.access(cwd, path, 0), -2);
    assert_eq!(files.package_open(cwd, path, 0), None);
    assert_eq!(files.package_stat(1, &mut record), 0);
    assert_eq!(files.package_seek_position(1, 0, 0, 2), Ok(17));
    let dir = u64::try_from(files.open(cwd, b"/tmp/sub", 0x10000)).unwrap();
    let mut entries = [0; 256];
    let n = files.entries(dir, &mut entries).unwrap();
    assert!(!entries[..n].windows(9).any(|s| s == b"generated"));
    let fd = u64::try_from(files.create_temp(cwd, path, 0x41, 0o644).unwrap()).unwrap();
    assert_eq!(files.access(cwd, path, 0), 0);
    let reopened = u64::try_from(files.open(cwd, b"/tmp/sub", 0x10000)).unwrap();
    let n = files.entries(reopened, &mut entries).unwrap();
    assert!(entries[..n].windows(9).any(|s| s == b"generated"));
    assert_eq!(files.close(fd), 0);
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.access(cwd, path, 0), -2);
}

#[test]
fn image_paths_preserve_byte_boundaries_and_sizes() {
    let image = ImageDirectory {
        special: &[], links: &[], executables: &[], empty_dirs: &[], cwd: b"/",
        files: &[("/é", 0), ("/z", u32::MAX as u64)],
    };
    assert_eq!(image.file(0), Some(("/é", 0)));
    assert_eq!(image.file(1), Some(("/z", u32::MAX as u64)));
    assert_eq!(image.file(2), None);
    assert_eq!(ImageDirectory { files: &[], ..image }.file(0), None);
}

#[test]
fn queued_and_inherited_file_references_survive_table_replacement() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/shared", 0xc2, 0o600).unwrap() as u64;
    let id = files.hold_file(fd).unwrap();
    let i = usize::from(id);
    assert!(files.duplicate(fd, FILE_FD, true) >= 0);
    assert_eq!(files.redirect_low(fd, 1, false), Some(1));
    let fork = DescriptorFork::new(0, 1).unwrap();
    files.inherit(fork);
    files.inherit(fork);
    assert_eq!(files.references[i], 7);
    files.drop_process_files();
    files.select_process(1).unwrap();
    files.close_on_exec();
    assert_eq!(files.references[i], 3);
    files.drop_process_files();
    assert_eq!(files.references[i], 1);
    let received = files.install_file(id, false).unwrap();
    assert_eq!(files.hold_file(received), Some(id));
    assert_eq!(files.close(received), 0);
    assert!(files.descriptions[i].is_some());
    files.drop_file(id);
    assert!(files.descriptions[i].is_none());
    assert_eq!(files.references[i], 0);
}

#[test]
fn independent_fifo_opens_scale_with_files_and_descriptors() {
    let mut files = OpenFiles::new();
    let dir = u64::from(AT_FDCWD);
    let count = TEMP_FILES.min(crate::descriptor_layout::N);
    let mut handles = Vec::new();
    for i in 0..count {
        let path = format!("/tmp/p{i}");
        assert_eq!(files.make_fifo(dir, path.as_bytes(), 0o10600), 0);
        let fd = files.create_temp(dir, path.as_bytes(), 2 | 0x800, 0).unwrap();
        assert!(fd >= 0, "opening FIFO {i} returned {fd}");
        let fd = u64::try_from(fd).unwrap();
        assert_eq!(files.write(fd, &i.to_ne_bytes()), Ok(size_of::<usize>()));
        handles.push(fd);
    }
    for (i, fd) in handles.into_iter().enumerate().rev() {
        let mut bytes = [0; size_of::<usize>()];
        assert_eq!(files.read(fd, &mut bytes), Ok(size_of::<usize>()));
        assert_eq!(usize::from_ne_bytes(bytes), i);
        assert_eq!(files.close(fd), 0);
    }
}

#[test]
fn fifo_names_outlive_buffers_and_unlinked_handles_keep_their_bytes() {
    let mut files = OpenFiles::new();
    let dir = u64::from(AT_FDCWD);
    for name in [b"/tmp/a", b"/tmp/b", b"/tmp/c", b"/tmp/d"] {
        assert_eq!(files.make_fifo(dir, name, 0o10600), 0);
    }
    let open = |files: &mut OpenFiles, path: &[u8]| {
        let fd = files.create_temp(dir, path, 2 | 0x800, 0).unwrap();
        u64::try_from(fd).unwrap()
    };
    let a = open(&mut files, b"/tmp/a");
    assert_eq!(files.write(a, b"a"), Ok(1));
    assert_eq!(files.unlink(b"/tmp/a"), 0);
    for name in [b"/tmp/b", b"/tmp/c", b"/tmp/d", b"/tmp/b"] {
        let fd = open(&mut files, name);
        assert_eq!(files.read(fd, &mut [0]), Err(-11));
        assert_eq!(files.write(fd, b"x"), Ok(1));
        files.close(fd);
    }
    let mut byte = [0];
    assert_eq!(files.read(a, &mut byte), Ok(1));
    assert_eq!(byte, *b"a");
    files.close(a);
}

#[test]
fn short_directory_reads_preserve_the_next_record_across_backends() {
    for path in [b"/tmp".as_slice(), b"/www", b"/proc/self/fd", b"/proc"] {
        let mut files = OpenFiles::with_test_entries(&[("/www/hello.txt", 35)]);
        let fd = u64::try_from(files.open(u64::from(AT_FDCWD), path, 0x10000)).unwrap();
        let mut read = |out: &mut [u8]| {
            files.directory_entries(fd, out, core::iter::empty(), [(7, true)].into_iter(), &[31])
        };
        let mut buf = [0; 47];
        for (next, name) in [(1i64, b".\0".as_slice()), (2, b"..\0")] {
            assert_eq!(read(&mut buf[..23]), Err(-22));
            assert_eq!(read(&mut buf), Ok(24));
            assert_eq!(&buf[8..16], &next.to_ne_bytes());
            assert_eq!(&buf[19..19 + name.len()], name);
        }
    }
}

#[test]
fn writable_inode_ranges_are_disjoint() {
    assert!(FileNode::Tmpfs(TmpfsRoot::Temporary).inode() < FileNode::Temporary(0).inode());
    assert!(FileNode::Temporary(TEMP_FILES - 1).inode() < FileNode::RuntimeDirectory(0).inode());
    assert!(FileNode::RuntimeDirectory(TEMP_DIRS - 1).inode() < socket_inode(0));
}

#[test]
fn image_links_preserve_targets_and_nofollow_semantics() {
    let mut files = OpenFiles::with_test_entries(&[("/alias", 17)]);
    files.image.links = &[(b"/alias", b"../file"), (b"/dangling", b"missing")];
    let mut out = [0; 144];
    assert_eq!(files.link_target(b"/alias", &mut out[..3]), Some(3));
    assert_eq!(&out[..3], b"../");
    assert_eq!(files.link_target(b"/dangling", &mut out), Some(7));
    assert_eq!(&out[..7], b"missing");
    let cwd = u64::from(AT_FDCWD);
    for path in [b"/alias".as_slice(), b"/dangling"] {
        assert_eq!(files.stat(cwd, path, 0x100, &mut out), 0);
        assert_eq!(&out[24..28], &0o120777u32.to_ne_bytes());
        assert_eq!(&out[48..56], &7u64.to_ne_bytes());
        assert_eq!(files.package_open(cwd, path, 0x20000), Some(Err(-40)));
    }
    assert_eq!(files.stat(cwd, b"/dangling", 0, &mut out), -2);
    assert_eq!(files.package_open(cwd, b"/alias", 0), Some(Ok(0)));
}

#[test]
fn image_directory_lists_each_link_once_even_when_dangling() {
    let mut files = OpenFiles::with_test_entries(&[("/dir/alias", 4), ("/dir/tree/child", 1)]);
    files.image.links = &[(b"/dir/alias", b"tree/child"), (b"/dir/broken", b"absent"),
                          (b"/dir/tree", b"/other")];
    let fd = u64::try_from(files.open(u64::from(AT_FDCWD), b"/dir", 0x10000)).unwrap();
    let mut buf = [0; 32];
    let mut read = |out: &mut [u8]| files.directory_entries(fd, out, core::iter::empty(),
        core::iter::empty(), &[]);
    for name in [b".".as_slice(), b"..", b"alias", b"broken", b"tree"] {
        assert!(read(&mut buf).unwrap() > 0);
        assert_eq!(buf[18], if name.starts_with(b".") { 4 } else { 10 });
        assert_eq!(buf[19..].split(|&b| b == 0).next().unwrap(), name);
    }
    assert_eq!(read(&mut buf), Ok(0));
}

#[test]
fn image_link_walk_resolves_parents_before_dotdot_and_preserves_final_nofollow() {
    let mut files = OpenFiles::with_test_entries(&[("/usr/lib/file", 2)]);
    files.image.links = &[(b"/bin", b"usr/bin"), (b"/cycle", b"/cycle"),
                          (b"/usr/bin/app", b"../lib/file")];
    let mut out = [0; 256];
    assert_eq!(files.resolve_image_links(b"/bin/app", false, &mut out), Ok((&b"/usr/bin/app"[..], 1)));
    let path = files.resolve_image_links(b"/bin/app", true, &mut out).unwrap().0;
    assert_eq!(files.package_open(u64::from(AT_FDCWD), path, 0), Some(Ok(0)));
    assert_eq!(files.resolve_image_links(b"/cycle", true, &mut out), Err(40));
    assert_eq!(files.resolve_image_links(b"/cycle/", false, &mut out), Err(40));
    assert_eq!(files.resolve_image_links(b"/cycle", false, &mut out), Ok((&b"/cycle"[..], 0)));
}

#[test]
fn image_directory_retains_private_writes_without_changing_package_bytes() {
    let mut files = OpenFiles::for_image(ImageDirectory {
        special: &[], links: &[], executables: &[], empty_dirs: &[], cwd: b"/",
        files: &[("/settings/default", 17)],
    }, WritableStorage::new());
    let cwd = u64::from(AT_FDCWD);
    let new = b"/settings/local";
    let original = b"/settings/default";
    let flags = 0x80241;
    let fd = files.create_temp(cwd, new, flags, 0o644).unwrap();
    assert_eq!(files.chown_path(new, u32::MAX, 0), -1);
    assert_eq!(files.chown_path(new, u32::MAX, 65534), 0);
    assert!(fd >= 0);
    assert_eq!(files.close(fd as u64), 0);
    assert_eq!(files.access(cwd, new, 0), 0);
    assert_eq!(files.package_open(cwd, original, flags | 0x80), Some(Err(-17)));
    assert_eq!(files.package_open(cwd, original, flags), None);
    let fd = files.create_temp(cwd, original, flags, 0o644).unwrap();
    assert!(fd >= 0);
    assert_eq!(files.close(fd as u64), 0);
    assert_eq!(files.package_open(cwd, original, 0), None);
    assert_eq!(files.package_seek_position(0, 0, 0, 2), Ok(17));
    let dir = files.open(cwd, b"/settings", 0x10000) as u64;
    let mut data = [0; 256];
    let n = files.entries(dir, &mut data).unwrap();
    for name in [b"local".as_slice(), b"default"] {
        assert_eq!(data[..n].windows(name.len()).filter(|s| *s == name).count(), 1);
    }
    assert_eq!(files.entries(dir, &mut data), Ok(0));
    assert_eq!(files.unlink(new), 0);
    assert_eq!(files.access(cwd, new, 0), -2);
    assert!(files.create_temp(cwd, b"/absent/local", flags, 0o644).is_none());
}

#[test]
fn runtime_devices_shadow_image_placeholders() {
    let mut files = OpenFiles::with_test_entries(&[("/dev/null", 0), ("/dev/urandom", 0)]);
    let cwd = u64::from(AT_FDCWD);
    let redirect = 0x241; // O_WRONLY | O_CREAT | O_TRUNC
    for path in [b"/dev/null".as_slice(), b"/dev/urandom"] {
        assert_eq!(files.package_open(cwd, path, 0), None);
        let mut stat = [0; 144];
        assert_eq!(files.stat(cwd, path, 0, &mut stat), 0);
        assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()) & 0o170000, 0o020000);
    }
    assert_eq!(files.package_open(cwd, b"/dev/null", redirect), None);
    let fd = u64::try_from(files.open(cwd, b"/dev/null", redirect)).unwrap();
    assert_eq!(files.write(fd, b"discard me"), Ok(10));
}

#[test]
fn runtime_subdirectory_lock_uses_the_same_inode_through_both_aliases() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::with_test_entries(&[]);
    files.image.empty_dirs = &[(0, "/run/service/")];
    let cwd = u64::from(AT_FDCWD);
    let lock = b"/run/service/socket.lock";
    let alias = b"/var/run/service/socket.lock";
    let exclusive = 0xc1; // O_WRONLY | O_CREAT | O_EXCL
    let fd = files.create_temp(cwd, alias, exclusive, 0o600).unwrap();
    assert!(fd >= 0);
    assert_eq!(files.write(fd as u64, b"42"), Ok(2));
    assert_eq!(files.create_temp(cwd, lock, exclusive, 0o600), Some(-17));
    assert_eq!(files.unlink(lock), 0);
    assert_eq!(files.create_temp(cwd, alias, 0, 0), None);
    assert!(files.create_temp(cwd, b"/run/missing/socket.lock", exclusive, 0o600).is_none());
}

#[test]
fn pathname_socket_can_bind_in_existing_runtime_directory() {
    let mut files = OpenFiles::with_test_entries(&[]);
    files.image.empty_dirs = &[(0, "/run/service/")];
    assert!(files.unix_socket_mode(b"/var/run/service/server.sock").is_ok());
    assert_eq!(files.unix_socket_mode(b"/run/missing/server.sock"), Err(-2));
    assert_eq!(files.unix_socket_mode(b"/run/service/.."), Err(-22));
}

#[test]
fn relative_parent_link_resolves_before_exclusive_creation() {
    if TEMP_FILES == 0 { return; }
    let mut files = OpenFiles::with_test_entries(&[("/var/data", 0)]);
    files.image.empty_dirs = &[(0, "/run/service/")];
    files.image.links = &[(b"/var/run", b"../run")];
    let mut out = [0; 256];
    let path = files.resolve_image_links(b"/var/run/service/socket.lock", false, &mut out).unwrap().0;
    assert_eq!(path, b"/run/service/socket.lock");
    let cwd = u64::from(AT_FDCWD);
    assert!(files.create_temp(cwd, path, 0xc2, 0o600).is_some_and(|fd| fd >= 0));
    assert_eq!(files.create_temp(cwd, b"/run/service/socket.lock", 0xc2, 0o600), Some(-17));
}

#[test]
fn private_image_output_can_be_published_by_rename() {
    let mut files = OpenFiles::for_image(ImageDirectory {
        special: &[], links: &[], executables: &[], empty_dirs: &[], cwd: b"/",
        files: &[("/settings/default", 17)],
    }, WritableStorage::new());
    let cwd = u64::from(AT_FDCWD);
    let fd = files.create_temp(cwd, b"/settings/output.tmp", 0x42, 0o600).unwrap();
    assert_eq!(files.write(fd as u64, b"new"), Ok(3));
    assert_eq!(files.rename(b"/settings/output.tmp\0/tmp/output\0", &NoSocketPaths), -18);
    assert_eq!(files.rename(b"/settings/output.tmp\0/proc/output\0", &NoSocketPaths), -30);
    assert_eq!(files.rename(b"/settings/output.tmp\0/settings/output\0", &NoSocketPaths), 0);
    assert_eq!(files.access(cwd, b"/settings/output.tmp", 0), -2);
    assert_eq!(files.access(cwd, b"/settings/output", 0), 0);
    assert_eq!(files.rename(b"/settings/output\0/settings/default\0", &NoSocketPaths), 0);
    assert_eq!(files.package_open(cwd, b"/settings/default", 0), None);
    assert_eq!(files.package_seek_position(0, 0, 0, 2), Ok(17));
    assert_eq!(files.unlink(b"/settings/default"), 0);
    assert_eq!(files.access(cwd, b"/settings/default", 0), -2);
}

#[test]
fn private_directories_extend_the_image_without_changing_it() {
    let mut files = OpenFiles::for_image(ImageDirectory {
        special: &[], links: &[], executables: &[], empty_dirs: &[], cwd: b"/",
        files: &[("/assets/index", 17)],
    }, WritableStorage::new());
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.mkdir(b"/proc/hidden", 0o755), -30);
    assert_eq!(files.mkdir(b"/assets/index", 0o755), -17);
    assert_eq!(files.mkdir(b"/assets/cache", 0o755), 0);
    assert_eq!(files.mkdir(b"/assets/cache/items", 0o755), 0);
    let dir = files.open(cwd, b"/assets", 0x10000) as u64;
    let mut data = [0; 256];
    let n = files.entries(dir, &mut data).unwrap();
    assert_eq!(data[..n].windows(5).filter(|s| *s == b"cache").count(), 1);
    let path = b"/assets/cache/items/item";
    let fd = files.create_temp(cwd, path, 0x42, 0o644).unwrap();
    assert_eq!(files.write(fd as u64, b"abc"), Ok(3));
    assert_eq!(files.close(fd as u64), 0);
    assert_eq!(files.remove_directory(b"/assets/cache/items", &NoSocketPaths), -39);
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.remove_directory(b"/assets/cache/items", &NoSocketPaths), 0);
    assert_eq!(files.remove_directory(b"/assets/cache", &NoSocketPaths), 0);
    assert_eq!(files.access(cwd, b"/assets/cache", 0), -2);
}

#[test]
fn mounted_directory_keeps_payload_ids_across_links_and_directories() {
    use toy_abi::image_directory::{write_directory, ImageDirectoryView, ImageEntry, ImageKind};
    use crate::file_storage::DirectoryStorage;
    let entry = |path: &'static [u8], kind, mode, link: &'static [u8]| ImageEntry {
        path, kind, mode, link, pax: &[], uid: 0, gid: 0, inode: 1, mtime: 0,
    };
    let regular = ImageKind::Regular { offset: 3, size: 4 };
    let entries = [
        entry(b"alias", ImageKind::Symlink, 0o777, b"lib/tool"),
        entry(b"empty", ImageKind::Directory, 0o755, b""),
        entry(b"fifo", ImageKind::Fifo, 0o600, b""),
        entry(b"input", ImageKind::Character { major: 1, minor: 7 }, 0o660, b""),
        entry(b"lib", ImageKind::Directory, 0o755, b""),
        entry(b"lib-old", ImageKind::Regular { offset: 0, size: 3 }, 0o444, b""),
        entry(b"lib/tool", regular, 0o755, b""),
        entry(b"tool", regular, 0o755, b""),
    ];
    let bytes = Box::leak(Box::new([0; 1024]));
    let len = write_directory(entries.into_iter(), bytes).unwrap();
    let view = ImageDirectoryView::parse(&bytes[..len], 7).unwrap();
    let storage = || DirectoryStorage {
        special: Box::leak(Box::new([Default::default(); 2])),
        paths: Box::leak(Box::new([0; 64])),
        files: Box::leak(Box::new([("", 0); 3])),
        directories: Box::leak(Box::new([(0, ""); 2])),
        links: Box::leak(Box::new([(b"".as_slice(), b"".as_slice()); 1])),
        executables: Box::leak(Box::new([""; 2])),
    };
    let image = storage().mount(&view, b"/").unwrap();
    let mut short = storage();
    short.files = &mut [];
    assert!(short.mount(&view, b"/").is_none());
    let mut paths = [0; 64];
    let (mut remaining, mut data) = (paths.as_mut_slice(), Vec::new());
    for file in view.regular_files() {
        let name = file.absolute_path(&mut remaining).unwrap();
        assert_eq!(image.search_file(name.as_bytes()), Ok(data.len()));
        data.push(&b"oldtool"[file.offset as usize..(file.offset + file.size) as usize]);
    }
    assert_eq!(data[image.search_file(b"/lib-old").unwrap()], b"old");
    assert_eq!(data[image.search_file(b"/lib/tool").unwrap()], b"tool");
    assert!(core::ptr::eq(data[1], data[2]));
    let mut files = OpenFiles::for_image(image, WritableStorage::new());
    assert_eq!(files.program_path(1), Some(b"/lib/tool".as_slice()));
    let mut stat = [0; STAT_BYTES];
    for (path, mode, device) in [(b"/fifo".as_slice(), 0o010600u32, 0u64), (b"/input", 0o020660, 263)] {
        assert_eq!(files.stat(u64::from(AT_FDCWD), path, 0, &mut stat), 0);
        assert_eq!(stat[24..28], mode.to_ne_bytes());
        assert_eq!(stat[40..48], device.to_ne_bytes());
    }
    assert_eq!(files.resolve_image_links(b"/alias", true, &mut [0;256]).unwrap().0, b"/lib/tool");
    let fd = files.open(u64::from(AT_FDCWD), b"/empty", 0x10000);
    assert_eq!(files.directory_name(fd as u64), Some(b"/empty".as_slice()));
}

#[test]
fn file_budget_counts_unlinked_open_files_until_last_close() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let create = |files: &mut OpenFiles| files.create_temp(cwd, b"/tmp/name", 0xc2, 0o600);
    let counts = |files: &OpenFiles| {
        let mut record = [0; STATFS_BYTES];
        files.statfs(cwd, b"/tmp", &mut record).unwrap();
        let field = |n: usize| u64::from_ne_bytes(record[n*8..n*8+8].try_into().unwrap());
        (field(5), field(6))
    };
    files.writable_files = 0;
    assert_eq!(counts(&files), (0, 0));
    assert_eq!(create(&mut files), Some(-28));
    files.writable_files = 1;
    assert_eq!(counts(&files), (1, 1));
    assert_eq!(create(&mut files), Some(FILE_FD as i64));
    assert_eq!(files.unlink(b"/tmp/name"), 0);
    assert_eq!(create(&mut files), Some(-28));
    assert_eq!(counts(&files), (1, 0));
    assert_eq!(files.close(FILE_FD), 0);
    assert_eq!(counts(&files), (1, 1));
    assert_eq!(create(&mut files), Some(FILE_FD as i64));
}

#[test]
fn overwrite_diagnostic_requires_changed_existing_bytes_and_a_write_lock() {
    let mut files = OpenFiles::new();
    let fd = files.create_temp(u64::from(AT_FDCWD), b"/tmp/records", 0x42, 0o600).unwrap() as u64;
    let data = [1; 1024];
    assert_eq!(files.pwrite(fd, 0, &data), Ok(data.len()));
    assert!(!files.locked_overwrite(fd, 0, &[2; 1024]));
    let mut lock = [0; 32];
    lock[..2].copy_from_slice(&1i16.to_ne_bytes());
    assert_eq!(files.record_lock(fd, false, &mut lock), 0);
    assert!(!files.locked_overwrite(fd, 0, &data));
    assert!(!files.locked_overwrite(fd, 1, &[2; 1024]));
    assert!(files.locked_overwrite(fd, 0, &[2; 1024]));
}

#[test]
fn unlinked_file_budget_follows_queued_rights_across_process_exit() {
    let mut files = OpenFiles::new();
    files.writable_files = 1;
    let path = b"/tmp/shared";
    let create = |files: &mut OpenFiles| {
        files.create_temp(u64::from(AT_FDCWD), path, 0xc2, 0o600)
    };
    // Outlive the backing pool even if each round leaked just one block.
    for round in 0..=BACKING_BLOCKS {
        assert_eq!(create(&mut files), Some(FILE_FD as i64));
        let mut byte = [0];
        assert_eq!(files.pread(FILE_FD, 0, &mut byte), Ok(0));
        assert_eq!(files.pwrite(FILE_FD, 0, b"x"), Ok(1));
        assert_eq!(files.unlink(path), 0);
        let held = files.hold_file(FILE_FD).unwrap();
        files.drop_process_files();
        files.select_process(1).unwrap();
        assert_eq!(create(&mut files), Some(-28));
        if round % 2 == 0 {
            let received = files.install_file(held, true).unwrap();
            assert_eq!(files.pread(received, 0, &mut byte), Ok(1));
            assert_eq!(byte, *b"x");
            files.close_on_exec();
        } else {
            files.drop_file(held);
        }
        files.select_process(0).unwrap();
    }
    assert_eq!(create(&mut files), Some(FILE_FD as i64));
}

#[test]
fn independent_open_keeps_unlinked_inode_after_queued_right_is_dropped() {
    let mut files = OpenFiles::new();
    files.writable_files = 1;
    let cwd = u64::from(AT_FDCWD);
    let path = b"/tmp/held";
    let create = |files: &mut OpenFiles| files.create_temp(cwd, path, 0xc2, 0o600);
    assert_eq!(create(&mut files), Some(FILE_FD as i64));
    assert_eq!(files.pwrite(FILE_FD, 0, b"x"), Ok(1));
    let held = files.hold_file(FILE_FD).unwrap();
    files.drop_process_files();
    let reader = u64::try_from(files.create_temp(cwd, path, 0, 0).unwrap()).unwrap();
    assert_eq!(files.unlink(path), 0);
    files.drop_file(held);
    assert_eq!(create(&mut files), Some(-28));
    let mut byte = [0];
    assert_eq!(files.pread(reader, 0, &mut byte), Ok(1));
    assert_eq!(byte, *b"x");
    files.drop_process_files();
    assert_eq!(create(&mut files), Some(FILE_FD as i64));
}

#[test]
fn anonymous_memory_labels_never_enter_the_directory_and_rights_keep_data_alive() {
    let mut files = OpenFiles::new();
    files.writable_files = 2;
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.create_memfd(b"x", 2), -22);
    assert_eq!(files.create_memfd(&[b'x'; 250], 0), -22);
    let first = u64::try_from(files.create_memfd(b"/tmp/a", 1)).unwrap();
    let second = u64::try_from(files.create_memfd(b"/tmp/a", 0)).unwrap();
    assert_eq!(files.descriptor_path(0, first), Some((b"/memfd:/tmp/a".as_slice(), true)));
    assert_eq!(files.access(cwd, b"/tmp/a", 0), -2);
    assert_eq!(files.create_memfd(b"", 0), -28);
    assert_eq!(files.write(first, b"first"), Ok(5));
    assert_eq!(files.read(second, &mut [0]), Ok(0));
    let held = files.hold_file(first).unwrap();
    files.close_on_exec();
    assert_eq!(files.close(first), -9);
    assert_eq!(files.close(second), 0);
    let received = files.install_file(held, false).unwrap();
    let mut data = [0; 5];
    assert_eq!(files.pread(received, 0, &mut data), Ok(5));
    assert_eq!(&data, b"first");
    assert_eq!(files.close(received), 0);
    assert!(files.create_memfd(&[b'x'; 249], 0) >= 0);
    assert!(files.create_memfd(b"", 0) >= 0);
}

#[test]
fn shared_memory_mount_is_private_and_separate_from_tmp() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let dir = u64::try_from(files.open(cwd, b"/dev/shm", 0x10000)).unwrap();
    assert_eq!(files.directory_name(dir), Some(b"/dev/shm".as_slice()));
    assert_eq!(files.access(cwd, b"/dev/shm", 7), 0);
    let path = b"/dev/shm/buffer";
    let shared = u64::try_from(files.create_temp(cwd, path, 0xc2, 0o600).unwrap()).unwrap();
    assert_eq!(files.create_temp(cwd, path, 0xc2, 0o600), Some(-17));
    assert_eq!(files.access(cwd, b"/tmp/buffer", 0), -2);
    assert_eq!(OpenFiles::new().access(cwd, path, 0), -2);
    assert_eq!(files.truncate(shared, 4096), 0);
    let mut entries = [0; 256];
    let n = files.entries(dir, &mut entries).unwrap();
    assert!(entries[..n].windows(7).any(|name| name == b"buffer\0"));
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.access(cwd, path, 0), -2);
    assert_eq!(files.pwrite(shared, 0, b"x"), Ok(1));
    assert_eq!(files.close(shared), 0);
}

#[test]
#[cfg(large_tmpfs)]
fn transferred_memfd_maps_the_same_pages_until_the_last_pin_is_released() {
    use crate::shared_memory_mappings::guest_memory_layout::FILE_PAGES;
    if FILE_PAGES == 0 || FILE_PAGES >= BACKING_BLOCKS { return; }
    let mut files = OpenFiles::new();
    let fd = u64::try_from(files.create_memfd(b"region", 1)).unwrap();
    assert_eq!(files.truncate(fd, 4096), 0);
    assert_eq!(files.map_file(0, fd, 4096, 3, |_| false), 0);
    let right = files.hold_file(fd).unwrap();
    files.close_on_exec();
    files.select_process(1).unwrap();
    let alias = files.install_file(right, false).unwrap();
    assert_eq!(files.map_file(1, alias, 4096, 1, |_| true), 0);
    assert_eq!(files.close(alias), 0);
    files.next_request(0, |_| true);
    let next = u64::try_from(files.create_memfd(b"region", 0)).unwrap();
    assert_eq!(files.truncate(next, 4096), 0);
    assert_eq!(files.map_file(0, next, 4096, 3, |_| true), -12);
    assert_eq!(files.map_file(0, next, 4096, 3, |_| false), 0);
}

#[test]
fn shared_memory_mount_covers_image_paths_without_hiding_siblings() {
    let mut files = OpenFiles::with_test_entries(&[
        ("/dev/shm/data", 42), ("/dev/shm/sub/file", 1), ("/dev/shm2/data", 2),
    ]);
    files.image.links = &[(b"/dev/shm", b"/tmp"), (b"/dev/shm/link", b"/tmp")];
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.access(cwd, b"/dev/shm/data", 0), -2);
    assert_eq!(files.package_open(cwd, b"/dev/shm/data", 0), None);
    assert_eq!(files.access(cwd, b"/dev/shm/sub", 0), -2);
    assert_eq!(files.access(cwd, b"/dev/shm2/data", 0), 0);
    assert!(files.image_link(b"/dev/shm").is_none());
    assert!(files.image_link(b"/dev/shm/link").is_none());
    let path = b"/dev/shm/data";
    let fd = u64::try_from(files.create_temp(cwd, path, 0xc2, 0o600).unwrap()).unwrap();
    assert_eq!(files.close(fd), 0);
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.access(cwd, path, 0), -2);
    assert_eq!(files.image.search_file(path), Ok(0));

    let dev = u64::try_from(files.open(cwd, b"/dev", 0x10000)).unwrap();
    let mut record = [0; 32];
    for name in [b".".as_slice(), b"..", b"shm", b"shm2"] {
        assert!(files.entries(dev, &mut record).unwrap() > 0);
        assert_eq!(record[18], 4);
        assert_eq!(record[19..].split(|&b| b == 0).next(), Some(name));
    }
    assert_eq!(files.entries(dev, &mut record), Ok(0));
}

#[test]
fn image_and_writable_links_share_one_linux_traversal_limit() {
    let mut files = OpenFiles::new();
    let links = (0..39).map(|i| {
        let name = format!("/alias{i:02}");
        let target = if i == 38 { "/tmp/a".to_string() } else { format!("/alias{:02}", i + 1) };
        (name.leak().as_bytes(), target.leak().as_bytes())
    }).collect::<Vec<_>>();
    files.image.links = links.leak();
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.symlink(cwd, b"b\0/tmp/a\0", &NoSocketPaths), 0);
    assert_eq!(files.symlink(cwd, b"/tmp/value\0/tmp/b\0", &NoSocketPaths), 0);
    for (start, result) in [(b"/alias01", Ok(b"/tmp/value".as_slice())), (b"/alias00", Err(40))] {
        let mut image = [0; 256];
        let mut mounted = [0; 256];
        let (path, depth) = files.resolve_path(start, true, &mut image, &mut mounted).unwrap();
        assert_eq!(files.follow_link(path, true, 0, &mut [0; 256], depth), result);
    }
}

#[test]
fn private_link_in_image_directory_points_to_original_bytes() {
    let mut files = OpenFiles::with_test_entries(&[("/settings/default", 17)]);
    let cwd = u64::from(AT_FDCWD);
    let path = b"/settings/local";
    let packet = b"default\0/settings/local\0";
    assert_eq!(files.symlink(cwd, packet, &NoSocketPaths), 0);
    assert_eq!(files.symlink(cwd, packet, &NoSocketPaths), -17);
    let mut target = [0; 256];
    assert_eq!(files.follow_link(path, true, 0, &mut target, 0), Ok(b"/settings/default".as_slice()));
    assert_eq!(files.follow_link(path, true, 0x20000, &mut target, 0), Err(40));
    let dir = files.open(cwd, b"/settings", 0x10000) as u64;
    let mut data = [0; 256];
    let n = files.entries(dir, &mut data).unwrap();
    assert!(data[..n].windows(7).any(|entry| entry == b"\x0alocal\0"));
    assert_eq!(files.unlink(path), 0);
    assert_eq!(files.link_target(path, &mut target), None);
    assert_eq!(files.package_seek_position(0, 0, 0, 2), Ok(17));
}

#[test]
fn inode_search_reuses_holes_before_extending_the_initialized_prefix() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    assert_eq!(files.inode_high_water, 0);
    let held = files.create_memfd(b"held", 0);
    assert!(held >= 0);
    assert_eq!(files.symlink(cwd, b"value\0/tmp/alias\0", &NoSocketPaths), 0);
    assert_eq!(files.temporary_index(b"/tmp/alias"), Some(1));
    assert_eq!(files.inode_high_water, 2);
    assert_eq!(files.close(held as u64), 0);
    let fd = files.create_temp(cwd, b"/tmp/value", 0xc2, 0o600).unwrap();
    assert!(fd >= 0);
    assert_eq!(files.temporary_index(b"/tmp/value"), Some(0));
    assert_eq!(files.temporary_index(b"/tmp/alias"), Some(1));
    assert_eq!(files.inode_high_water, 2);
    assert_eq!(files.free_inodes().count(), files.writable_files - 2);
}

#[test]
#[cfg(large_tmpfs)]
fn reuse_mapping_space_without_closing_the_original_file() {
    use crate::shared_memory_mappings::guest_memory_layout::FILE_PAGES;
    if FILE_PAGES == 0 || FILE_PAGES > BACKING_BLOCKS / 2 { return; }
    let mut files = OpenFiles::new();
    let first = u64::try_from(files.create_memfd(b"first", 0)).unwrap();
    let next = u64::try_from(files.create_memfd(b"next", 0)).unwrap();
    let len = FILE_PAGES * 4096;
    assert_eq!(files.truncate(first, len as u64), 0);
    assert_eq!(files.truncate(next, 4096), 0);
    assert_eq!(files.map_file(0, first, len, 3, |_| false), 0);
    assert_eq!(files.pwrite(first, len as u64 - 1, b"x"), Ok(1));
    // A pending reply or even one surviving alias keeps the whole file in place.
    assert_eq!(files.map_file(1, next, 4096, 3, |_| false), -12);
    files.next_request(0, |_| true);
    assert_eq!(files.map_file(1, next, 4096, 3, |i| i == FILE_PAGES - 1), -12);
    assert_eq!(files.map_file(1, next, 4096, 3, |_| false), 0);
    let mut byte = [0];
    assert_eq!(files.pread(first, len as u64 - 1, &mut byte), Ok(1));
    assert_eq!(byte, *b"x");
    files.next_request(0, |_| true);
    assert_eq!(files.map_file(0, first, len, 3, |_| false), 0);
    assert_eq!(files.pread(first, len as u64 - 1, &mut byte), Ok(1));
    assert_eq!(byte, *b"x");
}

#[test]
fn reclaim_entries_during_paginated_directory_reads() {
    let mut files = OpenFiles::new();
    let cwd = u64::from(AT_FDCWD);
    let mut path = *b"/tmp/out/a";
    files.writable_files = 3;
    let initial = files.blocks.space();
    assert_eq!(files.mkdir(b"/tmp/out", 0o700), 0);
    for name in b"abc" {
        *path.last_mut().unwrap() = *name;
        let fd = u64::try_from(files.create_temp(cwd, &path, 0xc2, 0o600).unwrap()).unwrap();
        assert_eq!(files.write(fd, b"x"), Ok(1));
        assert_eq!(files.close(fd), 0);
    }
    assert_eq!(files.blocks.space().1, initial.1 - 3);
    assert_eq!(files.create_memfd(b"full", 0), -28);

    let dir = u64::try_from(files.open(cwd, b"/tmp/out", 0x10000)).unwrap();
    // Return one dirent at a time so each unlink precedes the next read.
    let mut record = [0; 24];
    for _ in 0..files.writable_files + 2 {
        assert_eq!(files.entries(dir, &mut record), Ok(record.len()));
        if record[19] == b'.' { continue; }
        *path.last_mut().unwrap() = record[19];
        assert_eq!(files.unlink(&path), 0);
    }
    assert_eq!(files.entries(dir, &mut record), Ok(0));
    assert_eq!(files.close(dir), 0);
    assert_eq!(files.remove_directory(b"/tmp/out", &NoSocketPaths), 0);
    assert_eq!(files.blocks.space(), initial);
    assert_eq!(files.free_inodes().count(), files.writable_files);
}

#[test]
fn directory_uses_every_free_file_descriptor() {
    let mut files = OpenFiles::new();
    let path = b"/tmp/many";
    assert_eq!(files.mkdir(path, 0o700), 0);
    let open = |files: &mut OpenFiles| files.open(u64::from(AT_FDCWD), path, 0x10000);
    for i in 0..OPEN_FILES + HIGH_HANDLES {
        let fd = open(&mut files);
        assert!(fd >= 0, "open {i} returned {fd}");
    }
    assert_eq!(open(&mut files), -24);
    assert_eq!(files.close(FILE_FD), 0);
    assert_eq!(open(&mut files), FILE_FD as i64);
}
