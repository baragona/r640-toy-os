// SPDX-License-Identifier: GPL-2.0-only
use super::*;
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;

#[test]
fn both_pipe_ends_identify_the_same_inode_across_descriptor_reuse() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(CLOEXEC).unwrap().map(|n| n as u64);
    let inode = events.pipe_inode(w).unwrap();
    assert_eq!(events.pipe_inode(r), Some(inode));
    assert_eq!(events.close(r), 0);
    assert_eq!(events.pipe_inode(r), None);
    let [next, _] = events.pipe(0).unwrap();
    assert_eq!(next as u64, r);
    assert_ne!(events.pipe_inode(r), Some(inode));
    assert_eq!(events.pipe_inode(w), Some(inode));
}


#[test]
fn capture_pipe_drains_bytes_before_eof_and_reports_hangup() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(CLOEXEC).unwrap().map(|fd| fd as u64);
    let mut buf = [0; 2];
    assert_eq!(events.read(r, &mut buf), -11);
    assert_eq!(events.write(w, b"ok"), 2);
    assert_eq!(events.close(w), 0);
    assert_eq!(events.readiness(r), Some(17));
    assert_eq!(events.read(r, &mut buf), 2);
    assert_eq!(&buf, b"ok");
    assert_eq!(events.readiness(r), Some(16));
    assert_eq!(events.read(r, &mut buf), 0);
}

#[test]
fn captured_output_survives_parent_close_until_child_closes_writer() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(CLOEXEC).unwrap().map(|v| v as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.write(writer, b"x"), -9);
    assert_eq!(events.read(reader, &mut [0]), -11);
    events.select_process(1).unwrap();
    assert_eq!(events.fcntl(reader, 2, 0), 0);
    assert_eq!(events.close(reader), 0);
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.close(writer), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.fcntl(reader, 1, 0), 1);
    let mut byte = [0];
    assert_eq!(events.read(reader, &mut byte), 1);
    assert_eq!(&byte, b"x");
    assert_eq!(events.read(reader, &mut byte), 0);
}

#[test]
fn redirected_stdout_keeps_the_pipe_open_after_close_of_original_fd() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(CLOEXEC).unwrap().map(|v| v as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.duplicate_at(writer, 1, false), 1);
    assert_eq!(events.fcntl(1, 1, 0), 0);
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.write(1, b"child"), 5);
    events.select_process(0).unwrap();
    assert_eq!(events.write(1, b"parent"), -9);
    assert_eq!(events.close(writer), 0);
    let mut data = [0; 5];
    assert_eq!(events.read(reader, &mut data), 5);
    assert_eq!(&data, b"child");
    assert_eq!(events.read(reader, &mut data), -11);
    events.close_all(1).unwrap();
    assert_eq!(events.read(reader, &mut data), 0);
}

#[test]
fn stream_writer_can_save_redirect_and_restore_stdout() {
    let mut events = EventDescriptors::new();
    let [out, w] = events.pipe(0).unwrap().map(|v| v as u64);
    let [err, e] = events.pipe(0).unwrap().map(|v| v as u64);
    assert_eq!(events.duplicate_at(w, 1, false), 1);
    assert_eq!(events.duplicate_at(e, 2, false), 2);
    assert_eq!(events.duplicate_at(1, 10, false), 10);
    assert_eq!(events.close(1), 0);
    assert_eq!(events.fcntl(10, 2, 1), 0);
    assert_eq!(events.duplicate_at(2, 1, false), 1);
    assert_eq!(events.write(1, b"e"), 1);
    assert_eq!(events.duplicate_at(10, 1, false), 1);
    events.close_on_exec(0).unwrap();
    assert!(!events.any_alias(10));
    assert_eq!(events.write(1, b"o"), 1);
    let mut byte = [0];
    assert_eq!(events.read(out, &mut byte), 1);
    assert_eq!(&byte, b"o");
    assert_eq!(events.read(err, &mut byte), 1);
    assert_eq!(&byte, b"e");
}

#[test]
fn forked_feedback_descriptor_survives_exec_and_parent_keeps_its_endpoint() {
    let mut events = EventDescriptors::new();
    let [parent, fork_vm] = events.socket_pair(1 | CLOEXEC).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(0, 3).unwrap()).unwrap();
    events.select_process(3).unwrap();
    assert_eq!(events.close(parent), 0);
    assert_eq!(events.duplicate_at(fork_vm, 3, false), 3);
    events.close_on_exec(3).unwrap();
    assert_eq!(events.fcntl(fork_vm, 1, 0), -9);
    assert_eq!(events.write(3, b"ok"), 2);
    events.select_process(0).unwrap();
    assert_eq!(events.fcntl(3, 1, 0), -9);
    let mut bytes = [0; 2];
    assert_eq!(events.read(parent, &mut bytes), 2);
    assert_eq!(&bytes, b"ok");
}

#[test]
fn async_socket_configuration_is_shared_by_inherited_handles_and_scoped_to_the_caller() {
    let mut events = EventDescriptors::new();
    let [fd, _] = events.socket_pair(1).unwrap().map(|value| value as u64);
    assert_eq!(events.set_async(fd, true), 0);
    assert_eq!(events.set_async_owner(fd, 42, 41), -3);
    assert_eq!(events.set_async_owner(fd, 41, 41), 0);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.fcntl(fd, 9, 0), 41);
    assert_eq!(events.fcntl(fd, 3, 0) as u64 & ASYNC, ASYNC);
    assert_eq!(events.set_async(fd, false), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.fcntl(fd, 3, 0) as u64 & ASYNC, 0);
}

#[test]
fn unix_stream_pair_keeps_peer_identity_until_last_close() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1 | CLOEXEC | NONBLOCK).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"left"), 4);
    assert_eq!(events.write(b, b"right"), 5);
    let mut buf = [0; 8];
    assert_eq!(events.read(a, &mut buf), 5);
    assert_eq!(&buf[..5], b"right");
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(a), 0);
    assert_eq!(events.readiness(b), Some(5));
    events.close_on_exec(1).unwrap();
    let _replacement = events.socket_pair(1).unwrap();
    assert_eq!(events.read(b, &mut buf), 4);
    assert_eq!(&buf[..4], b"left");
    assert_eq!(events.read(b, &mut buf), 0);
    assert_eq!(events.write(b, b"x"), -32);
}

#[test]
fn pipe_wraps_without_partial_writes_or_stale_bytes_on_reuse() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let mut out = [0; PIPE_BYTES];
    for byte in 1..=5 {
        let payload = [byte; PIPE_BYTES - 1];
        assert_eq!(events.write(w, &payload), payload.len() as i64);
        assert_eq!(events.write(w, b"ab"), -11);
        assert_eq!(events.read(r, &mut out), payload.len() as i64);
        assert_eq!(out[..payload.len()], payload);
    }
    assert_eq!(events.write(w, b"discard"), 7);
    assert_eq!(events.close(r), 0);
    let [new, _] = events.pipe(0).unwrap().map(|fd| fd as u64);
    assert_eq!(events.read(new, &mut out), -11);
    assert_eq!(events.write(w, b"x"), -32);
}

#[test]
fn pipe_accepts_a_full_syscall_payload_after_the_reader_drains_it() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(0).unwrap().map(|n| n as u64);
    let payload = [42; PIPE_BYTES];
    assert!(events.waits_for_write(w));
    assert_eq!(events.write(w, &payload), payload.len() as i64);
    assert_eq!(events.write(w, b"x"), -11);
    let mut received = [0; PIPE_BYTES];
    assert_eq!(events.read(r, &mut received), payload.len() as i64);
    assert_eq!(received, payload);
    assert_eq!(events.write(w, b"x"), 1);
}

#[test]
fn unix_half_close_delivers_queued_data_then_eof_without_closing_reverse_path() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"end"), 3);
    assert_eq!(events.local_shutdown(a, 1), 0);
    assert_eq!(events.write(a, b"x"), -32);
    assert_ne!(events.readiness(b).unwrap() & 0x2000, 0);
    let mut buf = [0; 3];
    assert_eq!(events.read(b, &mut buf), 3);
    assert_eq!(&buf, b"end");
    assert_eq!(events.read(b, &mut buf), 0);
    assert_eq!(events.write(b, b"ack"), 3);
    assert_eq!(events.read(a, &mut buf), 3);
    assert_eq!(&buf, b"ack");
}

#[test]
fn accept_retries_pending_connection_after_descriptor_exhaustion() {
    let mut events = EventDescriptors::new();
    let path = b"/tmp/waiting";
    let listener = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(listener, path, 0o600), 0);
    assert_eq!(events.local_listen(listener, 1), 0);
    let [reader, _] = events.pipe(0).unwrap();
    for fd in BASE..FD_LIMIT {
        if events.index(fd).is_none() {
            assert_eq!(events.duplicate_at(reader as u64, fd, false), fd as i64);
        }
    }
    events.select_process(1).unwrap();
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    assert_eq!(events.write(client, b"x"), 1);
    events.select_process(0).unwrap();
    assert_eq!(events.local_accept(listener, 0), -24);
    let last = FD_LIMIT - 1;
    assert_eq!(events.close(last), 0);
    assert_eq!(events.local_accept(listener, CLOEXEC), last as i64);
    assert_eq!(events.descriptor_flag(last), Some(true));
    let mut byte = [0];
    assert_eq!(events.read(last, &mut byte), 1);
    assert_eq!(byte, *b"x");
    assert_eq!(events.local_accept(listener, 0), -11);
}

#[test]
fn pathname_connection_moves_accepted_descriptor_to_server() {
    let mut events = EventDescriptors::new();
    let path = b"/tmp/service";
    let server = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(server, path, 0o600), 0);
    assert!(!events.local_listening(server));
    assert_eq!(events.local_listen(server, 1), 0);
    assert!(events.local_listening(server));
    events.select_process(1).unwrap();
    assert!(!events.local_listening(server));
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    assert_eq!(events.write(client, b"request"), 7);
    assert_eq!(events.local_accept(server, 0), -22);
    events.select_process(0).unwrap();
    let accepted = events.local_accept(server, 0) as u64;
    let mut bytes = [0; 7];
    assert_eq!(events.read(accepted, &mut bytes), 7);
    assert_eq!(&bytes, b"request");
    let mut address = [0; 110];
    assert_eq!(events.local_address(accepted, false, &mut address), Ok(3 + path.len()));
    assert_eq!(&address[2..2+path.len()], path);
    assert_eq!(events.local_address(accepted, true, &mut address), Ok(2));
    assert_eq!(events.close(server), 0);
    assert!(events.unix_metadata(path).is_some());
    assert_eq!(events.unix_unlink(path), Some(0));
}

#[test]
fn last_listener_close_releases_an_unaccepted_connection() {
    let mut events = EventDescriptors::new();
    let listener = events.unix_socket(CLOEXEC) as u64;
    let path = b"/tmp/pending";
    assert_eq!(events.unix_bind(listener, path, 0o600), 0);
    assert_eq!(events.local_listen(listener, 1), 0);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(2).unwrap();
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    events.close_all(0).unwrap();
    assert_eq!(events.read(client, &mut [0]), -11);
    events.close_on_exec(1).unwrap();
    assert_eq!(events.read(client, &mut [0]), 0);
    assert_eq!(events.close(client), 0);
    assert!(events.objects.iter().all(Option::is_none));
}

#[test]
fn replacement_listener_keeps_its_name_when_the_old_listener_closes() {
    let path = b"/tmp/service.sock";
    let mut events = EventDescriptors::new();
    let old = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(old, path, 0o600), 0);
    assert_eq!(events.unix_unlink(path), Some(0));
    assert_eq!(events.unix_bind(old, path, 0o600), -22);
    let replacement = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(replacement, path, 0o600), 0);
    assert_eq!(events.local_listen(replacement, 1), 0);
    assert_eq!(events.close(old), 0);
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    assert!(events.local_accept(replacement, 0) >= 0);
}

#[test]
fn threaded_watchdog_can_keep_its_event_loops_and_pipes_open() {
    if crate::shared_memory_mappings::guest_memory_layout::EXEC_THREADS <= 2 { return; }
    let mut events = EventDescriptors::new();
    for _ in 0..6 { events.pipe(CLOEXEC).unwrap(); }
    for _ in 0..3 {
        assert!(events.create(CLOEXEC) >= BASE as i64);
        assert!(events.counter(0, NONBLOCK | CLOEXEC) >= BASE as i64);
    }
    for _ in 18..N { assert!(events.unix_socket(0) >= BASE as i64); }
    assert_eq!(events.counter(0, 0), -24);
    assert_eq!(events.close(FD_LIMIT - 1), 0);
    assert_eq!(events.counter(0, 0), FD_LIMIT as i64 - 1);
}

#[test]
fn core_epoll_delivers_pipe_readiness_above_fd_63() {
    if crate::shared_memory_mappings::guest_memory_layout::CORE_THREADS == 1 { return; }
    let mut events = EventDescriptors::new();
    let epoll = events.create(CLOEXEC) as u64;
    for _ in BASE + 1..64 { assert!(events.counter(0, 0) >= 0); }
    let [reader, writer] = events.pipe(CLOEXEC).unwrap();
    assert_eq!(reader, 64);
    let mut event = [0; 12];
    event[0] = 1;
    event[4..].copy_from_slice(&1234u64.to_ne_bytes());
    assert_eq!(events.ctl(epoll, 1, reader as u64, &event, false), 0);
    assert_eq!(events.write(writer as u64, b"x"), 1);
    let mut received = [0; 12];
    assert_eq!(events.wait(epoll, &mut received, |_| 0), 1);
    assert_eq!(received, event);
}

#[test]
fn closing_a_fork_vms_pipe_preserves_its_siblings_inherited_writer() {
    let mut events = EventDescriptors::new();
    let parent = PROCESS_TABLES - 3;
    let first = PROCESS_TABLES - 2;
    let second = PROCESS_TABLES - 1;
    events.select_process(parent).unwrap();
    let [r, w] = events.pipe(0).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(parent, first).unwrap()).unwrap();
    events.inherit(DescriptorFork::new(parent, second).unwrap()).unwrap();
    events.close(w);
    events.select_process(first).unwrap();
    events.close(w);
    assert_eq!(events.write(w, b"a"), -9);
    events.select_process(second).unwrap();
    assert_eq!(events.write(w, b"b"), 1);
    events.close(w);
    events.select_process(parent).unwrap();
    let mut data = [0];
    assert_eq!(events.read(r, &mut data), 1);
    assert_eq!(&data, b"b");
    assert_eq!(events.read(r, &mut data), 0);
    assert!(events.select_process(PROCESS_TABLES).is_none());
}

#[test]
fn unix_names_outlive_descriptors_and_unlink_releases_capacity() {
    let mut events = EventDescriptors::new();
    let names = LAUNCH.unix_socket_names.resolve(N, usize::MAX);
    for i in 0..names {
        let fd = events.unix_socket(0);
        assert!(fd >= 0);
        let path = format!("/socket-{i}");
        assert_eq!(events.unix_bind(fd as u64, path.as_bytes(), 0o600), 0);
        assert_eq!(events.close(fd as u64), 0);
    }
    assert_eq!(events.named_paths().count(), names);
    let fd = events.unix_socket(0);
    assert!(fd >= 0);
    assert_eq!(events.unix_bind(fd as u64, b"/next", 0o600), -28);
    assert_eq!(events.unix_unlink(b"/socket-0"), Some(0));
    assert_eq!(events.unix_bind(fd as u64, b"/next", 0o600), 0);
}

#[test]
fn configured_named_listeners_can_be_bound_simultaneously() {
    let mut events = EventDescriptors::new();
    let listeners = LAUNCH.unix_socket_names.resolve(N, usize::MAX).min(N).min(OBJECTS);
    for i in 0..listeners {
        let fd = events.unix_socket(0);
        assert!(fd >= 0);
        let path = format!("/listener-{i}");
        assert_eq!(events.unix_bind(fd as u64, path.as_bytes(), 0o700), 0);
        assert_eq!(events.local_listen(fd as u64, 1), 0);
    }
}

#[test]
fn separate_processes_can_watch_different_objects_at_the_same_number() {
    if OBJECTS < N + 3 { return; }
    let mut events = EventDescriptors::new();
    for _ in 0..N { assert!(events.counter(0, 0) >= 0); }
    assert_eq!(events.counter(0, 0), -24);
    events.select_process(1).unwrap();
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    assert_eq!(reader, BASE);
    let ep = events.create(0) as u64;
    let mut watch = [0; 12];
    watch[0] = 1;
    assert_eq!(events.ctl(ep, 1, reader, &watch, false), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.write(BASE, &7u64.to_ne_bytes()), 8);
    events.select_process(1).unwrap();
    let mut result = [0; 12];
    assert_eq!(events.wait(ep, &mut result, |_| 0), 0);
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.wait(ep, &mut result, |_| 0), 1);
    assert_eq!(events.read(reader, &mut result), 1);
    assert_eq!(result[0], b'x');
    events.close_all(1).unwrap();
    events.select_process(0).unwrap();
    let mut data = [0; 8];
    assert_eq!(events.read(BASE, &mut data), 8);
    assert_eq!(u64::from_ne_bytes(data), 7);
}

#[test]
fn fork_vm_pipes_can_coexist_with_parent_descriptors() {
    if crate::shared_memory_mappings::guest_memory_layout::FORK_VM_COUNT == 0 { return; }
    let mut events = EventDescriptors::new();
    let pairs = if crate::shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() { 4 } else { 32 };
    for _ in 0..pairs { events.pipe(0).unwrap(); }
    for process in [1, 2] {
        events.select_process(process).unwrap();
        let [reader, writer] = events.pipe(CLOEXEC).unwrap();
        assert!(reader >= BASE as i32 + 2 * pairs && writer > reader);
        assert!(u64::try_from(writer).unwrap() < crate::open_files::HIGH_FILE_FDS.start);
    }
}

#[test]
fn replacing_an_event_entry_installs_flags_only_on_the_duplicate() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    assert_eq!(events.duplicate_at(writer, 8, true), 8);
    assert_eq!(events.duplicate_at(reader, 7, false), -9);
    assert_eq!(events.duplicate_at(u64::MAX, 8, false), -9);
    assert_eq!(events.fcntl(8, 1, 0), 1);
    assert_eq!(events.fcntl(writer, 1, 0), 0);
    events.close_on_exec(0).unwrap();
    assert_eq!(events.fcntl(8, 1, 0), -9);
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.read(reader, &mut [0]), 1);
}

#[test]
fn sequenced_pairs_preserve_records_and_backpressure() {
    let mut events = EventDescriptors::new();
    assert_eq!(events.socket_pair(2), Err(-94));
    let [a,b] = events.socket_pair(5 | NONBLOCK | CLOEXEC).unwrap().map(|fd| fd as u64);
    let mut buf = [0; 2];
    assert_eq!(events.write(a, &[0; LOCAL_BYTES + 1]), -90);
    let mut full = [0; LOCAL_BYTES];
    assert_eq!(events.write(a, &[7; LOCAL_BYTES]), LOCAL_BYTES as i64);
    assert_eq!(events.read(b, &mut full), LOCAL_BYTES as i64);
    assert_eq!(full, [7; LOCAL_BYTES]);
    assert_eq!(events.write(a, b"abc"), 3);
    assert_eq!(events.write(a, b"next"), -11);
    assert_eq!(events.readiness(a), Some(0));
    assert_eq!(events.peek(b, &mut buf), 2);
    assert_eq!(events.read(b, &mut buf), 2);
    assert_eq!(&buf, b"ab");
    assert_eq!(events.read(b, &mut buf), -11);
    assert_eq!(events.readiness(a), Some(4));
    assert_eq!(events.write(a, &[]), 0);
    assert_eq!(events.readiness(b), Some(5));
    assert_eq!(events.read(b, &mut buf), 0);
    assert_eq!(events.readiness(b), Some(4));
    assert_eq!(events.write(b, b"ok"), 2);
    assert_eq!(events.close(b), 0);
    assert_eq!(events.read(a, &mut buf), 2);
    assert_eq!(&buf, b"ok");
    assert_eq!(events.read(a, &mut buf), 0);
}

#[test]
fn sequenced_pair_shares_credentials_and_queue_across_fork_and_exec() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(5 | CLOEXEC).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.duplicate_at(rx, 3, false), 3);
    assert_eq!(events.set_passcred(3, true), 0);
    events.close_on_exec(1).unwrap();
    assert_eq!(events.packet_options(rx), None);
    events.select_process(0).unwrap();
    assert_eq!(events.write_from(tx, b"hello", 17), 5);
    assert_eq!(events.packet_options(rx), Some((true, Some(17))));
    assert_eq!(events.close(rx), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.packet_options(3), Some((true, Some(17))));
    let mut bytes = [0; 5];
    assert_eq!(events.read(3, &mut bytes), 5);
    assert_eq!(&bytes, b"hello");
    assert_eq!(events.packet_options(3), Some((true, None)));
    assert_eq!(events.close(3), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.read(tx, &mut bytes), 0);
}

#[test]
fn queued_socket_survives_sender_close_until_receiver_exec() {
    let mut e = EventDescriptors::new();
    let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let packages = pool.table(0).unwrap();
    let mut files = crate::open_files::OpenFiles::new();
    let [tx, rx] = e.socket_pair(5).unwrap().map(|fd| fd as u64);
    e.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    let [a, b] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(rx as u32).to_le_bytes()), -95);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(a as u32).to_le_bytes()), 1);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(b as u32).to_le_bytes()), -11);
    assert_eq!(e.close(a), 0);
    e.select_process(1).unwrap();
    let mut received = [-1];
    assert_eq!(e.take_rights(&mut files, packages, rx, true, &mut received), (1, false));
    let got = received[0];
    assert!(got >= 0);
    assert_eq!(e.read(rx, &mut [0]), 1);
    assert_eq!(e.write(got as u64, b"y"), 1);
    e.close_on_exec(1).unwrap();
    e.select_process(0).unwrap();
    assert_eq!(e.read(b, &mut [0]), 1);
    assert_eq!(e.read(b, &mut [0]), 0);
}

#[test]
fn undelivered_rights_release_the_socket() {
    for discard in 0..3 {
        let mut e = EventDescriptors::new();
        let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
        let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(&pages);
        let packages = pool.table(0).unwrap();
        let mut files = crate::open_files::OpenFiles::new();
        let [tx, rx] = e.socket_pair(5).unwrap().map(|fd| fd as u64);
        let [a, b] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
        assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(a as u32).to_le_bytes()), 1);
        assert_eq!(e.close(a), 0);
        match discard {
            0 => assert_eq!(e.read(rx, &mut [0]), 1),
            1 => assert_eq!(e.close(rx), 0),
            _ => assert_eq!(e.take_rights(&mut files, packages, rx, false, &mut []), (0, true)),
        }
        e.discard_rights(&mut files, packages);
        assert_eq!(e.read(b, &mut [0]), 0);
    }
}

#[test]
fn pipe_storage_budget_is_reusable_and_independent_of_socket_entries() {
    let mut events = EventDescriptors::new();
    let mut pipes = Vec::new();
    for i in 0..PIPE_BUFFERS {
        events.select_process(i / (N / 2)).unwrap();
        let pair = events.pipe(0).unwrap();
        assert_eq!(events.write(pair[1] as u64, &[i as u8]), 1);
        pipes.push((events.process, pair));
    }
    assert_eq!(events.pipe(0), Err(-23));
    if 2 * PIPE_BUFFERS < N { assert!(events.socket_pair(1).is_ok()); }
    for (i, (process, [reader, _])) in pipes.iter().copied().enumerate() {
        events.select_process(process).unwrap();
        let mut byte = [0];
        assert_eq!(events.read(reader as u64, &mut byte), 1);
        assert_eq!(byte, [i as u8]);
    }
    let (process, last) = pipes.pop().unwrap();
    events.select_process(process).unwrap();
    for fd in last { assert_eq!(events.close(fd as u64), 0); }
    assert!(events.pipe(0).is_ok());
}

#[test]
fn stream_buffers_follow_the_last_alias_and_reuse_starts_empty() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"x"), 1);
    assert_eq!(events.duplicate_at(b, 8, false), 8);
    // Fill the remaining buffers without depending on the per-process fd limit.
    for buffer in 2..STREAM_BUFFERS {
        let occupied = EventDescriptors::stream(buffer, None, None, MessageDelivery::Stream);
        assert_eq!(events.streams[buffer].writer().write(b"x"), Ok(1));
        events.allocate(occupied, 0).unwrap();
    }
    events.close(a);
    events.close(b);
    assert_eq!(events.socket_pair(1), Err(-105));
    assert_eq!(events.peek(8, &mut [0]), 1);
    events.close(8);
    let [_, fresh] = events.socket_pair(1).unwrap();
    assert_eq!(events.read(fresh as u64, &mut [0]), -11);
}

#[test]
fn shutdown_reclaims_only_drained_directions_without_closing_handles() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"x"), 1);
    assert_eq!(events.local_shutdown(a, 2), 0);
    assert_ne!(events.stream_buffers().ok(), Some([0, 1]));
    let mut byte = [0];
    assert_eq!(events.read(b, &mut byte), 1);
    assert_eq!(byte, [b'x']);
    assert_eq!(events.stream_buffers(), Ok([0, 1]));
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(tx, b"y"), 1);
    assert_eq!(events.read(b, &mut byte), 0);
    assert_eq!(events.write(a, b"z"), -32);
    assert_eq!(events.close(a), 0);
    assert_eq!(events.close(b), 0);
    assert_eq!(events.read(rx, &mut byte), 1);
    assert_eq!(byte, [b'y']);
}

#[test]
fn drained_disconnected_stream_releases_storage_before_close() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"xy"), 2);
    assert_eq!(events.close(a), 0);
    let mut byte = [0];
    assert_eq!(events.read(b, &mut byte), 1);
    assert_eq!(byte, [b'x']);
    assert_ne!(events.stream_buffers().ok(), Some([0, 1]));
    assert_eq!(events.read(b, &mut byte), 1);
    assert_eq!(byte, [b'y']);
    assert_eq!(events.stream_buffers(), Ok([0, 1]));
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(tx, b"z"), 1);
    assert_eq!(events.peek(b, &mut byte), 0);
    assert_eq!(events.read(b, &mut byte), 0);
    assert_eq!(events.write(b, b"!"), -32);
    assert_eq!(events.read(rx, &mut byte), 1);
    assert_eq!(byte, [b'z']);
}

#[test]
fn replacing_an_inherited_listener_keeps_the_parent_listening() {
    if !PRIVATE_INET { return; }
    let mut events = EventDescriptors::new();
    assert_eq!(events.loopback_socket(3, 0, 80, LoopbackOperation::Bind(0)), 0);
    assert_eq!(events.local_listen(3, 1), 0);
    let port = events.private_port(3).unwrap();
    let [parent, fork_vm] = events.socket_pair(1 | CLOEXEC).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.duplicate_at(fork_vm, 3, false), 3);
    events.close_on_exec(1).unwrap();
    assert_eq!(events.write(3, b"x"), 1);
    events.select_process(0).unwrap();
    assert!(events.local_listening(3));
    assert_eq!(events.private_port(3), Some(port));
    let mut byte = [0];
    assert_eq!(events.read(parent, &mut byte), 1);
    assert_eq!(byte, *b"x");
}

#[test]
fn listener_queues_clients_in_order_and_releases_the_rest() {
    if STREAM_BUFFERS < 4 { return; }
    let mut e = EventDescriptors::new();
    let path = b"/tmp/queue";
    let server = e.unix_socket(0) as u64;
    assert_eq!(e.unix_bind(server, path, 0o600), 0);
    assert_eq!(e.local_listen(server, 2), 0);
    let [a,b,c] = [(); 3].map(|_| e.unix_socket(0) as u64);
    assert_eq!(e.unix_connect(a, path), 0);
    assert_eq!(e.write(a, b"a"), 1);
    assert_eq!(e.unix_connect(b, path), 0);
    assert_eq!(e.unix_connect(c, path), -11);
    let first = e.local_accept(server, 0) as u64;
    let mut byte = [0];
    assert_eq!(e.read(first, &mut byte), 1);
    assert_eq!(byte, *b"a");
    assert_eq!(e.close(first), 0);
    assert_eq!(e.close(a), 0);
    assert_eq!(e.unix_connect(c, path), 0);
    assert_eq!(e.close(server), 0);
    for fd in [b,c] {
        assert_eq!(e.read(fd, &mut byte), 0);
        assert_eq!(e.close(fd), 0);
    }
    assert!(e.objects.iter().all(Option::is_none));
}

#[test]
fn accept_keeps_peer_address_after_a_short_lived_probe() {
    if !PRIVATE_INET { return; }
    let mut e = EventDescriptors::new();
    assert_eq!(e.loopback_socket(3, 0, 80, LoopbackOperation::Bind(0)), 0);
    assert_eq!(e.local_listen(3, 1), 0);
    let port = e.private_port(3).unwrap();
    assert_eq!(e.loopback_socket(4, 0, 80, LoopbackOperation::Connect(port)), 0);
    let mut expected = [0; 16];
    assert_eq!(e.local_address(4, false, &mut expected), Ok(16));
    assert_eq!(e.close(4), 0);
    let accepted = u64::try_from(e.local_accept(3, 0)).unwrap();
    let mut actual = [0; 16];
    assert_eq!(e.local_address(accepted, true, &mut actual), Ok(16));
    assert_eq!(actual, expected);
    assert_eq!(e.read(accepted, &mut [0]), 0);
}

#[test]
fn binding_an_existing_socket_needs_no_extra_descriptor() {
    if !PRIVATE_INET || OBJECTS <= N { return; }
    let mut events = EventDescriptors::new();
    for _ in 0..N { assert!(events.counter(0, 0) >= 0); }
    assert_eq!(events.counter(0, 0), -24);
    assert_eq!(events.loopback_socket(FD_LIMIT, CLOEXEC, 80, LoopbackOperation::Bind(0)), 0);
    assert!(events.private_port(FD_LIMIT).is_some());
    events.close_on_exec(0).unwrap();
    assert!(events.private_port(FD_LIMIT).is_none());
}

#[test]
fn small_epoll_batches_do_not_starve_later_ready_sockets() {
    let mut events = EventDescriptors::new();
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    for (fd, mask) in [(101, 1), (102, EDGE | 1), (103, 1)] {
        event[..4].copy_from_slice(&mask.to_ne_bytes());
        event[4] = fd;
        assert_eq!(events.ctl(ep, 1, u64::from(fd), &event, true), 0);
    }
    // All three remain readable. The edge is delivered only once.
    for expected in [101, 102, 103, 101, 103] {
        assert_eq!(events.wait(ep, &mut event, |_| 1), 1);
        assert_eq!(event[4], expected);
    }
}

#[test]
fn pipe_writer_reports_capacity_edges_and_reader_loss() {
    let mut events = EventDescriptors::new();
    let [read, write] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, write, &event, false), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.write(write, &[1; PIPE_BYTES]), PIPE_BYTES as i64);
    assert_eq!(events.readiness(write), Some(0));
    // No epoll_wait between filling the pipe and making room again.
    assert_eq!(events.read(read, &mut [0]), 1);
    assert_eq!(events.readiness(write), Some(4));
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.close(read), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    // The new EPOLLERR edge also reports the still-ready EPOLLOUT.
    assert_eq!(event[..4], (8u32 | 4).to_ne_bytes());
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.write(write, b"x"), -32);
}

#[test]
fn local_writer_regains_one_edge_when_peer_reads_between_waits() {
    for (kind, bytes) in [(1, LOCAL_BYTES), (5, 1), (5, 0)] {
        let mut events = EventDescriptors::new();
        let [tx, rx] = events.socket_pair(kind).unwrap().map(|fd| fd as u64);
        let ep = events.create(0) as u64;
        let mut event = [0; 12];
        event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
        assert_eq!(events.ctl(ep, 1, tx, &event, false), 0);
        assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(events.write(tx, &[1; LOCAL_BYTES][..bytes]), bytes as i64);
        assert_eq!(events.readiness(tx), Some(0));
        assert_eq!(events.read(rx, &mut [0]), bytes.min(1) as i64);
        assert_eq!(events.readiness(tx), Some(4));
        assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    }
}

#[test]
fn local_stream_peek_and_final_read_span_a_wrapped_byte_ring() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    let mut data = [0; LOCAL_BYTES];
    let split = LOCAL_BYTES / 2;
    assert_eq!(events.write(tx, &[1; LOCAL_BYTES]), LOCAL_BYTES as i64);
    assert_eq!(events.read(rx, &mut data[..split]), split as i64);
    assert_eq!(events.write(tx, &[2; LOCAL_BYTES]), split as i64);
    assert_eq!(events.close(tx), 0);
    assert_eq!(events.peek(rx, &mut data), LOCAL_BYTES as i64);
    assert!(data[..LOCAL_BYTES - split].iter().all(|&x| x == 1));
    assert!(data[LOCAL_BYTES - split..].iter().all(|&x| x == 2));
    let mut drained = [0; LOCAL_BYTES];
    assert_eq!(events.read(rx, &mut drained), LOCAL_BYTES as i64);
    assert_eq!(drained, data);
    assert_eq!(events.read(rx, &mut drained), 0);
}

#[test]
fn truncated_packet_drops_tail_and_empty_record_survives_disconnect() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(5).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(tx, &[7; LOCAL_BYTES]), LOCAL_BYTES as i64);
    assert_eq!(events.read(rx, &mut [0]), 1);
    assert_eq!(events.read(rx, &mut [0]), -11);
    assert_eq!(events.write_from(tx, &[], 77), 0);
    assert_eq!(events.close(tx), 0);
    assert_eq!(events.packet_options(rx), Some((false, Some(77))));
    assert_eq!(events.read(rx, &mut [0]), 0);
    assert_eq!(events.packet_options(rx), Some((false, None)));
    assert_eq!(events.stream_buffers(), Ok([0, 1]));
}

#[test]
fn new_stream_bytes_signal_an_edge_with_unread_data() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 1).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, rx, &event, false), 0);
    assert_eq!(events.write(tx, b"abc"), 3);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.read(rx, &mut [0]), 1);
    assert_eq!(events.write(tx, b""), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.write(tx, b"d"), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    let mut data = [0; 3];
    assert_eq!(events.read(rx, &mut data), 3);
    assert_eq!(&data, b"bcd");
}

#[test]
fn each_connection_signals_one_edge_even_before_accept() {
    if STREAM_BUFFERS < 4 { return; }
    let mut e = EventDescriptors::new();
    let server = e.unix_socket(0) as u64;
    let path = b"/tmp/accept-edges";
    assert_eq!(e.unix_bind(server, path, 0o600), 0);
    assert_eq!(e.local_listen(server, 2), 0);
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 1).to_ne_bytes());
    assert_eq!(e.ctl(ep, 1, server, &event, false), 0);
    for _ in 0..2 {
        let client = e.unix_socket(0) as u64;
        assert_eq!(e.unix_connect(client, path), 0);
        assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    }
    let extra = e.unix_socket(0) as u64;
    assert_eq!(e.unix_connect(extra, path), -11);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
}

#[test]
fn write_shutdown_signals_readers_even_with_queued_bytes() {
    let mut e = EventDescriptors::new();
    let [tx, rx] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 1).to_ne_bytes());
    assert_eq!(e.ctl(ep, 1, rx, &event, false), 0);
    assert_eq!(e.write(tx, b"abc"), 3);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(e.local_shutdown(tx, 1), 0);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    let mut data = [0; 4];
    assert_eq!(e.read(rx, &mut data), 3);
    assert_eq!(&data[..3], b"abc");
    assert_eq!(e.read(rx, &mut data), 0);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(e.write(rx, b"x"), 1);
}

#[test]
fn stream_edge_reports_all_currently_ready_interests() {
    let mut e = EventDescriptors::new();
    let [tx, rx] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    let (input, output, half_closed) = (1, 4, 0x2000);
    event[..4].copy_from_slice(&(EDGE | input | output | half_closed).to_ne_bytes());
    assert_eq!(e.ctl(ep, 1, rx, &event, false), 0);
    let mut expect = |e: &mut EventDescriptors<'_>, mask: u32| {
        assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(event[..4], mask.to_ne_bytes());
        assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    };
    expect(&mut e, output);
    assert_eq!(e.write(tx, b"a"), 1);
    expect(&mut e, input | output);
    assert_eq!(e.local_shutdown(tx, 1), 0);
    expect(&mut e, input | output | half_closed);
    assert_eq!(e.read(rx, &mut [0]), 1);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
}

#[test]
fn epoll_capacity_follows_live_watches_instead_of_stream_count() {
    let mut events = EventDescriptors::new();
    let busy = events.create(0) as u64;
    let quiet = events.create(0) as u64;
    let mut event = [0; 12];
    event[0] = 1;
    assert_eq!(events.ctl(quiet, 1, 1000, &event, true), 0);
    let count = (crate::descriptor_layout::STREAM_COUNT + 3).max(32);
    for i in 0..count {
        assert_eq!(events.ctl(busy, 1, 1000 + i as u64, &event, true), 0);
    }
    let mut out = vec![0; 12 * count];
    assert_eq!(events.wait(busy, &mut out, |_| 1), count as i64);
    assert_eq!(events.wait(quiet, &mut out, |_| 1), 1);
    assert_eq!(events.close(busy), 0);
    let reused = events.create(0) as u64;
    assert_eq!(reused, busy);
    assert_eq!(events.wait(reused, &mut out, |_| 1), 0);
    assert_eq!(events.wait(quiet, &mut out, |_| 1), 1);
}

#[test]
fn epoll_pool_recovers_on_delete_and_final_close() {
    let mut events = EventDescriptors::new();
    let ep = events.create(0) as u64;
    let other = events.create(0) as u64;
    let mut event = [0; 12];
    event[0] = 1;
    for i in 0..WATCH_CAPACITY {
        assert_eq!(events.ctl(ep, 1, 1000 + i as u64, &event, true), 0);
    }
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(ep), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.ctl(other, 1, 999, &event, true), -28);
    assert_eq!(events.ctl(ep, 3, 1000, &event, true), 0);
    assert_eq!(events.ctl(ep, 2, 1000, &[], true), 0);
    assert_eq!(events.ctl(other, 1, 999, &event, true), 0);
    assert_eq!(events.close(ep), 0);
    assert_eq!(events.ctl(other, 1, 1000, &event, true), 0);
    assert_eq!(events.wait(other, &mut [0; 24], |_| 1), 2);
}

#[test]
fn last_two_descriptions_keep_their_identity_through_epoll_and_close() {
    let mut events = EventDescriptors::new();
    for i in 0..OBJECTS - 2 {
        assert_eq!(events.allocate(EventObject::Counter(0), 0).map(usize::from), Ok(i));
    }
    let ep = events.create(0) as u64;
    let fd = events.counter(1, 0) as u64;
    assert_eq!(events.index(ep), Some(OBJECTS - 2));
    assert_eq!(events.index(fd), Some(OBJECTS - 1));
    let mut event = [0; 12];
    event[0] = 1;
    assert_eq!(events.ctl(ep, 1, fd, &event, false), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.close(fd), 0);
    assert_eq!(events.counter(1, 0), fd as i64);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert!(events.objects[0].is_some());
}

#[test]
fn repeated_fork_exec_and_exit_release_unread_rights_and_event_objects() {
    use crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool;
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let packages = pool.table(1).unwrap();
    let mut files = crate::open_files::OpenFiles::new();
    let mut events = EventDescriptors::new();
    let parent = events.counter(0, 0);
    assert!(parent >= 0);
    let mut watch = [0; 12];
    watch[0] = 1;

    // Reuse one process table for more lifetimes than there are descriptions.
    for round in 0..=OBJECTS {
        events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
        events.select_process(1).unwrap();
        let ep = events.create(CLOEXEC);
        assert!(ep >= 0);
        let [tx, rx] = events.socket_pair(5 | CLOEXEC).unwrap();
        assert_eq!(events.ctl(ep as u64, 1, rx as u64, &watch, false), 0);
        // The unread packet holds the last reference to its sender after close.
        assert_eq!(events.send_rights(&mut files, packages, tx as u64, b"x", 1, &tx.to_le_bytes()), 1);
        assert_eq!(events.close(tx as u64), 0);
        if round % 2 == 0 {
            events.close_on_exec(1).unwrap();
            assert!(events.entry(parent as u64).is_some());
        }
        events.close_all(1).unwrap();
        events.discard_rights(&mut files, packages);
        events.select_process(0).unwrap();
        assert_eq!(events.entry(parent as u64).unwrap().references, 1);
        assert_eq!(events.objects.iter().flatten().count(), 1);
    }
    assert_eq!(events.close(parent as u64), 0);
    assert!(events.objects.iter().all(Option::is_none));
}

#[test]
fn process_exit_returns_event_capacity_after_exhaustion() {
    let mut events = EventDescriptors::new();
    let per_process = (FD_LIMIT - BASE) as usize;
    let capacity = OBJECTS.min(per_process * PROCESS_TABLES);
    for index in 0..capacity {
        events.select_process(index / per_process).unwrap();
        assert!(events.counter(0, 0) >= 0);
    }
    // A full local table takes precedence over global exhaustion. Probe
    // from a table with room whenever the configuration permits it.
    let target = (capacity / per_process).min(PROCESS_TABLES - 1);
    events.select_process(target).unwrap();
    let full = capacity == per_process * PROCESS_TABLES;
    assert_eq!(events.create(0), if full { -24 } else { -23 });
    events.close_all(0).unwrap();
    if full {
        events.select_process(0).unwrap();
    }
    assert!(events.create(0) >= 0);
    for process in 0..PROCESS_TABLES {
        events.close_all(process).unwrap();
    }
    assert!(events.objects.iter().all(Option::is_none));
}

#[test]
fn edge_readers_observe_each_write_before_the_queue_drains() {
    let mut e = EventDescriptors::new();
    let ep = e.create(0) as u64;
    let counter = e.counter(0, NONBLOCK) as u64;
    let [reader, writer] = e.pipe(NONBLOCK).unwrap().map(|fd| fd as u64);
    for (rx, tx) in [(reader, writer), (counter, counter)] {
        let mut event = [0; 12];
        event[..4].copy_from_slice(&(EDGE | 1).to_le_bytes());
        assert_eq!(e.ctl(ep, 1, rx, &event, false), 0);
        for _ in 0..2 {
            assert_eq!(e.write(tx, &1u64.to_le_bytes()), 8);
            assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
            assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
        }
    }
}

#[test]
fn saturated_counter_becomes_writable_after_read() {
    let mut e = EventDescriptors::new();
    let fd = e.counter(0, NONBLOCK) as u64;
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_le_bytes());
    assert_eq!(e.ctl(ep, 1, fd, &event, false), 0);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(e.write(fd, &(u64::MAX - 1).to_le_bytes()), 8);
    assert_eq!(e.readiness(fd), Some(1));
    assert_eq!(e.read(fd, &mut [0; 8]), 8);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
}

#[test]
fn default_pool_covers_independent_process_tables() {
    use crate::shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK;
    let demand = (1 + MAX_FORK_VMS_PER_BANK) * N;
    let capacity = LAUNCH.event_objects.resolve(demand, u16::MAX as usize);
    assert_eq!(OBJECTS, capacity);
    let mut events = EventDescriptors::new();
    for process in 0..=MAX_FORK_VMS_PER_BANK {
        events.select_process(process).unwrap();
        for fd in BASE..FD_LIMIT {
            if process * N + (fd - BASE) as usize == capacity {
                assert_eq!(events.create(0), -23);
                return;
            }
            assert_eq!(events.create(0), fd as i64);
        }
    }
}

#[test]
fn partial_pipe_space_rearms_an_atomic_writer_after_a_read() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(NONBLOCK).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, writer, &event, false), 0);
    assert_eq!(events.write(writer, &[1; PIPE_BYTES - 1]), PIPE_BYTES as i64 - 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.write(writer, b"ab"), -11);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(reader), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.read(reader, &mut []), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.read(reader, &mut [0]), 1);
    events.select_process(0).unwrap();
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.write(writer, b"ab"), 2);
}

#[test]
fn draining_a_closed_pipe_cannot_signal_a_reused_writer_index() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.counter(0, 0), writer as i64);
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, writer, &event, false), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.read(reader, &mut [0]), 1);
    assert_eq!(events.read(reader, &mut [0]), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
}

#[test]
fn epoll_waiters_follow_inherited_descriptions_not_reused_numbers() {
    let mut events = EventDescriptors::new();
    let ep = events.create(0) as u64;
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert!(events.shares_description(ep, 1, ep));
    events.select_process(1).unwrap();
    assert_eq!(events.close(ep), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.close(ep), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.create(0), ep as i64);
    events.select_process(0).unwrap();
    assert!(!events.shares_description(ep, 1, ep));
}

#[test]
fn pipe_alias_reservation_follows_fork_and_exec() {
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let mut events = EventDescriptors::new();
    events.packages = pool;
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let target = PACKAGE_FD;
    assert_eq!(events.duplicate_at(reader, target, false), target as i64);
    assert_eq!(events.duplicate_at(writer, target, true), target as i64);
    pool.inherit(0, 1).unwrap();
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    let parent = pool.table(0).unwrap();
    let inherited = pool.table(1).unwrap();
    assert_ne!(inherited.open(0, false).unwrap(), target);
    events.close_on_exec(1).unwrap();
    assert_eq!(inherited.open(1, false), Some(target));
    let source = parent.open(2, false).unwrap();
    assert_ne!(source, target);
    assert_eq!(parent.duplicate_at(source, target, false), Some(target as i64));
    assert_eq!(events.close(target), 0);
    assert_eq!(parent.lookup(target), Some((2, 0)));
    assert_eq!(inherited.lookup(target), Some((1, 0)));
}
