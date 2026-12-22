// SPDX-License-Identifier: GPL-2.0-only
use crate::guest_memory_layout::LaunchGrants;
use super::*;
static RAM: GuestRam = GuestRam::new();

#[test]
fn script_reply_is_bounded_and_consumed_once() {
    let mut process = SyscallState::new(0);
    let mut path = [0; SCRIPT_BYTES];
    path[..4].copy_from_slice(b"tool");
    let mut packet = [0; 8 + SCRIPT_BYTES + 1];
    packet[8..13].copy_from_slice(b"#!/sh");
    for (ret, size, expected) in [(5i64, 4, -5i64), (257, 257, -5), (-2, 0, -2), (-2, 1, -5), (5, 5, 59)] {
        process.pending = Some(PendingReply::Script { rip: 123, path, len: 4 });
        packet[..8].copy_from_slice(&ret.to_le_bytes());
        let mut result = 0;
        assert!(process.complete(&RAM, &mut result, ReceiveResult::Message(8 + size), &packet));
        assert_eq!(result as i64, expected);
        assert_eq!(process.waiting_endpoint_index(), None);
        assert_eq!(process.script_retry(), (expected == 59).then_some(123));
    }
    assert_eq!(process.take_script(|p, h| {
        assert_eq!(p, b"tool");
        assert_eq!(h, b"#!/sh");
        Ok(3)
    }), Some(Ok(3)));
    assert_eq!(process.script_retry(), None);
}

#[test]
fn guest_cpu_only_advertises_available_v2_instructions() {
    assert_eq!(cpuid(1, u32::MAX)[2], 0x0098_2201);
    assert_eq!(cpuid(1, SSE3)[2], SSE3);
    assert_eq!(cpuid(1, 0)[2], 0);
    assert_eq!(cpuid(0x8000_0001, u32::MAX)[2], LAHF_SAHF);
    assert_eq!(cpuid(0x8000_0001, 0)[2], 0);
    assert_eq!(cpuid(7, u32::MAX), [0; 4]);
    use toy_abi::resource_manager_calls::{MAP_READ, MAP_WRITE, UNMAP, HANDLE_MASK};
    use crate::guest_memory_layout::{DOORBELL_LEAF, RETIRE_LEAF};
    for leaf in [MAP_READ, MAP_WRITE, UNMAP, DOORBELL_LEAF, RETIRE_LEAF] {
        assert_eq!(cpuid(leaf, u32::MAX), [0; 4]);
        assert_eq!(cpuid(leaf | HANDLE_MASK, u32::MAX), [0; 4]);
    }
}

#[test]
fn cloned_threads_keep_the_process_file_table() {
    for parent_table in 0..super::super::guest_memory_layout::BASE_THREAD_CAPACITY {
        let parent = SyscallState::new(parent_table);
        let fork_call = parent.for_fork(1);
        assert_eq!(fork_call.endpoint_index(), 1);
        assert_eq!(fork_call.for_fork(2).file_table, parent_table);
    }
}

#[test]
fn only_guest_kernel_handlers_have_the_local_route() {
    let guest_kernel = [14, 39, 40, 63, 96, 100, 102, 104, 107, 108, 110, 115, 117, 118, 119, 120, 126, 157, 186, 201, 218, 228, 229];
    for nr in (0..=1024).chain([1 << 30, 1 << 32, u64::MAX]) {
        assert_eq!(route(nr) == SyscallRoute::GuestKernel, guest_kernel.contains(&nr), "syscall {nr}");
    }
}

#[test]
fn only_reviewed_syscalls_can_run_with_peers() {
    let allowed = [0, 1, 7, 13, 20, 44, 45, 143, 145, 204, 233, 281, 291, 309];
    for nr in (0..=1024).chain([1 << 30, 1 << 32, u64::MAX]) {
        assert_eq!(
            route(nr) == SyscallRoute::Concurrent,
            allowed.contains(&nr),
            "syscall {nr}"
        );
    }
}

#[test]
fn stream_clock_follows_the_request_even_after_dup() {
    static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
    let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
    assert!(!process.needs_clock());
    let reply = PendingReply::buffer(OutputLayout::Bytes, 0, 1);
    assert_eq!(process.publish([READ, 97, 0, 1], &mut [0; HEADER], reply), Some(true));
    assert!(process.needs_clock());
    let mut result = 0;
    assert!(process.complete(&RAM, &mut result, ReceiveResult::Invalid, &[]));
    assert!(!process.needs_clock());
}

#[test]
fn pending_syscall_waits_only_for_an_empty_endpoint_index() {
    let mut process = SyscallState {
        rpc_endpoints: &APPLICATION_ENDPOINTS,
        endpoint_index: 0,
        file_table: 0,
        pending: Some(PendingReply::Scalar),
    };
    let mut result = 17;
    assert!(!process.complete(&RAM, &mut result, ReceiveResult::Empty, &[]));
    assert!(process.pending.is_some());
    assert_eq!(result, 17);
    assert!(process.complete(&RAM, &mut result, ReceiveResult::Invalid, &[]));
    assert!(process.pending.is_none());
    assert_eq!(result as i64, -5);
    assert!(process.ready(&RAM, &mut result));
}

#[test]
fn syscall_reply_must_match_the_pending_operation() {
    let read = PendingReply::buffer(OutputLayout::Bytes, 0, 4);
    let chunk = |offset| PendingReply::Buffer {
        layout: OutputLayout::WriteCount, addr: 0, capacity: LIMIT,
        next: Some(TransferProgress { fd: Fd(16), offset, total: LIMIT * 2, done: LIMIT }),
    };
    for (expected, ret, bytes, want) in [
        (PendingReply::buffer(OutputLayout::Fixed, 0, 4), 1, 4, -5),
        (PendingReply::buffer(OutputLayout::Fixed, 0, 4), 0, 3, -5),
        (PendingReply::buffer(OutputLayout::EpollEvents, 0, 2), 1, 1, -5),
        (PendingReply::buffer(OutputLayout::WriteCount, 0, 2), 1, 1, -5),
        (chunk(None), -9, 0, LIMIT as i64),
        (chunk(None), -9, 1, -5),
        (chunk(None), FULL_FILE_CHUNK, 0, (2 * LIMIT) as i64),
        (chunk(Some(0)), FULL_FILE_CHUNK, 0, -5),
        (PendingReply::buffer(OutputLayout::WriteCount, 0, LIMIT), FULL_FILE_CHUNK, 0, -5),
        (read, 500i64, 0, -5),
        (read, 1, 0, -5),
        (read, 1, 2, -5),
        (read, 5, 5, -5),
        (read, 0, 0, 0),
        (read, -9, 0, -9),
        (read, -9, 1, -5),
        (read, -4096, 0, -5),
        (
            PendingReply::buffer(OutputLayout::Bytes, usize::MAX, 0),
            1,
            0,
            -5,
        ),
        (PendingReply::Scalar, 16, 0, 16),
        (PendingReply::Scalar, 0, 7, -5),
        (PendingReply::Scalar, 1, 8, -5),
        (PendingReply::Scalar, 0, 8, -5), // an open returns only a scalar fd
        (PendingReply::Scalar, 3, 0, 3),
        (PendingReply::Scalar, 1, 1, -5),
        (PendingReply::buffer(OutputLayout::WriteCount, 0, 2), 2, 0, 2),
        (PendingReply::buffer(OutputLayout::WriteCount, 0, 2), 3, 0, -5),
    ] {
        let mut process = SyscallState {
            rpc_endpoints: &APPLICATION_ENDPOINTS,
            endpoint_index: 0,
            file_table: 0,
            pending: Some(expected),
        };
        let mut packet = [0xff; 16];
        packet[..8].copy_from_slice(&ret.to_le_bytes());
        let mut result = 0;
        assert!(process.complete(&RAM, &mut result, ReceiveResult::Message(8 + bytes), &packet));
        assert!(process.pending.is_none());
        assert_eq!(result as i64, want);
    }
}

#[test]
fn select_copies_high_words_and_masks_padding_before_publish() {
    use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint, DomainKind};
    use super::super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
    static HIGH: LinuxPages = LinuxPages::new();
    static MAPPED: GuestRam = GuestRam::with_test_bank(&HIGH, super::super::guest_memory::workload::FILES, &RPC_ENDPOINTS);
    ExtendedPageTable::new().init(&MAPPED, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    let base = STACK_TOP - 4096;
    let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
    let mut regs = [0; 15];
    regs[0] = SELECT;
    regs[5] = (FD_SET_BYTES * 8 + 1) as u64;
    assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
    assert_eq!(regs[0] as i64, -22);
    for width in [128, FD_SET_BYTES] {
        for (returned, expected) in [(1, 2), (2, -5)] {
            let mut input = vec![0; 2 * width];
            input[16] = 2; // read fd 129
            input[2 * width - 1] = 0xff; // only the first bit of the last byte is below nfds
            assert!(MAPPED.write(base, &input));
            regs[0] = 270; // pselect6
            regs[5] = (8 * width - 7) as u64;
            regs[4] = base as u64;
            regs[3] = (base + width) as u64;
            assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
            let mut request = vec![0; HEADER + 2 * (width - 8)];
            assert_eq!(service.receive(&mut request), ReceiveResult::Message(request.len()));
            assert_eq!(word(&request, 0), Some(SELECT));
            assert_eq!(request[HEADER + 8], 2);
            assert_eq!(request[request.len() - 1], 1);
            let mut reply = vec![0; 8 + 2 * width];
            reply[0] = 2;
            reply[8 + 16] = 2;
            reply[8 + 2 * width - 1] = returned;
            assert!(service.send(&reply));
            let mut result = 0;
            assert!(process.ready(&MAPPED, &mut result));
            assert_eq!(result as i64, expected);
            let mut output = vec![0; 2 * width];
            assert!(MAPPED.read(base, &mut output));
            if expected == 2 { input[2 * width - 1] = 1; }
            assert_eq!(output, input);
        }
    }
}

#[test]
fn readlink_keeps_the_destination_private_and_bounds_the_reply() {
    use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint, DomainKind};
    use super::super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
    static HIGH: LinuxPages = LinuxPages::new();
    static MAPPED: GuestRam = GuestRam::with_test_bank(&HIGH, super::super::guest_memory::workload::FILES, &RPC_ENDPOINTS);
    ExtendedPageTable::new().init(&MAPPED, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    let base = STACK_TOP - 4096;
    let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
    let path = b"/proc/self/cwd";
    assert!(MAPPED.write(base, b"/proc/self/cwd\0"));
    let dst = base + 128;
    assert!(MAPPED.write(dst, b"xxxx"));
    let mut regs = [0; 15];
    regs[0] = READLINK;
    regs[5] = base as u64;
    regs[4] = dst as u64;
    regs[3] = 3;
    assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
    let mut packet = [0; HEADER + 14];
    assert_eq!(service.receive(&mut packet), ReceiveResult::Message(packet.len()));
    assert_eq!(word(&packet, 2), Some(0));
    assert_eq!(word(&packet, 3), Some(3));
    assert_eq!(&packet[HEADER..], path);
    assert!(service.send(&[3, 0, 0, 0, 0, 0, 0, 0, b'/', b't', b'm']));
    let mut result = 0;
    assert!(process.ready(&MAPPED, &mut result));
    assert_eq!(result, 3);
    let mut data = [0; 4];
    assert!(MAPPED.read(dst, &mut data));
    assert_eq!(&data, b"/tmx");
}

#[test]
fn io_preserves_send_flags_and_advances_only_acknowledged_bytes() {
    use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint, DomainKind};
    use super::super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
    static HIGH: LinuxPages = LinuxPages::new();
    static MAPPED: GuestRam = GuestRam::with_test_bank(&HIGH, super::super::guest_memory::workload::FILES, &RPC_ENDPOINTS);
    ExtendedPageTable::new().init(&MAPPED, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    let base = STACK_TOP - 4096;
    let sender = [17u32, 123, 456].map(u32::to_ne_bytes).concat();
    assert_eq!(receive_control(&MAPPED, (base, 32), &[0; 12]), None);
    assert_eq!(receive_control(&MAPPED, (base, 27), &sender), Some((0, 8)));
    assert_eq!(receive_control(&MAPPED, (base, 32), &[0; 4]), None);
    assert_eq!(receive_control(&MAPPED, (base, 32), &[1; 5]), None);
    assert_eq!(receive_control(&MAPPED, (usize::MAX, 32), &sender), None);
    assert_eq!(receive_control(&MAPPED, (base, 32), &sender), Some((32, 0)));
    let mut control = [0; 32];
    assert!(MAPPED.read(base, &mut control));
    assert_eq!(&control[16..28], sender.as_slice());
    assert_eq!(&control[28..], &[0; 4]);
    let mut both = sender.clone();
    both.extend_from_slice(&42i32.to_ne_bytes());
    both.extend([1, 0]);
    let mut rights = [0; RIGHTS_BYTES];
    assert_eq!(receive_control(&MAPPED, (base, 52), &both), Some((52, 0)));
    assert_eq!(send_rights(&MAPPED, base + 32, 20, &mut rights), Ok(4));
    assert_eq!(rights[..4], 42i32.to_ne_bytes());
    assert_eq!(send_rights(&MAPPED, base, 20, &mut rights), Err(95));
    assert_eq!(send_rights(&MAPPED, usize::MAX, 20, &mut rights), Err(14));
    assert_eq!(receive_control(&MAPPED, (base, 32), &both), Some((32, 8)));
    assert_eq!(receive_control(&MAPPED, (0, 0), &[0, RIGHTS_TRUNCATED]), Some((0, 8)));
    let fds = [33u32, 16, 24, 17, 34].map(u32::to_ne_bytes).concat();
    let mut batch = fds.clone();
    batch.extend([5, 0]);
    assert_eq!(receive_control(&MAPPED, (base, 40), &batch), Some((40, 0)));
    assert_eq!(send_rights(&MAPPED, base, 40, &mut rights), Ok(20));
    assert_eq!(&rights[..20], fds.as_slice());
    batch[21] = RIGHTS_TRUNCATED;
    assert_eq!(receive_control(&MAPPED, (base, 36), &batch), Some((36, 8)));
    batch[20] = 6;
    assert_eq!(receive_control(&MAPPED, (base, 40), &batch), None);
    let data = [0x5au8; LIMIT + 7];
    assert!(MAPPED.write(base, &data));
    for flags in [MSG_DONTWAIT, MSG_DONTWAIT | MSG_NOSIGNAL] {
        let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
        let mut regs = [0; 15];
        regs[0] = SENDTO;
        regs[5] = 32;
        regs[4] = base as u64;
        regs[3] = 78;
        regs[9] = flags;
        assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
        let mut packet = [0; HEADER + 78];
        assert_eq!(service.receive(&mut packet), ReceiveResult::Message(packet.len()));
        assert_eq!(word(&packet, 0), Some(WRITE));
        assert_eq!(word(&packet, 2), Some(flags));
        assert_eq!(&packet[HEADER..], &data[..78]);
        assert!(service.send(&(-11i64).to_le_bytes()));
        let mut result = 0;
        assert!(process.ready(&MAPPED, &mut result));
        assert_eq!(result as i64, -11);
    }
    for (final_reply, expected) in [(7i64, LIMIT + 7), (3, LIMIT + 3), (-28, LIMIT)] {
        let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
        let mut regs = [0; 15];
        regs[0] = PWRITE;
        regs[5] = 16;
        regs[4] = base as u64;
        regs[3] = data.len() as u64;
        regs[9] = 0x12345678;
        assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
        let mut result = 0;
        for (done, count, response) in [(0, LIMIT, LIMIT as i64), (LIMIT, 7, final_reply)] {
            let mut packet = [0; HEADER + LIMIT];
            assert_eq!(service.receive(&mut packet), ReceiveResult::Message(HEADER + count));
            assert_eq!(word(&packet, 2), Some(regs[9] + done as u64));
            assert_eq!(&packet[HEADER..HEADER + count], &data[done..done + count]);
            assert!(service.send(&response.to_le_bytes()));
            if done == 0 {
                RPC_ENDPOINTS.wait_for_request();
                assert!(RPC_ENDPOINTS.service_wait.is_parked());
            }
            assert_eq!(process.ready(&MAPPED, &mut result), done != 0);
            assert!(!RPC_ENDPOINTS.service_wait.is_parked());
        }
        assert_eq!(result, expected as u64);
    }
    for op in [READ, WRITE] {
        for regular in [false, true] {
            let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
            let mut regs = [0; 15];
            regs[0] = op;
            regs[5] = 16;
            regs[4] = base as u64;
            regs[3] = (LIMIT + 7) as u64;
            assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
            let mut result = 0;
            for (part, count) in [LIMIT, 7].into_iter().enumerate() {
                let mut packet = [0; HEADER + LIMIT];
                let payload = if op == READ { 0 } else { count };
                assert_eq!(service.receive(&mut packet), ReceiveResult::Message(HEADER + payload));
                assert_eq!(word(&packet, 0), Some(op));
                assert_eq!(word(&packet, 2), Some(if part == 0 { ASK_FILE_CONTINUATION } else { CONTINUE_FILE_IO }));
                let continuing = regular && part == 0;
                let ret = if continuing { FULL_FILE_CHUNK } else { count as i64 };
                let mut reply = [0x5a; 8 + LIMIT];
                reply[..8].copy_from_slice(&ret.to_le_bytes());
                assert!(process.waiting_for_service());
                assert!(service.send(&reply[..8 + if op == READ { count } else { 0 }]));
                assert!(!process.waiting_for_service());
                assert_eq!(process.ready(&MAPPED, &mut result), !continuing);
                if !continuing { break; }
            }
            assert_eq!(result as usize, if regular { LIMIT + 7 } else { LIMIT });
        }
    }
    let mut mapped = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
    mapped.pending = Some(PendingReply::Mapped(0));
    assert!(!mapped.waiting_for_service());
    for (ret, bytes, want) in [(7i64, 7, (LIMIT + 7) as i64), (2, 2, (LIMIT + 2) as i64),
        (0, 0, LIMIT as i64), (-5, 0, LIMIT as i64), (7, 6, -5)] {
        let mut process = SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
        assert!(MAPPED.write(base, &[0; LIMIT + 8]));
        let mut regs = [0; 15];
        regs[0] = PREAD;
        regs[5] = 16;
        regs[4] = base as u64;
        regs[3] = (LIMIT + 7) as u64;
        regs[9] = 4096;
        assert_eq!(process.call(&MAPPED, &mut regs), Some(true));
        let mut result = 0;
        for (done, requested, returned, supplied) in [(0, LIMIT, LIMIT as i64, LIMIT), (LIMIT, 7, ret, bytes)] {
            let mut packet = [0; HEADER];
            assert_eq!(service.receive(&mut packet), ReceiveResult::Message(HEADER));
            assert_eq!(word(&packet, 2), Some(4096 + done as u64));
            assert_eq!(word(&packet, 3), Some(requested as u64));
            let mut reply = [0x5a; 8 + LIMIT];
            reply[..8].copy_from_slice(&returned.to_le_bytes());
            assert!(service.send(&reply[..8 + supplied]));
            if done == 0 {
                RPC_ENDPOINTS.wait_for_request();
                assert!(RPC_ENDPOINTS.service_wait.is_parked());
            }
            assert_eq!(process.ready(&MAPPED, &mut result), done != 0);
            assert!(!RPC_ENDPOINTS.service_wait.is_parked());
        }
        assert_eq!(result as i64, want);
        let mut copied = [0; LIMIT + 8];
        assert!(MAPPED.read(base, &mut copied));
        let written = if want < 0 { LIMIT } else { want as usize };
        assert!(copied[..written].iter().all(|&byte| byte == 0x5a));
        assert!(copied[written..].iter().all(|&byte| byte == 0));
    }
}

#[test]
fn select_reply_accepts_only_requested_high_descriptors_and_exact_count() {
    let wanted = 1u128 << 97;
    for (returned, count, want) in [(wanted, 1i64, 1i64), (wanted << 1, 1, -5), (wanted, 0, -5)] {
        let mut process = SyscallState::new(0);
        let mut requested = [[0; FD_SET_BYTES]; 2];
        requested[0][..16].copy_from_slice(&wanted.to_le_bytes());
        process.pending = Some(PendingReply::Select { ptr: [0; 3], requested, bytes: 16 });
        let mut packet = [0u8; 40];
        packet[..8].copy_from_slice(&count.to_le_bytes());
        packet[8..24].copy_from_slice(&returned.to_le_bytes());
        let mut result = 0;
        assert!(process.complete(&RAM, &mut result, ReceiveResult::Message(packet.len()), &packet));
        assert_eq!(result as i64, want);
    }
}

#[test]
fn sparse_reservation_falls_back_when_the_heap_cannot_fit_a_small_mapping() {
    static RAM: GuestRam = GuestRam::new();
    let mut process = SyscallState::new(0);
    let mut regs = [0; 15];
    let hint = 1u64 << 42;
    regs[5] = hint;
    regs[4] = super::super::guest_memory::PAGE as u64;
    regs[9] = 0x22;
    regs[7] = u64::MAX;
    for (prot, result) in [(3, (-12i64) as u64), (0, hint)] {
        regs[0] = 9;
        regs[3] = prot;
        assert_eq!(process.call(&RAM, &mut regs), Some(true));
        assert_eq!(regs[0], result);
    }
    assert!(RAM.physical(hint as usize).is_none());
    assert_eq!(RAM.change_anonymous(hint as usize, 4096, None), Ok(()));
}

#[test]
fn fragmented_private_buffer_spans_runs_and_returns_all_frames() {
    use super::super::{guest_memory_layout::DomainKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(16).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let top = RAM.map_anonymous(7 * PAGE, 3).unwrap();
    let guard = RAM.map_anonymous(PAGE, 3).unwrap();
    RAM.change_anonymous(top, 7 * PAGE, None).unwrap();
    assert!(RAM.write(guard, b"G"));
    let before = RAM.allocation_stats();
    assert_eq!(&before[2..], &[15 * PAGE, 8 * PAGE]);
    // Three table frames leave exactly twelve data pages.
    assert_eq!(super::anonymous_mapping(&RAM, 0, 13 * PAGE, 3, 0x22), Err(12));
    assert_eq!(RAM.allocation_stats(), before);
    let len = 12 * PAGE;
    let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
    assert!(RAM.user_range(base, len, true));
    let mut buf = vec![0; len];
    assert!(RAM.read(base, &mut buf));
    assert!(buf.iter().all(|&b| b == 0));
    buf.fill(42);
    assert!(RAM.write(base, &buf));
    RAM.change_anonymous(base + len - PAGE, PAGE, Some(1)).unwrap();
    assert!(!RAM.write(base, &vec![0; len]));
    buf.fill(0);
    assert!(RAM.read(base, &mut buf));
    assert!(buf.iter().all(|&b| b == 42));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    RAM.change_anonymous(base, len, None).unwrap();
    assert_eq!(RAM.allocation_stats(), before);
    assert!(!RAM.user_range(base, 1, false));
    assert!(RAM.read(guard, &mut buf[..1]));
    assert_eq!(buf[0], b'G');
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn large_private_buffer_uses_fragmented_grant_before_demand_paging() {
    use super::super::{guest_memory_layout::DomainKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(801).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let top = RAM.map_anonymous(400 * PAGE, 3).unwrap();
    let guard = RAM.map_anonymous(PAGE, 3).unwrap();
    assert!(RAM.write(guard, b"g"));
    RAM.change_anonymous(top, 400 * PAGE, None).unwrap();
    let before = RAM.allocation_stats();
    assert_eq!(&before[2..], &[800 * PAGE, 400 * PAGE]);
    // Four page-table frames must fit in the same grant.
    assert_eq!(RAM.fragmented_buffer(797 * PAGE), Err(12));
    assert_eq!(RAM.allocation_stats(), before);
    let len = 700 * PAGE;
    let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
    assert!(RAM.user_range(base, len, true));
    assert_eq!(RAM.allocation_stats()[2], 96 * PAGE);
    assert!(RAM.write(base + 512 * PAGE - 2, b"data"));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    RAM.change_anonymous(base, len, None).unwrap();
    assert_eq!(RAM.allocation_stats(), before);
    let mut byte = [0];
    assert!(RAM.read(guard, &mut byte));
    assert_eq!(byte, *b"g");
}

#[test]
fn fragmented_private_buffer_reuses_small_holes_without_overcommit() {
    use super::super::{guest_memory_layout::DomainKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(192).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    // Twelve small holes separated by live pages. Even the largest
    // hole is too small for a single half-megabyte allocation.
    let pool = RAM.map_anonymous(192 * PAGE, 3).unwrap();
    for i in 0..12 {
        RAM.change_anonymous(pool + i * 16 * PAGE, 15 * PAGE, None).unwrap();
    }
    let before = RAM.allocation_stats();
    assert_eq!(&before[2..], &[180 * PAGE, 15 * PAGE]);
    let len = 127 * PAGE;
    for _ in 0..2 {
        let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
        assert!(RAM.user_range(base, len, true));
        assert_eq!(RAM.allocation_stats()[2], 50 * PAGE);
        assert_eq!(super::anonymous_mapping(&RAM, 0, len, 3, 0x22), Err(12));
        assert!(RAM.write(base + len - 1, b"x"));
        ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
        RAM.change_anonymous(base, len, None).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
    }
}

#[test]
fn oversized_private_buffer_uses_the_existing_heap_on_demand() {
    use super::super::{guest_memory_layout::DomainKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(12).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let before = RAM.allocation_stats();
    let len = 300 << 20;
    let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
    assert!(RAM.write(base, b"header"));
    let tail = base + len - PAGE;
    assert!(!RAM.sparse_page_fault(tail, 20));
    assert!(!RAM.sparse_page_fault(base + len, 6));
    assert!(RAM.sparse_page_fault(tail, 6));
    let mut data = [1; 4];
    assert!(RAM.read(tail, &mut data));
    assert_eq!(data, [0; 4]);
    assert!(RAM.write(tail, b"tail"));
    RAM.change_anonymous(tail, PAGE, Some(1)).unwrap();
    assert!(!RAM.sparse_page_fault(tail, 7));
    assert!(!RAM.write(tail, b"x"));
    RAM.change_anonymous(base + PAGE, PAGE, Some(0)).unwrap();
    assert!(!RAM.sparse_page_fault(base + PAGE, 6));
    assert!(RAM.sparse_page_fault(base + 2 * PAGE, 4));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    RAM.change_anonymous(base, len, None).unwrap();
    assert!(!RAM.sparse_page_fault(tail, 6));
    assert_eq!(RAM.allocation_stats(), before);
    assert_eq!(RAM.reserve_address_space(base, len), Ok(base));
    assert!(!RAM.sparse_page_fault(base, 6));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn demand_pages_stop_at_the_grant_and_release_on_unmap() {
    use super::super::{guest_memory_layout::DomainKind, guest_memory::{ExtendedPageTable, HeapBudget, LinuxPages, PAGE}};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    // Three table pages and one data page leave no room for another fault.
    RAM.set_heap_budget(HeapBudget::pages(4).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let before = RAM.allocation_stats();
    let len = 8 << 20;
    // A sub-threshold buffer still requires physical backing up front.
    assert_eq!(super::anonymous_mapping(&RAM, 0, 1 << 20, 3, 0x22), Err(12));
    assert_eq!(RAM.allocation_stats(), before);
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    let base = super::anonymous_mapping(&RAM, 0, len, 3, 0x22).unwrap();
    assert!(!RAM.sparse_page_fault(base + PAGE, 6));
    assert!(!RAM.sparse_page_fault(usize::MAX, 4));
    for _ in 0..32 {
        assert_eq!(super::anonymous_mapping(&RAM, 0, len, 3, 0x22), Err(12));
    }
    assert_eq!(RAM.reserve_address_space(base + len, len), Ok(base + len));
    RAM.change_anonymous(base, len, None).unwrap();
    assert_eq!(RAM.allocation_stats(), before);
    assert!(!RAM.sparse_page_fault(base + PAGE, 6));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn explicit_and_large_hinted_reservations_defer_backing_even_when_the_range_fits() {
    use super::super::{guest_memory_layout::DomainKind, guest_memory::{ExtendedPageTable, LinuxPages, PAGE}};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let before = RAM.allocation_stats();
    // Unhinted heap reservations must still support fixed replacements.
    let heap = super::anonymous_mapping(&RAM, 0, 8 << 20, 0, 0x22).unwrap();
    assert_eq!(RAM.replace_anonymous(heap, PAGE, 3), Ok(heap));
    RAM.change_anonymous(heap, 8 << 20, None).unwrap();
    for (hint, len, flags) in [(PAGE, 8 << 20, 0x22), (0, 16 * PAGE, 0x4022), (0, 8 << 20, 0x4022)] {
        assert!(before[3] >= len);
        let base = super::anonymous_mapping(&RAM, hint, len, 0, flags).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
        assert!(!RAM.user_range(base, PAGE, false));
        RAM.change_anonymous(base + PAGE, PAGE, Some(3)).unwrap();
        assert!(RAM.write(base + PAGE, b"data"));
        assert!(!RAM.user_range(base, PAGE, false));
        assert!(RAM.allocation_stats()[2] < before[2]);
        RAM.change_anonymous(base, len, None).unwrap();
        assert_eq!(RAM.allocation_stats(), before);
    }
    if RAM.has_file_views() {
        let len = 8 << 20;
        let base = super::anonymous_mapping(&RAM, PAGE, len, 0, 0x22).unwrap();
        let code = base + PAGE;
        RAM.change_anonymous(code, len - 2 * PAGE, Some(7)).unwrap();
        assert!(!RAM.sparse_page_fault(base, 6));
        assert!(RAM.sparse_page_fault(code, 6));
        assert!(RAM.user_range(code, PAGE, true));
        assert!(!RAM.executable_address(code as u64));
        RAM.change_anonymous(base, len, None).unwrap();
        ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    }
}

#[test]
fn sparse_reservation_grants_no_guest_memory() {
    static RAM: GuestRam = GuestRam::new();
    let mut process = SyscallState::new(0);
    let mut regs = [0; 15];
    let hint = 1u64 << 42;
    regs[0] = 9;
    regs[5] = hint;
    regs[4] = 32 << 30;
    regs[9] = 0x22;
    regs[7] = u64::MAX;
    assert_eq!(process.call(&RAM, &mut regs), Some(true));
    assert_eq!(regs[0], hint);
    assert!(!RAM.user_range(hint as usize, 1, false));
    assert!(!RAM.user_range(hint as usize, 1, true));
    assert!(!RAM.executable_address(hint));
    assert!(RAM.physical(hint as usize).is_none());
    regs[0] = 11;
    assert_eq!(process.call(&RAM, &mut regs), Some(true));
    assert_eq!(regs[0], 0);
    assert!(RAM.change_anonymous(hint as usize, 4096, Some(0)).is_err());
}

#[test]
fn path_copy_checks_each_page_and_stops_at_nul() {
    use super::super::{guest_memory_layout::DomainKind, guest_memory::{ExtendedPageTable, LinuxPages, PAGE}};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let base = RAM.map_anonymous(2 * PAGE, 3).unwrap();
    let start = base + PAGE - 2;
    let mut out = [0xaa; 5];
    assert!(RAM.write(start, b"abc\0"));
    assert_eq!(copy_cstr(&RAM, start, &mut out), Ok(4));
    assert_eq!(&out, b"abc\0\xaa");
    assert_eq!(copy_cstr(&RAM, start, &mut out[..3]), Err(36));
    RAM.change_anonymous(base + PAGE, PAGE, None).unwrap();
    assert_eq!(copy_cstr(&RAM, start, &mut out), Err(14));
    assert!(RAM.write(start, b"a\0"));
    assert_eq!(copy_cstr(&RAM, start, &mut out), Ok(2));
    assert_eq!(copy_cstr(&RAM, usize::MAX, &mut out), Err(14));
}

use super::super::guest_memory_layout::{RpcDirection, RpcEndpoint};

#[test]
fn only_allowlisted_syscall_numbers_reach_ipc_or_local_handlers() {
    use super::super::{
        guest_memory_layout::DomainKind,
        guest_memory::{ExtendedPageTable, STACK_TOP},
    };
    static HIGH: super::super::guest_memory::LinuxPages = super::super::guest_memory::LinuxPages::new();
    static MAPPED: GuestRam = GuestRam::with_linux_pages(&HIGH);
    ExtendedPageTable::new()
        .init(&MAPPED, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM)
        .unwrap();
    let dst = STACK_TOP - 4096;
    let endpoint = APPLICATION_ENDPOINTS.socket_endpoint(0).unwrap();
    let service = RpcEndpoint {
        outbound: RpcDirection::SocketReturn,
        own: endpoint.peer,
        peer: endpoint.own,
    };
    // Each case uses the same real request/reply pair. Keep one owner
    // so the tests cannot race one another for endpoint zero.
    let cases: &[fn(&GuestRam, &RpcEndpoint<'_>, usize)] = &[
        check_stat_and_mode,
        check_filesystem_stats,
        check_path_updates,
        check_memfd_name,
        check_socket_options_and_ioctl,
        check_vector_reads_and_offsets,
        check_gathered_writes,
        check_message_vectors,
        check_limits_and_identity,
        check_file_mapping_replies,
        check_wait_cancellation,
        check_poll_buffers,
        check_poll_masks,
        check_duplicate_flags,
        check_syscall_numbers,
    ];
    for check in cases {
        check(&MAPPED, &service, dst);
    }
}

fn check_filesystem_stats(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    for (nr, arg, path) in [(137, dst as u64, &b"/tmp"[..]), (138, 7, &b""[..])] {
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        regs[0] = nr;
        regs[5] = arg;
        regs[4] = dst as u64;
        assert!(ram.write(dst, b"/tmp\0"));
        let mut msg = [0; HEADER + 4];
        assert_eq!(process.call(ram, &mut regs), Some(true));
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER + path.len()));
        assert_eq!(word(&msg, 0), Some(NEWFSTATAT));
        assert_ne!(word(&msg, 2).unwrap() & STAT_FILESYSTEM, 0);
        assert_eq!(&msg[HEADER..HEADER + path.len()], path);
        let mut reply = [0; 8 + STATFS_BYTES];
        reply[8..].fill(17);
        assert!(service.send(&reply));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 0);
        let mut record = [0; STATFS_BYTES];
        assert!(ram.read(dst, &mut record));
        assert_eq!(record, [17; STATFS_BYTES]);
    }
}

fn check_stat_and_mode(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    {
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        regs[0] = 332;
        regs[4] = dst as u64;
        regs[3] = 0x1000;
        regs[7] = dst as u64;
        assert!(ram.write(dst, &[0]));
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER];
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER));
        assert_eq!((word(&msg, 0), word(&msg, 3)), (Some(NEWFSTATAT), Some(0x1000)));
        assert_ne!(word(&msg, 2).unwrap() & STAT_EXTENDED, 0);
        let mut reply = [0; 8 + STATX_BYTES];
        reply[48..56].copy_from_slice(&123u64.to_le_bytes());
        assert!(service.send(&reply));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 0);
        let mut record = [0; 256];
        assert!(ram.read(dst, &mut record));
        assert_eq!(word(&record, 5), Some(123));
        assert_eq!(record[255], 0);
    }
    for nr in [90, 268, 452] {
        let mut process = SyscallState::new(0);
        assert!(ram.write(dst, b"leaf\0"));
        let mut regs = [0; 15];
        regs[0] = nr;
        regs[5] = if nr == 90 { dst as u64 } else { 37 };
        regs[4] = if nr == 90 { 0o640 } else { dst as u64 };
        regs[3] = 0o640;
        regs[9] = 0x100;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER + 4];
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(msg.len()));
        assert_eq!(word(&msg, 0), Some(CHMOD));
        assert_eq!(word(&msg, 1), Some(if nr == 90 { -100i64 as u64 } else { 37 }));
        assert_eq!(word(&msg, 2), Some(0o640));
        assert_eq!(word(&msg, 3), Some(if nr == 452 { 0x100 } else { 0 }));
        assert_eq!(&msg[HEADER..], b"leaf");
        assert!(service.send(&0i64.to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 0);
    }
}

fn check_path_updates(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    // symlink(2) uses two NUL-terminated strings, like rename(2).
    let mut process = SyscallState::new(0);
    let paths = b"target\0/tmp/link\0";
    assert!(ram.write(dst, paths));
    let mut regs = [0; 15];
    for (nr, dir) in [(SYMLINK, (-100i64) as u64), (266, 17)] {
        regs[0] = nr;
        regs[5] = dst as u64;
        regs[4] = if nr == SYMLINK { (dst + 7) as u64 } else { dir };
        regs[3] = (dst + 7) as u64;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER + 17];
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(msg.len()));
        assert_eq!(word(&msg, 0), Some(SYMLINK));
        assert_eq!(word(&msg, 1), Some(dir));
        assert_eq!(&msg[HEADER..], paths);
        assert!(service.send(&0i64.to_le_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 0);
    }
    for (nr, now) in [(UTIMENSAT, false), (UTIMENSAT, true), (84, false)] {
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        let path = b"/tmp/copy";
        assert!(ram.write(dst, b"/tmp/copy\0"));
        assert!(ram.write(dst + 32, &[7; 32]));
        regs[0] = nr;
        regs[5] = if nr == 84 { dst as u64 } else { -100i64 as u64 };
        regs[4] = dst as u64;
        regs[3] = if now { 0 } else { (dst + 32) as u64 };
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER + 64];
        let start = HEADER + if nr == UTIMENSAT { 32 } else { 0 };
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(start + path.len()));
        assert_eq!(&msg[start..start + path.len()], path);
        if nr == UTIMENSAT {
            assert_eq!(word(&msg, 2), Some(1));
            if now {
                let mut expected = [0; 32];
                expected[0] = 1;
                expected[16] = 1;
                assert_eq!(&msg[HEADER..start], &expected);
            } else {
                assert_eq!(&msg[HEADER..start], &[7; 32]);
            }
        } else {
            assert_eq!((word(&msg, 0), word(&msg, 3)), (Some(UNLINKAT), Some(0x200)));
        }
        assert!(service.send(&0u64.to_le_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
    }
}

fn check_socket_options_and_ioctl(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    // The service decides which lengths it supports. A misbehaving
    // service still cannot return more than the caller offered.
    for len in [2u32, 4, 8] {
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        regs[0] = GETSOCKOPT;
        regs[9] = dst as u64;
        regs[7] = (dst + 8) as u64;
        assert!(ram.write(dst, &[99; 4]));
        assert!(ram.write(dst + 8, &len.to_ne_bytes()));
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER + 4];
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(msg.len()));
        assert_eq!(&msg[HEADER..], &len.to_ne_bytes());
        assert!(service.send(&[0; 12]));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0] as i64, if len < 4 { -5 } else { 0 });
        let mut value = [0; 4];
        assert!(ram.read(dst, &mut value));
        assert_eq!(value, if len < 4 { [99; 4] } else { [0; 4] });
    }
    for n in [3, 4, 5] {
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        regs[0] = IOCTL;
        regs[4] = FIONREAD;
        regs[3] = u64::MAX;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        assert_eq!(regs[0] as i64, -14);
        assert!(process.pending.is_none());
        assert!(ram.write(dst, &[99; 4]));
        regs[0] = IOCTL;
        regs[3] = dst as u64;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER];
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER));
        assert_eq!(word(&msg, 2), Some(FIONREAD));
        assert_eq!(word(&msg, 3), Some(0));
        let mut reply = [0; 13];
        reply[8..12].copy_from_slice(&60i32.to_ne_bytes());
        assert!(service.send(&reply[..8 + n]));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0] as i64, if n == 4 { 0 } else { -5 });
        let mut value = [0; 4];
        assert!(ram.read(dst, &mut value));
        assert_eq!(value, if n == 4 { 60i32.to_ne_bytes() } else { [99; 4] });
    }
    // An unknown ioctl must not dereference or expose the third argument.
    for command in [FIONBIO, FIOASYNC, u64::MAX] {
        let mut process = SyscallState::new(0);
        let mut regs = [0; 15];
        regs[0] = IOCTL;
        regs[4] = command;
        regs[3] = u64::MAX;
        if command != u64::MAX {
            assert_eq!(process.call(ram, &mut regs), Some(true));
            assert_eq!(regs[0] as i64, -14);
            assert!(process.pending.is_none());
            assert!(ram.write(dst, &42u32.to_ne_bytes()));
            regs[0] = IOCTL;
            regs[3] = dst as u64;
        }
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER];
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER));
        assert_eq!(word(&msg, 2), Some(command));
        assert_eq!(word(&msg, 3), Some(if command == u64::MAX { 0 } else { 42 }));
        assert!(service.send(&(-25i64).to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0] as i64, -25);
    }
}

fn check_vector_reads_and_offsets(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    // musl fread supplies a direct buffer followed by its stdio buffer.
    // A short first vector is a valid stream read. A zero-length leading
    // vector must be skipped without dereferencing its address.
    let vector = dst + 64;
    ram.write(vector, &u64::MAX.to_ne_bytes());
    ram.write(vector + 8, &0u64.to_ne_bytes());
    ram.write(vector + 16, &(dst as u64).to_ne_bytes());
    ram.write(vector + 24, &4u64.to_ne_bytes());
    let mut process = SyscallState::new(0);
    for (address, expected) in [(dst, 100), (0, 100), (usize::MAX - 15, -14)] {
        assert!(ram.write(dst, &[0xab; 32]));
        let clock = crate::tsc_ticks::clock(1).unwrap();
        let result = super::super::guest_kernel_local_syscalls::times(address as u64, (clock.0, clock.1 as u32),
            |out, record| ram.copy_out(out as usize, record));
        assert_eq!(result, expected);
        let mut accounting = [0; 32];
        assert!(ram.read(dst, &mut accounting));
        assert_eq!(accounting, if address == dst { [0; 32] } else { [0xab; 32] });
    }
    let mut regs = [0; 15];
    regs[0] = READV;
    regs[4] = vector as u64;
    regs[3] = 2;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    let mut call = [0; HEADER];
    assert_eq!(service.receive(&mut call), ReceiveResult::Message(HEADER));
    assert_eq!((word(&call, 0), word(&call, 3)), (Some(READ), Some(4)));
    let mut reply = [0; 12];
    reply[..8].copy_from_slice(&4u64.to_ne_bytes());
    reply[8..].copy_from_slice(b"test");
    assert!(service.send(&reply));
    assert!(process.ready(ram, &mut regs[0]));
    let mut out = [0; 4];
    ram.read(dst, &mut out);
    assert_eq!(&out, b"test");
    for (nr, offset, op) in [(295, 69, PREAD), (296, 70, PWRITE), (327, 71, PREAD), (328, 72, PWRITE), (327, u64::MAX, READ), (328, u64::MAX, WRITE)] {
        regs[0] = nr;
        regs[9] = offset;
        let mut process = SyscallState::new(0);
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER + 4];
        let write = matches!(nr, 296 | 328);
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER + if write { 4 } else { 0 }));
        assert_eq!(word(&msg, 0), Some(op));
        assert_eq!(word(&msg, 2), Some(if offset == u64::MAX { 0 } else { offset }));
        if write { assert_eq!(&msg[HEADER..], b"test"); }
        assert!(service.send(if write { &reply[..8] } else { &reply }));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 4);
    }
    for nr in [295, 296] {
        regs[0] = nr;
        regs[9] = u64::MAX;
        let mut process = SyscallState::new(0);
        assert_eq!(process.call(ram, &mut regs), Some(true));
        assert_eq!(regs[0] as i64, -22);
        assert!(process.pending.is_none());
    }
}

fn response_vectors(ram: &GuestRam, dst: usize) -> usize {
    let many = dst + 512;
    for i in 0..32 {
        ram.write(many + i * 16, &(dst as u64).to_ne_bytes());
        ram.write(many + i * 16 + 8, &4u64.to_ne_bytes());
    }
    many
}

fn check_gathered_writes(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    let mut regs = [0; 15];
    let mut call = [0; HEADER];
    assert!(ram.write(dst, b"test"));
    // A caller may use one iovec per response header before the body.
    let many = response_vectors(ram, dst);
    regs[0] = WRITEV;
    regs[4] = many as u64;
    regs[3] = 32;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    let mut gathered = [0; HEADER + 128];
    assert_eq!(service.receive(&mut gathered), ReceiveResult::Message(gathered.len()));
    assert_eq!(word(&gathered, 3), Some(128));
    assert!(gathered[HEADER..].chunks_exact(4).all(|bytes| bytes == b"test"));
    assert!(service.send(&128u64.to_ne_bytes()));
    assert!(process.ready(ram, &mut regs[0]));

    let mut regs = [0; 15];
    regs[0] = EPOLL_CREATE;
    regs[5] = 512;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    assert_eq!(service.receive(&mut call), ReceiveResult::Message(HEADER));
    assert_eq!((word(&call, 0), word(&call, 1)), (Some(EPOLL_CREATE1), Some(0)));
    assert!(service.send(&32u64.to_ne_bytes()));
    assert!(process.ready(ram, &mut regs[0]));
    assert_eq!(regs[0], 32);
}

fn check_message_vectors(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    let vector = dst + 64;
    assert!(ram.write(dst, b"test"));
    let many = response_vectors(ram, dst);
    // One sendmsg must preserve the record across all nonempty vectors.
    let header = dst + 256;
    ram.write(header, &[0; 56]);
    ram.write(header + 16, &(many as u64).to_ne_bytes());
    ram.write(header + 24, &32u64.to_ne_bytes());
    ram.write(many + 8, &0u64.to_ne_bytes());
    ram.write(many + 16 + 8, &2u64.to_ne_bytes());
    let mut regs = [0; 15];
    regs[0] = SENDMSG;
    regs[4] = header as u64;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    let mut send = [0; HEADER + 122];
    assert_eq!(service.receive(&mut send), ReceiveResult::Message(send.len()));
    assert_eq!(word(&send, 0), Some(SENDMSG));
    assert_eq!(word(&send, 2), Some(0));
    assert_eq!(&send[HEADER..HEADER + 2], b"te");
    assert!(send[HEADER + 2..].chunks_exact(4).all(|part| part == b"test"));
    assert!(service.send(&122u64.to_ne_bytes()));
    assert!(process.ready(ram, &mut regs[0]));
    assert_eq!(regs[0], 122);
    ram.write(header + 24, &1025u64.to_ne_bytes());
    regs[0] = SENDMSG;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    assert_eq!(regs[0] as i64, -90);
    assert_eq!(service.receive(&mut send), ReceiveResult::Empty);
    // A full-size stream write still carries its descriptor exactly once.
    ram.write(header + 16, &(vector as u64).to_ne_bytes());
    let control = dst + 640;
    let body = dst + 1024;
    assert!(ram.write(body, &[0x5a; LIMIT]));
    assert!(ram.write(vector, &(body as u64).to_ne_bytes()));
    assert!(ram.write(vector + 8, &(LIMIT as u64).to_ne_bytes()));
    assert!(ram.write(header + 24, &1u64.to_ne_bytes()));
    assert!(ram.write(header + 32, &(control as u64).to_ne_bytes()));
    assert!(ram.write(header + 40, &20u64.to_ne_bytes()));
    assert!(ram.write(control, &20u64.to_ne_bytes()));
    assert!(ram.write(control + 8, &[1u32, 1, 42].map(u32::to_ne_bytes).concat()));
    regs[0] = SENDMSG;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    let mut batch = [0; HEADER + LIMIT];
    assert_eq!(service.receive(&mut batch), ReceiveResult::Message(batch.len()));
    assert_eq!(word(&batch, 0), Some(SENDMSG));
    assert_eq!(word(&batch, 2), Some(SENDMSG_TRUNCATED));
    assert_eq!(word(&batch, 3), Some((LIMIT - 4) as u64));
    assert_eq!(&batch[HEADER..HEADER + LIMIT - 4], &[0x5a; LIMIT - 4]);
    assert_eq!(&batch[HEADER + LIMIT - 4..], &42u32.to_ne_bytes());
    assert!(service.send(&960u64.to_ne_bytes()));
    assert!(process.ready(ram, &mut regs[0]));
    assert_eq!(regs[0], 960);
}

fn check_limits_and_identity(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    // The source and destination can alias. Snapshot the request before
    // sending, and retain the output pointer only in the monitor.
    let limits = [48u8; RLIMIT_BYTES];
    ram.write(dst, &limits);
    let mut regs = [0; 15];
    regs[0] = PRLIMIT64;
    regs[4] = 7;
    regs[3] = dst as u64;
    regs[9] = dst as u64;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    let mut request = [0; HEADER + RLIMIT_BYTES];
    assert_eq!(service.receive(&mut request), ReceiveResult::Message(request.len()));
    assert_eq!(word(&request, 3), Some(1));
    assert_eq!(&request[HEADER..], &limits);
    let mut reply = [0; 8 + RLIMIT_BYTES];
    reply[8..].fill(13);
    assert!(service.send(&reply));
    assert!(process.ready(ram, &mut regs[0]));
    assert_eq!(regs[0], 0);
    let mut old = [0; RLIMIT_BYTES];
    assert!(ram.read(dst, &mut old));
    assert_eq!(old, [13; RLIMIT_BYTES]);
    for nr in [118, 120] {
        use super::super::guest_kernel_local_syscalls::{local_call, LocalCall, copy_identity};
        assert_eq!(route(nr), SyscallRoute::GuestKernel);
        assert_eq!(local_call(nr), Some(LocalCall::SavedIdentity));
        let copy = |p: u64, bytes: &[u8]| ram.user_range(p as usize, bytes.len(), true)
            && ram.write(p as usize, bytes);
        let base = dst as u64;
        assert_eq!(copy_identity([base, base + 4, base + 8], copy), 0);
        let mut ids = [0; 12];
        assert!(ram.read(dst, &mut ids));
        assert_eq!(ids.as_slice(), super::super::guest_kernel_local_syscalls::USER_ID.to_ne_bytes().repeat(3));
        for bad in 0..3 {
            let mut out = [base; 3];
            out[bad] = u64::MAX;
            let mut calls = 0;
            assert_eq!(copy_identity(out, |p, bytes| { calls += 1; copy(p, bytes) }), -14);
            assert_eq!(calls, bad + 1);
        }
    }
}

fn check_file_mapping_replies(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    for result in [-9i64, 2, 3] {
        let mut regs = [0; 15];
        regs[0] = MAP_TMPFS;
        regs[4] = 3;
        regs[3] = 1;
        regs[9] = 2;
        regs[7] = 16;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut msg = [0; HEADER];
        assert_eq!(service.receive(&mut msg), ReceiveResult::Message(HEADER));
        assert_eq!(msg.as_slice(), [PREAD, 16, 0, 3].map(u64::to_le_bytes).concat());
        let mut reply = result.to_le_bytes().to_vec();
        if result >= 0 { reply.extend_from_slice(b"abc"); }
        assert!(service.send(&reply));
        assert!(process.mapping_ready());
        process.finish_mapping(ram);
        assert!(process.ready(ram, &mut regs[0]));
        if result != 3 {
            assert_eq!(regs[0] as i64, if result < 0 { result } else { -5 });
            continue;
        }
        let addr = regs[0] as usize;
        assert!(ram.user_range(addr, 3, false));
        assert!(!ram.user_range(addr, 3, true));
        let mut data = [0; 3];
        assert!(ram.read(addr, &mut data));
        assert_eq!(&data, b"abc");
        ram.change_anonymous(addr, 3, None).unwrap();
    }
}

fn check_wait_cancellation(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    // A zero-descriptor poll probes support or waits only for its deadline.
    for nr in [POLL, PPOLL] {
        let mut regs = [0; 15];
        regs[0] = nr;
        regs[5] = u64::MAX; // ignored even when unmapped
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut wire = [0; HEADER];
        assert_eq!(service.receive(&mut wire), ReceiveResult::Message(HEADER));
        assert_eq!(word(&wire, 0), Some(POLL));
        assert_eq!(word(&wire, 3), Some(if nr == PPOLL { u64::MAX } else { now_ms() }));
        assert!(service.send(&0i64.to_le_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 0);
    }
    // Signals cancel each readiness wait through the same endpoint
    // sequence. Never let cancellation leak into a subsequent request.
    for nr in [SELECT, 270, EPOLL_WAIT, EPOLL_PWAIT] {
        let mut regs = [0; 15];
        regs[0] = nr;
        if matches!(nr, EPOLL_WAIT | EPOLL_PWAIT) {
            regs[5] = 7;
            regs[4] = dst as u64;
            regs[3] = 1;
            regs[9] = u64::MAX;
        }
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut wire = [0; HEADER];
        assert_eq!(service.receive(&mut wire), ReceiveResult::Message(HEADER));
        assert!(!service.call_cancelled());
        process.interrupt_wait();
        assert!(service.call_cancelled());
        assert!(service.send(&(-4i64).to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0] as i64, -4);
    }
}

fn check_poll_buffers(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    // A subprocess may poll all three standard streams in one call.
    for count in [3, LIMIT / POLLFD_BYTES, LIMIT / POLLFD_BYTES + 1] {
        let mut regs = [0; 15];
        regs[0] = POLL;
        regs[5] = dst as u64;
        regs[4] = count as u64;
        let bytes = count * POLLFD_BYTES;
        assert!(ram.write(dst, &vec![0xaa; bytes]));
        assert_eq!(process.call(ram, &mut regs), Some(true));
        if bytes > LIMIT {
            assert_eq!(regs[0] as i64, -22);
            assert!(process.pending.is_none());
            continue;
        }
        let mut wire = vec![0; HEADER + bytes];
        assert_eq!(service.receive(&mut wire), ReceiveResult::Message(wire.len()));
        assert!(wire[HEADER..].chunks_exact(8).all(|v| v[..6] == [0xaa; 6] && v[6..] == [0; 2]));
        let mut reply = vec![0; 8 + 2 * count];
        reply[0] = 1;
        reply[8 + 2 * (count - 1)] = 4;
        assert!(service.send(&reply));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0], 1);
        let mut result = vec![0; bytes];
        assert!(ram.read(dst, &mut result));
        for (index, record) in result.chunks_exact(8).enumerate() {
            assert_eq!(record[..6], [0xaa; 6]);
            assert_eq!(record[6..], [if index + 1 == count { 4 } else { 0 }, 0]);
        }
    }
}

fn check_poll_masks(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    let mask_addr = dst + 16;
    assert!(ram.write(mask_addr, &1u64.to_ne_bytes()));
    assert!(ram.write(ram.signal_mask_address(1), &2u64.to_ne_bytes()));
    for (addr, size, errno) in [(mask_addr, 7, 22), (usize::MAX, 8, 14), (mask_addr, 8, 22)] {
        let mut regs = [0; 15];
        regs[0] = PPOLL;
        regs[9] = addr as u64;
        regs[7] = size;
        regs[4] = (LIMIT / POLLFD_BYTES + 1) as u64;
        assert_eq!(process.call_for_thread(ram, &mut regs, 2), Some(true));
        assert_eq!(regs[0] as i64, -errno);
        assert!(process.pending.is_none());
    }
    // A different mask is snapshotted, never installed in the guest kernel.
    for interrupted in [false, true] {
        let mut regs = [0; 15];
        regs[0] = PPOLL;
        regs[5] = dst as u64;
        regs[4] = 1;
        regs[9] = mask_addr as u64;
        regs[7] = 8;
        assert!(ram.write(mask_addr, &1u64.to_ne_bytes()));
        assert_eq!(process.call_for_thread(ram, &mut regs, 2), Some(true));
        assert!(ram.write(mask_addr, &7u64.to_ne_bytes()));
        assert_eq!(process.poll_mask(), Some(1));
        let mut poll = [0; HEADER + POLLFD_BYTES];
        assert_eq!(service.receive(&mut poll), ReceiveResult::Message(poll.len()));
        if interrupted {
            process.interrupt_wait();
            assert!(service.call_cancelled());
            assert!(service.send(&(-4i64).to_ne_bytes()));
        } else {
            assert!(!service.call_cancelled());
            assert!(service.send(&[0; 10]));
        }
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0] as i64, if interrupted { -4 } else { 0 });
        assert_eq!(process.poll_mask(), None);
    }
}

fn check_duplicate_flags(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    for (source, target, flags, errno) in [(3, 3, 0, 22), (3, 2, 1, 22)] {
        let mut regs = [0; 15];
        regs[0] = 292;
        regs[5] = source;
        regs[4] = target;
        regs[3] = flags;
        assert_eq!(process.call(ram, &mut regs), Some(true));
        let mut call = [0; HEADER];
        assert_eq!(service.receive(&mut call), ReceiveResult::Message(HEADER));
        assert_eq!(word(&call, 0), Some(DUP2));
        assert_eq!(word(&call, 3), Some(DUP_DISTINCT | flags));
        assert!(service.send(&(-i64::from(errno)).to_ne_bytes()));
        assert!(process.ready(ram, &mut regs[0]));
        assert_eq!(regs[0] as i64, -i64::from(errno));
        assert!(process.pending.is_none());
    }
}

fn check_syscall_numbers(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    assert!(ram.write(dst, &[0; 4]));
    for nr in (0..=1024).chain([0x4000_0000, u64::MAX]) {
        let mut process = SyscallState::new(0);
        let mut regs = syscall_registers(ram, dst, nr);
        let alive = process.call(ram, &mut regs).unwrap();
        let mut wire = [0; HEADER + 32];
        let received = service.receive(&mut wire);
        // Use independent x86-64 ABI numbers as the allowlist oracle.
        match nr {
            0 | 1 | 3 | 7 | 8 | 16 | 17 | 18 | 19 | 20 | 23 | 32 | 33 | 270 | 271 | 41 | 43 | 44 | 45 | 48 | 49 | 50 | 53 | 54 | 232 | 233 | 281 | 72
            | 73 | 74 | 75 | 77 | 79 | 81 | 91 | 93 | 95 | EPOLL_CREATE | 217 | 280 | 285 | 288 | 290 | 291 | 292 | 295 | 296 | 327 | 328 | 434 => {
                assert!(alive && process.pending.is_some());
                assert_eq!(
                    received,
                    ReceiveResult::Message(HEADER + match nr { 49 => 16, 271 => POLLFD_BYTES, 280 => 32, 285 => 4, _ => 0 })
                );
                assert_eq!(
                    word(&wire, 0),
                    Some(match nr {
                        20 | 44 => 1,
                        19 | 45 => 0,
                        295 | 327 => 17,
                        296 | 328 => 18,
                        232 => 281,
                        288 => 43,
                        EPOLL_CREATE => EPOLL_CREATE1,
                        292 => 33,
                        270 => 23,
                        271 => 7,
                        n => n,
                    })
                );
                if matches!(nr, 33 | 292) { assert_eq!(word(&wire, 3), Some(if nr == 292 { DUP_DISTINCT | 0x80000 } else { 0 })); }
                if matches!(nr, 232 | 281) {
                    assert_eq!(word(&wire, 2), Some(0));
                    assert!(service.send(&(-22i64).to_ne_bytes()));
                    assert!(process.ready(ram, &mut regs[0]));
                    assert_eq!(regs[0] as i64, -22);
                }
                if nr == 53 {
                    assert_eq!(word(&wire, 1), Some(1));
                    assert_eq!(word(&wire, 2), Some(1));
                    let mut reply = [0; 16];
                    reply[8..12].copy_from_slice(&32i32.to_le_bytes());
                    reply[12..].copy_from_slice(&33i32.to_le_bytes());
                    assert!(service.send(&reply));
                    assert!(process.ready(ram, &mut regs[0]));
                    let mut descriptors = [0; 8];
                    assert!(ram.read(dst, &mut descriptors));
                    assert_eq!(descriptors, reply[8..]);
                }
                if nr == 0 {
                    assert!(!process.ready(ram, &mut regs[0]));
                    let mut reply = [0; 10];
                    reply[..8].copy_from_slice(&2u64.to_le_bytes());
                    reply[8..].copy_from_slice(b"ok");
                    assert!(service.send(&reply));
                    assert!(process.ready(ram, &mut regs[0]));
                    assert_eq!(regs[0], 2);
                    let mut bytes = [0; 4];
                    ram.read(dst, &mut bytes);
                    assert_eq!(&bytes, b"ok\0\0");
                }
            }
            _ => {
                assert_eq!(received, ReceiveResult::Empty);
                assert!(process.pending.is_none());
                match nr {
                    2 | 4 | 5 | 6 | 21 | 22 | 46 | 47 | 51 | 52 | 55 | 80 | 82 | 83 | 84 | 87 | 88 | 89 | 90 | 92 | 94 | 133 | 137 | 138 | 194 | 195 | 257 | 258 | MKNODAT | 260 | 262 | 263 | 266 | 268 | 293 | 319 | 332 | 439 | 452 => {
                        assert!(alive && regs[0] as i64 == -14)
                    }
                    9 | 10 | 11 | 42 => assert!(alive && regs[0] as i64 == -22),
                    12 => assert!(alive && regs[0] >= (4 << 20)),
                    158 => assert!(alive && regs[0] == 0),
                    100 | 118 | 120 => {
                        assert_eq!(route(nr), SyscallRoute::GuestKernel);
                        assert!(alive && regs[0] as i64 == -38);
                    }
                    318 => assert!(alive && regs[0] == 0),
                    60 | 231 => assert!(!alive),
                    _ => assert!(alive && regs[0] as i64 == -38, "syscall {nr}"),
                }
            }
        }
    }
}

fn syscall_registers(ram: &GuestRam, dst: usize, nr: u64) -> [u64; 15] {
    let mut regs = [0; 15];
    regs[0] = nr;
    if matches!(nr, 33 | 292) { regs[5] = 3; regs[4] = 2; regs[3] = 0x80000; }
    if nr == 271 {
        let mask = 0x85807u64.to_ne_bytes();
        assert!(ram.write(dst + 16, &mask));
        assert!(ram.write(ram.signal_mask_address(0), &mask));
        regs[5] = dst as u64; regs[4] = 1; regs[9] = (dst + 16) as u64; regs[7] = 8;
    }
    if nr == 53 {
        regs[5] = 1; // AF_UNIX
        regs[4] = 1; // SOCK_STREAM
        regs[9] = dst as u64;
    }
    if nr == 280 { regs[3] = dst as u64; }
    if nr == 49 {
        regs[4] = dst as u64;
        regs[3] = 16;
    }
    if nr == 158 {
        regs[5] = 0x1002;
        regs[4] = dst as u64;
    }
    if nr == 0 {
        regs[4] = dst as u64;
        regs[3] = 4;
    }
    regs
}

fn check_memfd_name(ram: &GuestRam, service: &RpcEndpoint<'_>, dst: usize) {
    let mut process = SyscallState::new(0);
    assert!(ram.write(dst, b"buf\0"));
    let mut regs = [0; 15];
    regs[0] = MEMFD_CREATE;
    regs[5] = dst as u64;
    regs[4] = 0x8001;
    assert_eq!(process.call(ram, &mut regs), Some(true));
    let mut msg = [0; HEADER + 3];
    assert_eq!(service.receive(&mut msg), ReceiveResult::Message(msg.len()));
    assert_eq!(word(&msg, 0), Some(MEMFD_CREATE));
    assert_eq!(word(&msg, 2), Some(0x8001));
    assert_eq!(&msg[HEADER..], b"buf");
    assert!(service.send(&(-22i64).to_le_bytes()));
    assert!(process.ready(ram, &mut regs[0]));
    assert_eq!(regs[0] as i64, -22);
}
