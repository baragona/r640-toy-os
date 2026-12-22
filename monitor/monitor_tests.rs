// SPDX-License-Identifier: GPL-2.0-only
// Host test harness: builds the monitor modules for `rustc --test` with test RAM backing and a packaged HTTP server workload.
// Share large OCI executables across all host tests.
use crate::guest_memory_layout::LAUNCH;
use crate::guest_memory_layout::LaunchGrants;
use guest_memory::GuestVirtAddr;
static TEST_PROGRAM: &[u8] = include_bytes!(env!("LINUX_HTTPD"));
use toy_linux_abi::argv_environment_staging;
use toy_linux_abi::guest_kernel_local_syscalls;
use guest_memory::launch_packet_limits;
use toy_linux_abi::initial_user_stack;
mod boot;
use boot::*;
mod rights;
mod generation;
mod fork_state;
use toy_abi::resource_manager_calls;
mod vcpu_lifecycle;
mod syscall_exit_profile;
pub(crate) use toy_ipc::guest_memory_layout;
mod monitor_lock;
#[allow(dead_code)]
mod guest_memory;
mod exec_arguments;
mod dma_grant;
mod workload_package;
mod cpu_rendezvous;
mod processor_discovery;
mod cpu_run_queue;
#[allow(dead_code)]
mod vtd_iommu;
use guest_memory::{ExtendedPageTable, GuestRam, DMA, ENTRY, PAGE, STACK_TOP};

#[test]
fn additional_thread_entries_can_be_admitted_in_any_order() {
    let mut threads = thread_group::ThreadGroup::new();
    threads.limit_before_start(1).unwrap();
    assert_eq!(threads.admit_thread(2), Some(()));
    assert_eq!(threads.admit_thread(1), Some(()));
    assert_eq!(threads.admit_thread(1), Some(()));
    assert_eq!(threads.admit_thread(2), Some(()));
    assert_eq!(threads.admit_thread(guest_memory_layout::MAX_THREAD_CONTEXTS), None);
}

#[test]
fn retired_queue_rejects_stale_scans_and_restarts_without_old_wakes() {
    let queue = cpu_run_queue::CpuRunQueue::new([1]);
    let admission = vcpu_lifecycle::VcpuAdmission::new();
    let bells = cpu_run_queue::VcpuDoorbells::<2>::new();
    let hint = cpu_run_queue::ReplyHint::new();
    bells.wait(31);
    bells.ring(33);
    for _ in 0..128 {
        admission.provision(true, true).unwrap();
        let turn = queue.claim([1], 0).unwrap().recheck(|_| admission.runnable()).unwrap();
        assert!(!bells.is_sleeping(32));
        assert!(!hint.ready(|_| true));
        bells.wait(32);
        assert!(bells.is_sleeping(32));
        bells.ring(32);
        bells.park_socket(32);
        hint.publish(3);
        admission.request_retirement().unwrap();
        admission.retire();
        turn.yield_now();
        let stale = queue.claim([1], 0).unwrap();
        assert!(stale.recheck(|_| admission.runnable() || admission.retiring()).is_none());
        bells.reset_retired(32);
        hint.clear();
    }
    assert!(bells.is_sleeping(31));
    bells.wait(33);
    assert!(!bells.is_sleeping(33));
}

#[test]
fn suspension_covers_a_cpu_that_observed_readiness_before_the_stop() {
    let admission = vcpu_lifecycle::VcpuAdmission::new();
    let gate = cpu_rendezvous::CpuRendezvous::new();
    admission.provision(true, true).unwrap();
    let (claimed, observed) = std::sync::mpsc::channel();
    let (resume_check, recheck) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let admission = &admission;
        let gate = &gate;
        threads.spawn(move || {
            assert!(admission.runnable());
            claimed.send(()).unwrap();
            recheck.recv().unwrap();
            let _permit = gate.enter(1).unwrap();
            assert!(!admission.runnable());
        });
        observed.recv().unwrap();
        let stopped = gate.stop(|_| unreachable!());
        admission.activate(false).unwrap();
        drop(stopped);
        resume_check.send(()).unwrap();
    });
    admission.activate(true).unwrap();
    let _permit = gate.enter(1).unwrap();
    assert!(admission.runnable());
}

#[test]
fn last_page_handle_revokes_the_live_ept_leaf() {
    use rights::{GrantRight, RightTable, RightTransfer, VmId};
    use resource_manager_calls::PAGE_WINDOW;
    static RAM: GuestRam = GuestRam::new();
    let mut ept = ExtendedPageTable::new();
    let role = guest_memory_layout::DomainKind::ResourceManager;
    ept.init(&RAM, role, include_bytes!(concat!(env!("GUEST_DIR"), "/manager.elf"))).unwrap();
    let mut issuer = RightTable::<2>::new();
    issuer.install(0, GrantRight::Namespace(VmId(1))).unwrap();
    issuer.install(1, GrantRight::Page { vm: VmId(1), index: 0 }).unwrap();
    let mut dest = RightTable::<2>::new();
    let first = RightTransfer::resolve(&issuer, 0, 0x100).unwrap();
    let second = RightTransfer::resolve(&issuer, 0, 0x101).unwrap();
    first.grant(&mut dest).unwrap();
    second.grant(&mut dest).unwrap();
    ept.set_grant(&RAM, 0, Some(true)).unwrap();
    first.revoke(&mut dest, |_| unreachable!()).unwrap();
    assert_eq!(ept.permissions(PAGE_WINDOW), 3);
    assert_eq!(second.revoke(&mut dest, |_| None), None);
    assert_eq!(dest.get(1), issuer.get(1));
    second.revoke(&mut dest, |index| ept.set_grant(&RAM, index, None)).unwrap();
    assert_eq!(dest.get(1), None);
    assert_eq!(ept.permissions(PAGE_WINDOW), 0);
    assert_eq!(RAM.ept_generation().value(), 2);
    ept.check_isolation(&RAM, role);
}

#[test]
fn reserved_page_permissions_follow_the_grant_and_retain_private_contents() {
    use resource_manager_calls::{GRANT_PAGE_COUNT, PAGE_WINDOW};
    static RAM: GuestRam = GuestRam::new();
    let mut ept = ExtendedPageTable::new();
    let role = guest_memory_layout::DomainKind::ResourceManager;
    ept.init(&RAM, role, include_bytes!(concat!(env!("GUEST_DIR"), "/manager.elf"))).unwrap();
    assert_eq!(ept.permissions(PAGE_WINDOW), 0);
    assert_eq!(ept.set_grant(&RAM, GRANT_PAGE_COUNT, Some(true)), None);
    for (i, (access, rights)) in [(Some(true), 3), (Some(false), 1), (None, 0)].into_iter().enumerate() {
        ept.set_grant(&RAM, 0, access).unwrap();
        assert_eq!(ept.permissions(PAGE_WINDOW), rights);
        assert_eq!(RAM.user_range(PAGE_WINDOW, 1, false), access.is_some());
        assert_eq!(RAM.user_range(PAGE_WINDOW, 1, true), access == Some(true));
        assert_eq!(ept.permissions(PAGE_WINDOW + PAGE), 0);
        if i == 0 { assert!(RAM.write(PAGE_WINDOW, &[42])); }
        let mut value = [0];
        assert!(RAM.read(PAGE_WINDOW, &mut value));
        assert_eq!(value, [42]);
        ept.set_grant(&RAM, 0, access).unwrap();
        assert_eq!(RAM.ept_generation().value(), i as u64 + 1);
        ept.check_isolation(&RAM, role);
    }
}

#[test]
fn first_guest_has_private_code_stack_and_no_channel_grants() {
    static RAM: GuestRam = GuestRam::new();
    let mut ept = ExtendedPageTable::new();
    let role = guest_memory_layout::DomainKind::ResourceManager;
    assert_eq!(ept.init(&RAM, role, include_bytes!(concat!(env!("GUEST_DIR"), "/manager.elf"))), Some(0));
    assert_eq!(ept.permissions(ENTRY), 5);
    assert_eq!(ept.permissions(RAM.start(role).1 as usize), 3);
    for address in (guest_memory_layout::BASE..=guest_memory_layout::TEST_REPORT).step_by(PAGE) {
        assert_eq!(ept.permissions(address), 0);
    }
}

#[test]
fn ssh_and_bash_have_private_ept_backing_and_no_raw_ipc_pages() {
    if !LAUNCH.auxiliary.has_stream_writer() {
        return;
    }
    static SSH_PAGES: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static BASH_PAGES: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static SSH_RAM: GuestRam = GuestRam::with_linux_pages(&SSH_PAGES);
    static BASH_RAM: GuestRam = GuestRam::with_linux_pages(&BASH_PAGES);
    let mut server = ExtendedPageTable::new();
    let mut stream_writer = ExtendedPageTable::new();
    server
        .init(
            &SSH_RAM,
            guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION),
            crate::TEST_PROGRAM,
        )
        .unwrap();
    stream_writer
        .init(
            &BASH_RAM,
            guest_memory_layout::DomainKind::Process(LaunchGrants::stream_writer()),
            include_bytes!(env!("SHELL_ELF")),
        )
        .unwrap();
    assert_ne!(server.pointer(), stream_writer.pointer());
    for page in (0..guest_memory::LINUX_END).step_by(PAGE) {
        if let (Some(a), Some(b)) = (SSH_RAM.physical(page), BASH_RAM.physical(page)) {
            assert_ne!(a, b);
        }
    }
    for addr in (guest_memory_layout::BASE..=guest_memory_layout::TEST_REPORT).step_by(PAGE) {
        assert_eq!(server.permissions(addr), 0);
        assert_eq!(stream_writer.permissions(addr), 0);
    }
}

#[test]
fn service_metadata_is_read_only_beyond_the_storage_guard() {
    static MAIN: GuestRam = GuestRam::new();
    static PEER: GuestRam = GuestRam::with_rpc_endpoints(&[], &guest_memory::PEER_ENDPOINTS);
    let images = [
        include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")).as_slice(),
        include_bytes!(concat!(env!("GUEST_DIR"), "/auxiliary.elf")).as_slice(),
    ];
    let count = 1 + usize::from(guest_memory_layout::PRIVATE_ETHERNET);
    for (ram, image) in [&MAIN, &PEER].into_iter().zip(images).take(count) {
        let role = guest_memory_layout::DomainKind::Service;
        reserve_service_storage(ram, image);
        let mut ept = ExtendedPageTable::new();
        ept.init(ram, role, image).unwrap();
        ept.check_isolation(ram, role);
        let header = elf_headers(image).find(|h| {
            elf_word(h, 16) > 4 << 20 && h[4..8] == 4u32.to_le_bytes()
        }).unwrap();
        let start = elf_word(header, 16);
        let end = start + elf_word(header, 40);
        assert!(end > start);
        assert_eq!(ept.permissions(start - PAGE), 0);
        for page in (start..end).step_by(PAGE) {
            assert_eq!(ept.permissions(page), 1);
            assert!(!ram.write(page, &[1]));
        }
        assert_eq!(ept.permissions(end.next_multiple_of(PAGE)), 0);
    }
}

#[test]
fn service_initial_stack_has_private_writable_pages_and_a_guard() {
    static RAM: GuestRam = GuestRam::new();
    let role = guest_memory_layout::DomainKind::Service;
    let mut ept = ExtendedPageTable::new();
    reserve_service_storage(&RAM, include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")));
    ept.init(&RAM, role, include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf"))).unwrap();
    let sp = RAM.start(role).1 as usize;
    assert_eq!(sp % 16, 8);
    assert_eq!(ept.permissions(sp), 3);
    assert_eq!(ept.permissions(resource_manager_calls::PAGE_WINDOW), 0);
    assert_eq!(ept.permissions(guest_memory_layout::SERVICE_LIBRARY_BASE - PAGE), 0);
    if guest_memory_layout::LARGE_SERVICE_STACK {
        assert!(guest_memory_layout::SERVICE_STACK_BYTES >= guest_memory_layout::MIN_SERVICE_STACK_BYTES);
        let high = 4 << 20;
        assert_eq!(sp + 8, high + guest_memory_layout::SERVICE_PRIVATE_BYTES);
        assert_eq!(ept.permissions(high - PAGE), 0);
        assert_eq!(ept.permissions(ENTRY - PAGE), 0);
        for page in (high..sp).step_by(PAGE) { assert_eq!(ept.permissions(page), 3); }
        if provisioned_storage(LAUNCH.workload_tmpfs_mib).is_none() {
            assert_eq!(ept.permissions(sp + 8), 0);
            assert!(!RAM.write(sp + 8, &[1]));
        }
        for page in (resource_manager_calls::PAGE_WINDOW..STACK_TOP).step_by(PAGE) {
            assert_eq!(ept.permissions(page), 0);
        }
    }
}

fn elf_word(bytes: &[u8], offset: usize) -> usize {
    usize::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
fn elf_headers(elf: &[u8]) -> impl Iterator<Item=&[u8]> {
    let count = u16::from_le_bytes(elf[56..58].try_into().unwrap()) as usize;
    elf[elf_word(elf, 32)..].chunks_exact(56).take(count)
}

#[test]
fn large_service_requires_its_stack_segment() {
    if !guest_memory_layout::LARGE_SERVICE_STACK { return; }
    static RAM: GuestRam = GuestRam::new();
    reserve_service_storage(&RAM, include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")));
    let mut elf = include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")).to_vec();
    let index = elf_headers(&elf).position(|h| elf_word(h, 16) == 4 << 20).unwrap();
    let header = elf_word(&elf, 32) + index * 56;
    elf[header..header + 4].fill(0); // PT_NULL omits the stack grant.
    assert!(ExtendedPageTable::new().init(&RAM, guest_memory_layout::DomainKind::Service, &elf).is_none());
}

#[test]
fn service_library_stops_at_the_guard_for_its_stack_layout() {
    if !guest_memory_layout::LARGE_SERVICE_STACK { return; }
    static RAM: GuestRam = GuestRam::new();
    reserve_service_storage(&RAM, include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")));
    let role = guest_memory_layout::DomainKind::Service;
    let guard = ENTRY - PAGE;
    let mut elf = include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")).to_vec();
    let base = guest_memory_layout::SERVICE_LIBRARY_BASE;
    let index = elf_headers(&elf).position(|h| elf_word(h, 16) == base).unwrap();
    let header = elf_word(&elf, 32) + index * 56;
    // Point the library header at a padded copy, leaving all other segments intact.
    let offset = elf.len().next_multiple_of(PAGE);
    let start = elf_word(&elf, header + 8);
    let len = elf_word(&elf, header + 32);
    elf.resize(offset, 0);
    elf.extend_from_within(start..start + len);
    elf.resize(offset + guard - base + 1, 0);
    elf[header + 8..header + 16].copy_from_slice(&offset.to_le_bytes());
    for extra in [0, 1] {
        let size = (guard - base + extra).to_le_bytes();
        elf[header + 32..header + 40].copy_from_slice(&size);
        elf[header + 40..header + 48].copy_from_slice(&size);
        let mut ept = ExtendedPageTable::new();
        assert_eq!(ept.init(&RAM, role, &elf).is_some(), extra == 0);
        if extra == 0 {
            assert_eq!(ept.permissions(guard - PAGE), 1);
            assert_eq!(ept.permissions(guard), 0);
        }
    }
}

#[test]
fn built_images_have_disjoint_private_pages_and_role_specific_permissions() {
    static HIGH: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static RAM: [GuestRam; 5] = [
        GuestRam::new(),
        GuestRam::new(),
        GuestRam::new(),
        GuestRam::new(),
        GuestRam::with_linux_pages(&HIGH),
    ];
    use guest_memory_layout::DomainKind;
    // Each row pairs an image with its grants in RpcDirection::ALL order.
    let cases: [(DomainKind, &[u8], [u64; 8]); 5] = [
        (
            DomainKind::Process(LaunchGrants::RESPONSE),
            include_bytes!(concat!(env!("GUEST_DIR"), "/app.elf")),
            [0, 0, 1, 3, 0, 0, 0, 0],
        ),
        (
            DomainKind::Service,
            include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")),
            [1, 3, 3, 1, 3, 1, 1, 3],
        ),
        (
            DomainKind::NicDriver,
            include_bytes!(concat!(env!("GUEST_DIR"), "/driver.elf")),
            [3, 1, 0, 0, 0, 0, 0, 0],
        ),
        (
            DomainKind::Process(LaunchGrants::AUXILIARY_RESPONSE),
            include_bytes!(concat!(env!("GUEST_DIR"), "/responder.elf")),
            [0, 0, 0, 0, 1, 3, 0, 0],
        ),
        (
            DomainKind::Process(LaunchGrants::APPLICATION),
            crate::TEST_PROGRAM,
            [0, 0, 0, 0, 0, 0, 0, 0],
        ),
    ];
    for (i, (role, image, permissions)) in cases.into_iter().enumerate() {
        let mut ept = ExtendedPageTable::new();
        assert_eq!(RAM[i].physical(0).unwrap() % PAGE as u64, 0);
        if role == guest_memory_layout::DomainKind::Service { reserve_service_storage(&RAM[i], image); }
        let dma = ept.init(&RAM[i], role, image).unwrap();
        assert_rpc_permissions(&ept, permissions);
        if role == guest_memory_layout::DomainKind::Service {
            let base = guest_memory_layout::SERVICE_LIBRARY_BASE;
            for segment in elf_headers(image).filter(|h| elf_word(h, 16) == base) {
                for offset in (0..elf_word(segment, 40)).step_by(PAGE) {
                    assert_eq!(ept.permissions(base + offset), 1);
                }
            }
        }
        let entry = |address| {
            let mut bytes = [0; 8];
            RAM[i].read(address, &mut bytes);
            u64::from_le_bytes(bytes)
        };
        if role.uses_guest_kernel() {
            let vdso = guest_kernel_local_syscalls::VDSO;
            assert_eq!(ept.permissions(vdso), 5);
            assert_eq!(ept.permissions(vdso - PAGE), 1);
            for addr in [vdso, vdso - PAGE] {
                assert_eq!(entry(guest_memory::guest_pte_address(GuestVirtAddr(addr))), addr as u64 | 0x65);
                assert!(!RAM[i].user_range(addr, 8, true));
            }
            let source = RAM[i].guest_kernel_context(0) - 16;
            let dst = RAM[i].start(role).1 as usize - 64;
            assert!(RAM[i].write(source, &[0x5a; 16]));
            for (vector_index, ptr, len) in [(1, source, 16), (0, source + 1, 16),
                (0, source - PAGE, 16), (0, usize::MAX, 16), (0, source, 257)] {
                assert!(!RAM[i].copy_guest_kernel_output(vector_index, dst, ptr, len));
            }
            assert!(!RAM[i].copy_guest_kernel_output(0, guest_memory::GUEST_KERNEL_ENTRY, source, 16));
            assert!(RAM[i].copy_guest_kernel_output(0, dst, source, 16));
            let mut copied = [0; 16];
            assert!(RAM[i].read(dst, &mut copied));
            assert_eq!(copied, [0x5a; 16]);
            let len = guest_kernel_local_syscalls::UTS_BYTES;
            let source = RAM[i].guest_kernel_context(0) - len;
            let dst = dst - len;
            assert!(RAM[i].write(source, &guest_kernel_local_syscalls::UTS));
            assert!(!RAM[i].copy_guest_kernel_output(0, dst, source - 1, len + 1));
            assert!(RAM[i].copy_guest_kernel_output(0, dst, source, len));
            let mut uts = [0; guest_kernel_local_syscalls::UTS_BYTES];
            assert!(RAM[i].read(dst, &mut uts));
            assert_eq!(uts, guest_kernel_local_syscalls::UTS);
            let handoff = guest_memory::GUEST_KERNEL_STACK_TOP - PAGE;
            // The monitor installs all three directory levels before first entry.
            let root = guest_memory::guest_page_tables::PROCESS_ROOT;
            for level in 0..guest_memory::guest_page_tables::DIRECTORY_PAGES {
                let addr = root + level * PAGE;
                assert_eq!(ept.permissions(addr), 1);
                assert!(!RAM[i].user_range(addr, PAGE, true));
                let next_table = if level == 2 { guest_memory::guest_page_tables::FIRST_USER_TABLE } else { addr + PAGE };
                assert_eq!(entry(addr), next_table as u64 | 0x27);
            }
            ept.check_isolation(&RAM[i], role);
            let mut boot = launch_packet_limits::LaunchPacket::default();
            assert!(RAM[i].read(handoff + core::mem::offset_of!(launch_packet_limits::LaunchPacket, header), &mut boot.header.0));
            macro_rules! load_fields {
                ($($field:ident),*) => { $(boot.$field = entry(handoff + core::mem::offset_of!(launch_packet_limits::LaunchPacket, $field));)* };
            }
            load_fields!(header_segment, segment_offset, program_bias, interpreter_bias, interpreter_entry, variant);
            assert_eq!(boot.first_pc(), Some(RAM[i].start(role).0));
            let mut words = [0; argv_environment_staging::STACK_WORDS];
            let sp = RAM[i].start(role).1 as usize;
            let stack_base = STACK_TOP - guest_memory::LINUX_STACK_BYTES;
            assert_eq!(ept.permissions(stack_base - PAGE), 0);
            let grants_end = guest_memory::PROCESS_GRANT_BASE + resource_manager_calls::GRANT_PAGE_COUNT * PAGE;
            assert!(grants_end <= stack_base - PAGE);
            if LAUNCH.initial_stack_pages.resolve(0, STACK_TOP / PAGE) == 0 {
                assert_eq!(grants_end, stack_base - PAGE);
            }
            for page in (stack_base..sp).step_by(PAGE) {
                assert_eq!(ept.permissions(page), 3);
                assert_eq!(entry(guest_memory::guest_pte_address(GuestVirtAddr(page))) & 7, 7);
            }
            let low_table = std::array::from_fn(|n| entry(guest_memory::guest_page_tables::FIRST_USER_TABLE + n * 8));
            assert!(guest_memory::guest_page_tables::writable_identity_range(
                &low_table, sp, core::mem::size_of::<initial_user_stack::InitialStack>()
            ));
            let mut strings = [0; launch_packet_limits::LAUNCH_BYTES - launch_packet_limits::STRING_OFFSET];
            use guest_memory::workload;
            let arguments = initial_user_stack::LaunchArguments {
                main: workload::ARGS,
                stream_writer: workload::STREAM_ARGS,
                storage_writer: workload::WRITER_ARGS,
                storage_reader: workload::READER_ARGS,
                environment: workload::ENVIRONMENT,
            };
            initial_user_stack::prepare(&boot, arguments, sp + launch_packet_limits::STRING_OFFSET, (sp + argv_environment_staging::STACK_WORDS * 8) as u64, &mut strings, &mut words).expect("guest initial stack");
            assert!(RAM[i].write(sp + launch_packet_limits::STRING_OFFSET, &strings));
            for (n, value) in words.into_iter().enumerate() {
                assert!(RAM[i].write(sp + 8 * n, &value.to_le_bytes()));
            }
        }
        for pointer in [0x1000, 0x2000, 0x3000] {
            assert_eq!(entry(pointer) & 5, 5);
        }
        for addr in (0..STACK_TOP).step_by(PAGE) {
            assert_eq!(
                entry(guest_memory::guest_pte_address(GuestVirtAddr(addr))) & 4 != 0,
                (role.uses_guest_kernel() && [guest_kernel_local_syscalls::VDSO - PAGE, guest_kernel_local_syscalls::VDSO].contains(&addr))
                    || (addr >= (if role.uses_guest_kernel() { guest_memory::LINUX_USER_START } else { ENTRY }) && (!role.uses_guest_kernel()
                    || !guest_memory::EXTRA_TSS.contains(&addr) && !RAM[i].extra_stacks().contains(&addr)
                        && ept.permissions(addr) & 1 != 0))
                    || (role == guest_memory_layout::DomainKind::Service
                        && addr >= guest_memory_layout::SERVICE_LIBRARY_BASE
                        && ept.permissions(addr) == 1),
                "user PTE for image {i} at {addr:#x}"
            );
        }
        assert_eq!(entry(0x2010), 0);
        // Ept::init runs check_isolation on all 512 directory pointers.
        // Large dynamic images need the second directory for RX aliases.
        assert_eq!(
            ept.permissions(guest_memory_layout::TEST_REPORT),
            u64::from(
                role == guest_memory_layout::DomainKind::Service
                    && guest_memory_layout::DIAGNOSTIC
            )
        );
        assert_eq!(ept.permissions(RAM[i].start(role).0 as usize), 5);
        assert_eq!(ept.permissions(RAM[i].start(role).1 as usize), 3);
        assert_eq!(ept.permissions(0), 0);
        for addr in (0..guest_memory::LINUX_END).step_by(PAGE) {
            assert_ne!(ept.permissions(addr) & 6, 6, "writable executable page");
        }
        if role == guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION) {
            if guest_memory::HAS_JIT_RESERVATION {
                let ram = &RAM[i];
                let addr = jit_reservation::BASE;
                let size = 512 << 20;
                let limit = guest_memory::guest_page_tables::SPARSE_START - addr;
                assert_eq!(ram.reserve_code_range(limit + 1), Err(12));
                assert_eq!(ram.reserve_code_range(limit), Ok(addr));
                assert_eq!(ram.prepare_code(addr + limit - PAGE, PAGE, 7), Err(12));
                assert_eq!(ram.release_code_range(addr, limit), Ok(()));
                assert_eq!(ram.prepare_code(addr, PAGE, 7), Err(12));
                assert_eq!(ram.reserve_code_range(size), Ok(addr));
                assert_eq!(ram.reserve_code_range(size), Err(12));
                assert!(ram.prepare_code(addr, PAGE, 3).is_ok());
                assert!(!ram.code_fault(addr, 4));
                assert!(ram.prepare_code(addr, PAGE, 7).is_ok());
                let (backing, perms) = ept.jit_translation(ram, addr).unwrap();
                assert_eq!(perms, 3);
                ept.check_isolation(ram, role);
                assert_eq!(ept.jit_translation(ram, addr + jit_reservation::BACKED), None);
                assert!(ram.code_fault(addr + jit_reservation::BACKED, 2)); // stale write exit
                assert!(ram.code_fault(addr, 4));
                assert!(ram.code_fault(addr, 4)); // stale fetch exit
                assert_eq!(ept.jit_translation(ram, addr), Some((backing, 5)));
                ept.check_isolation(ram, role);
                assert_eq!(ram.discard(addr, PAGE), Err(13));
                assert!(ram.code_fault(addr + jit_reservation::BACKED, 2));
                assert_eq!(ept.jit_translation(ram, addr), Some((backing, 3)));
                ept.check_isolation(ram, role);
                assert!(ram.release_code_range(addr, size).is_ok());
                assert_eq!(ept.jit_translation(ram, addr), None);
                ept.check_isolation(ram, role);
                assert!(!ram.code_fault(addr, 4));
            }
            // Fixed-address images can put their headers below the main
            // text segment. Only ET_DYN receives the loader's high bias.
            let elf = image;
            let bias = if elf[16..18] == 3u16.to_le_bytes() { 4 << 20 } else { 0 };
            let first = elf_headers(elf).find(|h| h[..4] == 1u32.to_le_bytes() && elf_word(h, 8) == 0).unwrap();
            let base = bias + elf_word(first, 16);
            let header_permissions = match u32::from_le_bytes(first[4..8].try_into().unwrap()) {
                4 => 1, // PF_R
                5 => 5, // PF_R | PF_X
                6 => 3, // PF_R | PF_W
                flags => panic!("unexpected ELF header flags {flags}"),
            };
            assert_eq!(ept.permissions(base), header_permissions);
            assert_eq!(RAM[i].user_range(base, 1, true), header_permissions == 3);
            let mut magic = [0; 4];
            assert!(RAM[i].read(base, &mut magic));
            assert_eq!(&magic, b"\x7fELF");
            assert!(!RAM[i].user_range(0x1000, 1, false));
            assert!(!RAM[i].user_range(usize::MAX, 2, false));
            assert!(!RAM[i].user_range(STACK_TOP - 1, 2, true));
            assert!(RAM[i].user_range(STACK_TOP - 32, 32, true));
            if guest_memory::workload::ARGS == [b"/python".as_slice(), b"-I", b"-S", b"-c", b"print(6 * 7)"]
            {
                let sp = RAM[i].start(role).1 as usize;
            let low_table = std::array::from_fn(|n| entry(guest_memory::guest_page_tables::FIRST_USER_TABLE + n * 8));
            assert!(guest_memory::guest_page_tables::writable_identity_range(
                &low_table, sp, core::mem::size_of::<initial_user_stack::InitialStack>()
            ));
                let expected = ["/python", "-I", "-S", "-c", "print(6 * 7)"];
                assert_eq!(sp % 16, 0);
                assert_eq!(entry(sp), expected.len() as u64);
                for (j, arg) in expected.iter().enumerate() {
                    let address = entry(sp + (j + 1) * 8) as usize;
                    let mut bytes = vec![0xff; arg.len() + 1];
                    RAM[i].read(address, &mut bytes);
                    assert_eq!(&bytes[..arg.len()], arg.as_bytes());
                    assert_eq!(bytes[arg.len()], 0);
                }
                assert_eq!(entry(sp + (expected.len() + 1) * 8), 0);
                assert_eq!(entry(sp + (expected.len() + 2) * 8), 0);
            }
            if let Some((index, &(path, loader))) = guest_memory::workload::FILES.iter().enumerate().find(|(_, (p, _))| p.starts_with("/lib64/ld-")) {
                let ram = &RAM[i];
                let (rip, sp) = ram.start(role);
                let argc = entry(sp as usize);
                let mut envp = sp as usize + 8 * (argc as usize + 2);
                while entry(envp) != 0 { envp += 8; }
                let mut aux = envp + 8;
                let mut values = [0u64; 10];
                loop {
                    let tag = entry(aux);
                    if tag == 0 { break; }
                    if tag < 10 { values[tag as usize] = entry(aux + 8); }
                    aux += 16;
                }
                let relative_entry = u64::from_le_bytes(loader[24..32].try_into().unwrap());
                assert_eq!(rip, values[7] + relative_entry);
                assert_ne!(rip, values[9]);
                assert_eq!(ept.permissions(values[9] as usize), 5);
                assert_eq!(values[4], 56);
                let initial = ram.ept_generation().value();
                let addr = ram.map_packaged_file(index, PAGE, 0, PAGE, 5, false).unwrap();
                let mut line = [0; 256];
                let expected = format!("{addr:08x}-{:08x} r-xp 00001000 00:02 {} {path}\n", addr + PAGE, index + 1);
                let used = ram.read_file_mappings(0, &mut line);
                assert_eq!(&line[..used], expected.as_bytes());
                assert_eq!(ram.read_file_mappings(5, &mut line[..9]), 9);
                assert_eq!(&line[..9], &expected.as_bytes()[5..14]);
                assert_eq!(ram.ept_generation().value(), initial + 1);
                ept.check_isolation(ram, role);
                let mut first = [0; 8];
                assert!(ram.read(addr, &mut first));
                assert_eq!(first, loader[PAGE..PAGE + 8]);
                assert!(!ram.user_range(addr, PAGE, true));
                assert_eq!(entry(guest_memory::guest_pte_address(GuestVirtAddr(addr))) & !4095, (addr + guest_memory::LINUX_END) as u64);
                assert!(ram.map_file(loader, 0, addr, PAGE, 7, true).is_err());
                assert!(ram.map_file(loader, 0, values[9] as usize & !(PAGE - 1), PAGE, 3, true).is_err());
                let alias = addr + guest_memory::LINUX_END;
                assert_eq!((ept.permissions(addr), ept.permissions(alias)), (1, 5));
                assert_eq!(ept.permissions(alias - PAGE), 0);
                assert!(ram.change_anonymous(addr, PAGE, Some(5)).is_err());
                assert!(ram.discard(addr, PAGE).is_err());
                ram.change_anonymous(addr, PAGE, Some(3)).unwrap();
                let used = ram.read_file_mappings(0, &mut line);
                assert_eq!(&line[..used], expected.replace("r-xp", "rw-p").as_bytes());
                assert_eq!((ept.permissions(addr), ept.permissions(alias)), (3, 0));
                assert!(ram.user_range(addr, 1, true) && ram.write(addr, &[0x42]));
                assert_eq!(ram.ept_generation().value(), initial + 2);
                ept.check_isolation(ram, role);
                ram.change_anonymous(addr, PAGE, Some(1)).unwrap();
                assert_eq!(ram.ept_generation().value(), initial + 2);
                assert_eq!(entry(guest_memory::guest_pte_address(GuestVirtAddr(addr))) & !4095, addr as u64);
                assert_eq!(ept.permissions(alias), 0);
                assert!(!ram.user_range(addr, 1, true));
                assert_eq!(ram.map_packaged_file(index, PAGE, addr, PAGE, 5, true), Ok(addr));
                assert!(ram.read(addr, &mut first));
                assert_eq!(first, loader[PAGE..PAGE + 8]);
                ram.change_anonymous(addr, PAGE, None).unwrap();
                assert_eq!(ram.read_file_mappings(0, &mut line), 0);
                ept.check_isolation(ram, role);
                assert_eq!(ept.permissions(alias), 0);
            }
            let floor = RAM[i].program_break(0);
            if RAM[i].has_file_views() {
                assert_eq!(ept.permissions(floor), 0, "unallocated heap must have no EPT grant");
            }
            assert!(!RAM[i].user_range(floor, 1, true));
            assert_eq!(RAM[i].program_break(floor + PAGE), floor + PAGE);
            assert!(RAM[i].user_range(floor, PAGE, true));
            assert_eq!(ept.permissions(floor), 3);
            if RAM[i].has_file_views() {
                assert_eq!(ept.permissions(floor + PAGE), 0);
            }
            RAM[i].write(floor, &[99]);
            assert!(RAM[i].read_only(floor, 2 * PAGE).is_err());
            assert!(RAM[i].user_range(floor, 1, true));
            RAM[i].read_only(floor, PAGE).unwrap();
            assert!(!RAM[i].user_range(floor, 1, true));
            assert_eq!(entry(guest_memory::guest_pte_address(GuestVirtAddr(floor))) & 7, 5);
            assert!(RAM[i].change_anonymous(floor, 2 * PAGE, Some(3)).is_err());
            assert!(!RAM[i].user_range(floor, PAGE, true));
            RAM[i].change_anonymous(floor, 8, Some(3)).unwrap();
            RAM[i].change_anonymous(floor, 12, Some(3)).unwrap();
            assert!(RAM[i].user_range(floor, PAGE, true));
            assert_eq!(entry(guest_memory::guest_pte_address(GuestVirtAddr(floor))) & 7, 7);
            assert_eq!(RAM[i].program_break(usize::MAX), floor + PAGE);
            assert_eq!(RAM[i].program_break(floor), floor);
            assert!(!RAM[i].user_range(floor, 1, false));
            assert_eq!(RAM[i].program_break(floor + PAGE), floor + PAGE);
            // glibc first reserves inaccessible space for a large-alignment ELF.
            let mut reserve = [0; 15];
            reserve[0] = 9;
            reserve[4] = (2 * PAGE) as u64;
            reserve[7] = u64::MAX;
            reserve[9] = 0x22 | forwarded_linux_syscalls::MAP_DENYWRITE;
            assert_eq!(forwarded_linux_syscalls::SyscallState::new(0).call(&RAM[i], &mut reserve), Some(true));
            assert!((reserve[0] as i64) > 0);
            let mapping = reserve[0] as usize;
            assert!(!RAM[i].user_range(mapping, 1, false));
            RAM[i]
                .change_anonymous(mapping + PAGE, PAGE, Some(3))
                .unwrap();
            assert!(RAM[i].user_range(mapping + PAGE, 1, true));
            for prot in [4, 5, 7] {
                let mut regs = [0; 15];
                regs[0] = 10;
                regs[5] = (mapping + PAGE) as u64;
                regs[4] = PAGE as u64;
                regs[3] = prot;
                assert_eq!(forwarded_linux_syscalls::SyscallState::new(0).call(&RAM[i], &mut regs), Some(true));
                assert_eq!(regs[0] as i64, -22);
                assert_eq!(ept.permissions(mapping + PAGE), 3);
                assert!(!RAM[i].code_fault(mapping + PAGE, 4));
            }
            RAM[i].write(mapping + PAGE, &[99]);
            assert_eq!(RAM[i].replace_anonymous(mapping + PAGE, 2 * PAGE, 3), Err(12));
            assert_eq!(RAM[i].replace_anonymous(floor, PAGE, 3), Err(12));
            assert_eq!(RAM[i].replace_anonymous(mapping, PAGE, 7), Err(22));
            assert_eq!(RAM[i].discard(mapping + PAGE, 2 * PAGE), Err(12));
            let mut value = [0];
            RAM[i].read(mapping + PAGE, &mut value);
            assert_eq!(value, [99]);
            assert_eq!(RAM[i].replace_anonymous(mapping, 2 * PAGE, 1), Ok(mapping));
            assert!(!RAM[i].user_range(mapping, 1, true));
            RAM[i].read(mapping + PAGE, &mut value);
            assert_eq!(value, [0]);
            RAM[i].write(mapping + PAGE, &[99]);
            assert_eq!(RAM[i].discard(mapping, PAGE * 2), Ok(()));
            RAM[i].read(mapping + PAGE, &mut value);
            assert_eq!(value, [0]);
            assert_eq!(RAM[i].program_break(mapping + PAGE), floor + PAGE);
            assert!(RAM[i].change_anonymous(base, PAGE, Some(3)).is_err());
            RAM[i].change_anonymous(mapping, 2 * PAGE, None).unwrap();
            assert!(!RAM[i].user_range(mapping + PAGE, 1, false));
            let mut byte = [99];
            RAM[i].read(floor, &mut byte);
            assert_eq!(byte, [0]);
            for direction in guest_memory_layout::RpcDirection::ALL {
                assert!(!RAM[i].user_range(direction.address(), 1, false));
            }
        }
        assert_device_storage(&ept, role, dma, &RAM[i], &RAM[2]);
        for j in 0..i {
            assert!(
                RAM[i]
                    .physical(0)
                    .unwrap()
                    .abs_diff(RAM[j].physical(0).unwrap())
                    >= STACK_TOP as u64
            );
        }
    }
}

fn assert_rpc_permissions(ept: &ExtendedPageTable, permissions: [u64; 8]) {
    let directions = guest_memory_layout::RpcDirection::ALL;
    assert_eq!(directions.len(), permissions.len());
    for (dir, expected) in directions.into_iter().zip(permissions) {
        for page_index in 0..dir.pages() {
            assert_eq!(ept.permissions(dir.address() + page_index * PAGE), expected);
        }
    }
}

fn assert_device_storage(
    ept: &ExtendedPageTable,
    role: guest_memory_layout::DomainKind,
    dma: usize,
    ram: &GuestRam,
    driver: &GuestRam,
) {
    assert_eq!(dma != 0, role == guest_memory_layout::DomainKind::NicDriver);
    let (base, bytes) = if role == guest_memory_layout::DomainKind::Service {
        if let Some(region) = provisioned_storage(LAUNCH.workload_tmpfs_mib) {
            assert_eq!(ept.permissions(guest_memory_layout::TEMP_BLOCK_BASE), 0);
            region
        } else {
            (guest_memory_layout::TEMP_BLOCK_BASE, service_tests::TEMP_STORAGE_BYTES)
        }
    } else { (DMA, dma) };
    if role == guest_memory_layout::DomainKind::Service {
        // Private temporary blocks can share the NIC ring's guest
        // address, but must have distinct physical backing.
        if (base..base + bytes).contains(&DMA) {
            assert_eq!(ept.permissions(DMA), 3);
            assert_ne!(ram.physical(DMA).unwrap(), driver.physical(DMA).unwrap());
        } else {
            assert_eq!(ept.permissions(DMA), 0);
        }
    }
    for offset in (0..bytes).step_by(PAGE) {
        assert_eq!(ept.permissions(base + offset), 3);
        if role == guest_memory_layout::DomainKind::Service {
            assert_ne!(ram.physical(base + offset), driver.physical(DMA + offset));
        } else {
            assert!(role == guest_memory_layout::DomainKind::NicDriver);
        }
    }
    assert_eq!(ept.permissions(base + bytes.next_multiple_of(PAGE)), 0);
}

#[test]
fn concurrent_endpoint_index_preserves_sequence_and_payload() {
    use guest_memory_layout::{RpcDirection, RpcEndpoint, RpcPage};
    let (app, service) = (RpcPage::empty(), RpcPage::empty());
    let tx = RpcEndpoint {
        outbound: RpcDirection::Response,
        own: &app,
        peer: &service,
    };
    let rx = RpcEndpoint {
        outbound: RpcDirection::Request,
        own: &service,
        peer: &app,
    };
    assert!(!tx.send(&[0; 14]));
    assert!(tx.send(&[1; 12]));
    assert!(!tx.send(&[2; 12]));
    let mut buf = [0; 12];
    assert_eq!(rx.receive(&mut buf), guest_memory_layout::ReceiveResult::Message(12));
    assert_eq!(buf, [1; 12]);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            for seq in 1..=10_000u32 {
                let bytes = seq.to_le_bytes().repeat(3);
                while !tx.send(&bytes) {}
            }
        });
        for seq in 1..=10_000u32 {
            while rx.receive(&mut buf) == guest_memory_layout::ReceiveResult::Empty {}
            assert_eq!(buf.as_slice(), seq.to_le_bytes().repeat(3));
        }
    });
}

#[allow(dead_code)]
use toy_abi::nic_driver_calls;
#[test]
fn nic_calls_only_select_existing_queue_tails() {
    use nic_driver_calls::*;
    for i in 0..16 {
        assert_eq!(decode_tail(1 + i), Some((NicQueue::Rx, i)));
        assert_eq!(decode_tail(17 + i), Some((NicQueue::Tx, i)));
    }
    for invalid in [0, 33, 255, 65536, u32::MAX] {
        assert_eq!(decode_tail(invalid), None);
    }
}

mod exit_interruption_info;
#[test]
fn host_interrupts_are_distinguished_from_guest_faults() {
    use exit_interruption_info::{decode, ExitInterrupt};
    assert_eq!(decode(0, 0x8000_0202), Some(ExitInterrupt::Nmi));
    assert_eq!(decode(1, 0x8000_00f1), Some(ExitInterrupt::External(0xf1)));
    for (reason, info) in [
        (0, 0x202),
        (0, 0x8000_0302),
        (0, 0x8000_0306),
        (0, 0x8000_0b0e),
        (0, 0x8000_0203),
        (1, 0x8000_0202),
        (0, 0x8000_00f1),
        (0x8000_0000, 0x8000_0202),
    ] {
        assert_eq!(decode(reason, info), None);
    }
}

mod forwarded_linux_syscalls;
use toy_ipc::service_request_encoding;
// Host tests run the production syscall dispatcher without entering VMX.
mod thread_group;
mod virtual_tsc;
mod vmx {
    #[derive(Clone)]
    pub struct GuestRegisters {
        pub gpr: [u64; 15],
    }
    impl GuestRegisters {
        pub const fn new() -> Self {
            Self { gpr: [0; 15] }
        }
    }
    #[derive(Clone, Copy)]
    pub struct UserState {
        cr3: u64,
        pub rsp: u64,
        pub fs: u64,
    }
    impl UserState {
        pub const fn new() -> Self {
            Self { cr3: 0, rsp: 0, fs: 0 }
        }
        pub fn can_deliver_signal() -> Option<bool> { Some(!ENTRY_PENDING.get()) }
        pub fn enter_signal(self, _: u64, _: u64) -> Option<()> { Some(()) }
        pub fn restore(&self) -> Option<()> {
            CURRENT_CR3.set(self.cr3);
            Some(())
        }
    }
    std::thread_local!(pub static ENTRY_PENDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
    std::thread_local!(pub static CURRENT_CR3: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });
    std::thread_local!(pub static USER_RSP: std::cell::Cell<u64> = const { std::cell::Cell::new(0) });
    pub fn user_state() -> Option<UserState> {
        Some(UserState { cr3: CURRENT_CR3.get(), rsp: USER_RSP.get(), ..UserState::new() })
    }

    pub fn linux_fs(_: u64) -> Option<()> {
        Some(())
    }
}

mod cpu_tables_and_registers {
    pub fn random_word() -> Option<u64> {
        Some(0)
    }
}

mod tsc_ticks {
    pub fn clock(_: u64) -> Option<(u64, u64)> {
        Some((1, 0))
    }
}

#[test]
fn physical_bank_assignment_has_one_owner() {
    static FIRST: GuestRam = GuestRam::new();
    static SECOND: GuestRam = GuestRam::new();
    assert!(FIRST.assign_page_pool(guest_memory::PAGE_POOLS).is_none());
    assert!(FIRST.high().is_none());
    FIRST.assign_page_pool(0).unwrap();
    assert!(FIRST.high().is_some());
    assert!(FIRST.assign_page_pool(0).is_none());
    assert!(SECOND.assign_page_pool(0).is_none());
    assert!(SECOND.high().is_none());
    let mut ept = ExtendedPageTable::new();
    ept.init(&FIRST, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    // A static ELF can end in read-only code or have no high data segment.
    // Write to an explicitly allocated page in the bank being reclaimed.
    let address = FIRST.map_anonymous(PAGE, 3).unwrap();
    assert!(address >= guest_memory::STACK_TOP);
    assert!(FIRST.write(address, &[77]));
    assert!(ept.reclaim(&FIRST, Some(1)).is_none());
    assert!(SECOND.assign_page_pool(0).is_none());
    ept.reclaim(&FIRST, Some(0)).unwrap();
    assert!(FIRST.high().is_none());
    SECOND.assign_page_pool(0).unwrap();
    let mut byte = [1];
    assert!(SECOND.read(address, &mut byte));
    assert_eq!(byte, [0]);
    assert!(ept.reclaim(&FIRST, Some(0)).is_none());
    ept.reclaim(&SECOND, Some(0)).unwrap();
}

#[test]
fn workload_heap_grant_bounds_both_linux_allocations_and_ept_backing() {
    static HIGH: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    assert!(guest_memory::HeapBudget::pages(u32::MAX).is_none());
    RAM.set_heap_budget(guest_memory::HeapBudget::pages(3).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let start = RAM.program_break(0);
    let end = start + 3 * guest_memory::PAGE;
    for addr in (start..end).step_by(guest_memory::PAGE) {
        let mut entry = [0xff; 8];
        assert!(RAM.read(guest_memory::guest_pte_address(GuestVirtAddr(addr)), &mut entry));
        assert_eq!(entry, [0; 8]);
        assert!(!RAM.user_range(addr, 1, false));
        assert_eq!(ept.permissions(addr), if RAM.has_file_views() { 0 } else { 3 });
    }
    assert_eq!(RAM.program_break(end + 1), start);
    assert_eq!(RAM.map_anonymous(4 * guest_memory::PAGE, 3), Err(12));
    assert_eq!(RAM.map_anonymous(3 * guest_memory::PAGE, 3), Ok(start));
    for addr in (start..end).step_by(guest_memory::PAGE) {
        assert_eq!(ept.permissions(addr), 3);
    }
    assert_eq!(ept.permissions(end), 0);
    // Recycle the same two pages through both allocators. The live top
    // page immediately after the range must survive both clears.
    let len = 2 * guest_memory::PAGE;
    let mut bytes = [0x55; 2 * guest_memory::PAGE + 1];
    assert!(RAM.write(start, &bytes));
    RAM.change_anonymous(start, len, None).unwrap();
    assert_eq!(RAM.program_break(start + len), start + len);
    assert!(RAM.read(start, &mut bytes));
    assert_eq!(bytes[len], 0x55);
    assert!(bytes[..len].iter().all(|&b| b == 0));
    bytes[..len].fill(0xa5);
    assert!(RAM.write(start, &bytes));
    assert_eq!(RAM.program_break(start), start);
    assert_eq!(RAM.map_anonymous(len, 3), Ok(start));
    assert!(RAM.read(start, &mut bytes));
    assert_eq!(bytes[len], 0x55);
    assert!(bytes[..len].iter().all(|&b| b == 0));
    assert_eq!(ept.permissions(end - guest_memory::PAGE), 3);
    assert_eq!(ept.permissions(end), 0);
    ept.check_isolation(&RAM, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn alternate_stack_registration_preserves_previous_state_on_error() {
    static HIGH: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let mut threads = thread_group::ThreadGroup::new();
    let input = STACK_TOP - 256;
    let output = input + 24;
    let mut call = |new: usize, old: usize| {
        let mut regs = vmx::GuestRegisters::new();
        regs.gpr[0] = 131;
        regs.gpr[5] = new as u64;
        regs.gpr[4] = old as u64;
        threads.call(&RAM, &mut regs).unwrap() as i64
    };
    let mut request = [0; 24];
    request[..8].copy_from_slice(&((STACK_TOP - 8192) as u64).to_le_bytes());
    request[16..].copy_from_slice(&4096u64.to_le_bytes());
    assert!(RAM.write(input, &request));
    assert_eq!(call(input, output), 0);
    let mut previous = [0; 24];
    assert!(RAM.read(output, &mut previous));
    assert_eq!(previous[8], 2); // SS_DISABLE before first registration
    assert!(RAM.write(input + 16, &1u64.to_le_bytes()));
    assert_eq!(call(input, 0), -12);
    assert!(RAM.write(input + 8, &2u64.to_le_bytes()));
    assert_eq!(call(input, usize::MAX), -14);
    assert_eq!(call(0, output), 0);
    assert!(RAM.read(output, &mut previous));
    assert_eq!(previous, request);
    assert_eq!(call(input, 0), 0);
    assert_eq!(call(0, output), 0);
    assert!(RAM.read(output, &mut previous));
    let mut disabled = [0; 24];
    disabled[8] = 2;
    assert_eq!(previous, disabled);
}

#[test]
fn pthread_clone_wait_wake_and_exit_share_only_the_process_memory() {
    static HIGH: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    ept.init(
        &RAM,
        guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION),
        crate::TEST_PROGRAM,
    )
    .unwrap();
    let mut pool = thread_group::ThreadGroup::new();
    pool.limit_before_start(1).unwrap();
    pool.admit_thread(2).unwrap();
    let dst = STACK_TOP - 128;
    assert!(RAM.write(dst, &[0xff; 16]));
    assert_eq!(pool.get_affinity(&RAM, 0, 128, dst, 0b10100), 8);
    let mut output = [0; 16];
    assert!(RAM.read(dst, &mut output));
    assert_eq!(&output[..8], &3u64.to_le_bytes());
    assert_eq!(&output[8..], &[0xff; 8]);
    assert_eq!(pool.get_affinity(&RAM, 1, 8, dst, 0b10000), 8);
    assert!(RAM.read(dst, &mut output));
    assert_eq!(&output[..8], &1u64.to_le_bytes());
    assert_eq!(pool.get_affinity(&RAM, 0, 7, dst, 1) as i64, -22);
    assert_eq!(pool.get_affinity(&RAM, 0, 9, dst, 1) as i64, -22);
    assert_eq!(pool.get_affinity(&RAM, 99, 8, dst, 1) as i64, -3);
    assert_eq!(pool.get_affinity(&RAM, 0, 8, usize::MAX, 1) as i64, -14);

    let mut query = vmx::GuestRegisters::new();
    query.gpr[4] = (dst + 8) as u64;
    for nr in [145, 143] {
        query.gpr[0] = nr;
        for (tid, expected) in [(0, 0), (1, 0), (99, -3)] {
            query.gpr[5] = tid;
            assert_eq!(pool.call(&RAM, &mut query).unwrap() as i64, expected);
        }
    }
    assert!(RAM.read(dst, &mut output));
    assert_eq!(&output[8..12], &[0; 4]);
    assert_eq!(&output[12..], &[0xff; 4]);
    query.gpr[5] = 0;
    query.gpr[4] = u64::MAX;
    assert_eq!(pool.call(&RAM, &mut query).unwrap() as i64, -14);

    let mut regs = vmx::GuestRegisters::new();
    let sp = STACK_TOP as u64 - 4096;
    regs.gpr[0] = 56;
    regs.gpr[5] = 0x003d0f00;
    regs.gpr[4] = sp;
    regs.gpr[3] = sp - 16;
    regs.gpr[9] = sp - 16;
    assert_eq!(pool.call(&RAM, &mut regs), Some((-22i64) as u64));
    regs.gpr[7] = sp - 128;
    vmx::CURRENT_CR3.set(0x34000);
    assert_eq!(pool.call(&RAM, &mut regs), Some(2));
    assert!(pool.live_threads().eq([0, 2]));
    let mut parent_generation = 1;
    let mut child_generation = 0;
    let mut fork_regs = vmx::GuestRegisters::new();
    vmx::CURRENT_CR3.set(guest_memory::BOOT_ROOT as u64);
    assert_eq!(
        pool.prepare(2, &mut child_generation, &RAM, &mut fork_regs),
        Some(true)
    );
    assert_eq!(child_generation, 2);
    assert_eq!(vmx::CURRENT_CR3.get(), 0x34000);
    assert_eq!(fork_regs.gpr[0], 0);
    fork_regs.gpr[0] = 202;
    fork_regs.gpr[5] = sp - 16;
    fork_regs.gpr[4] = 128;
    fork_regs.gpr[3] = 2;
    fork_regs.gpr[9] = 0;
    assert_eq!(pool.call(&RAM, &mut fork_regs), Some(0));
    assert_eq!(
        pool.prepare(2, &mut child_generation, &RAM, &mut fork_regs),
        Some(false)
    );
    assert_eq!(
        pool.prepare(0, &mut parent_generation, &RAM, &mut regs),
        Some(true)
    );
    let mut tid = [0; 4];
    assert!(RAM.read(RAM.guest_kernel_context(2), &mut tid));
    assert_eq!(u32::from_le_bytes(tid), child_generation);
    regs.gpr[0] = 202;
    regs.gpr[5] = sp - 16;
    regs.gpr[4] = 129;
    regs.gpr[3] = 1;
    assert_eq!(pool.call(&RAM, &mut regs), Some(1));
    assert_eq!(
        pool.prepare(2, &mut child_generation, &RAM, &mut fork_regs),
        Some(true)
    );
    fork_regs.gpr[0] = 60;
    assert_eq!(pool.call(&RAM, &mut fork_regs), Some(0));
    assert!(pool.live_threads().eq([0]));
    let mut tid = [255; 4];
    RAM.read(sp as usize - 16, &mut tid);
    assert_eq!(tid, [0; 4]);
}

#[test]
fn guest_memory_copies_require_contiguous_backing() {
    static RAM: GuestRam = GuestRam::new();
    let mut out = [3; 2];
    for addr in [STACK_TOP - 1, STACK_TOP, 4 << 20, usize::MAX] {
        assert!(!RAM.write(addr, &[7; 2]));
        assert!(!RAM.read(addr, &mut out));
        assert_eq!(out, [3; 2]);
    }
    assert!(RAM.read(STACK_TOP - 1, &mut out[..1]));
    assert_eq!(out[0], 0);
}

#[test]
fn unanswered_linux_thread_does_not_occupy_another_threads_endpoint_index() {
    use guest_memory_layout::{RpcDirection, RpcEndpoint, ReceiveResult};
    use guest_memory::socket_endpoint;
    assert!(socket_endpoint(guest_memory_layout::SOCKET_ENDPOINTS).is_none());
    assert!(socket_endpoint(usize::MAX).is_none());
    let stalled = socket_endpoint(2).unwrap();
    let running = socket_endpoint(3).unwrap();
    assert!(stalled.send(&[0; 32]));
    assert!(running.send(&[0; 32]));
    let service = RpcEndpoint {
        outbound: RpcDirection::SocketReturn,
        own: running.peer,
        peer: running.own,
    };
    assert_eq!(service.receive(&mut [0; 32]), ReceiveResult::Message(32));
    assert!(service.send(&42u64.to_le_bytes()));
    let mut bytes = [0; 8];
    assert_eq!(stalled.receive(&mut bytes), ReceiveResult::Empty);
    assert_eq!(running.receive(&mut bytes), ReceiveResult::Message(8));
    assert_eq!(u64::from_le_bytes(bytes), 42);
}

mod jit_reservation;
mod syscall_fuzz;

#[test]
fn parked_socket_recovers_an_unread_reply_without_a_doorbell() {
    use guest_memory_layout::{RpcDirection, RpcEndpoint, ReceiveResult};
    static RPC_ENDPOINTS: guest_memory::RpcEndpointTable = guest_memory::RpcEndpointTable::new();
    static CLIENT: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    let mut group = thread_group::ThreadGroup::with_rpc_endpoints(0, 1, &RPC_ENDPOINTS);
    let mut regs = vmx::GuestRegisters::new();
    regs.gpr[0] = 41; // socket(AF_INET, SOCK_STREAM, 0)
    regs.gpr[5] = 2;
    regs.gpr[4] = 1;
    assert_eq!(group.forward_syscall(&CLIENT, &mut regs), Some(true));
    let client = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: client.peer, peer: client.own };
    let bells = cpu_run_queue::VcpuDoorbells::<1>::new();
    let hint = cpu_run_queue::ReplyHint::new();
    hint.publish(group.syscall().waiting_endpoint_index().unwrap());
    let ready = || hint.ready(|endpoint_index| RPC_ENDPOINTS.socket_endpoint(endpoint_index).is_some_and(|m| m.unread()));
    bells.park_socket(0);
    assert!(client.park_for_reply(true));
    assert!(!ready());
    assert!(!group.has_socket_reply(0));
    assert_eq!(service.receive(&mut [0; 32]), ReceiveResult::Message(32));
    assert!(service.send(&42u64.to_le_bytes()));
    assert!(!service.peer_armed());
    assert!(ready());
    assert!(!client.park_for_reply(true));
    assert!(!group.has_socket_reply(1));
    assert!(group.has_socket_reply(0));
    assert!(bells.wake_socket(0));
    assert!(group.syscall().ready(&CLIENT, &mut regs.gpr[0]));
    assert_eq!(regs.gpr[0], 42);
    assert!(!group.has_socket_reply(0));
    assert!(!ready());
}

#[test]
fn publication_between_scheduler_park_and_endpoint_index_arm_cancels_sleep() {
    use guest_memory_layout::{RpcDirection, RpcEndpoint, RpcPage, ReceiveResult};
    use core::sync::atomic::Ordering::Relaxed;
    let (call, reply) = (RpcPage::empty(), RpcPage::empty());
    let client = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &call, peer: &reply };
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: &reply, peer: &call };
    let state = cpu_run_queue::VcpuDoorbells::<1>::new();
    state.park_socket(4);
    assert!(service.send(&[7; 8]));
    assert!(!service.peer_armed());
    assert!(!client.arm_for_reply());
    assert_eq!(call.waiting_for_reply.load(Relaxed), 0);
    assert!(state.wake_socket(4));
    assert_eq!(state.sleeping(0), 0);
    let mut data = [0; 8];
    assert_eq!(client.receive(&mut data), ReceiveResult::Message(8));
    assert_eq!(data, [7; 8]);
}

// The guest linker places explicit quotas above low memory. Each 4 KiB
// data block also carries 16 bytes of allocation metadata.
fn provisioned_storage(quota: Option<&str>) -> Option<(usize, usize)> {
    let mib = quota.filter(|q| !q.is_empty())?.parse::<usize>().unwrap();
    Some(((4 << 20) + guest_memory_layout::SERVICE_PRIVATE_BYTES, mib * 256 * 4112))
}

fn reserve_service_storage(ram: &GuestRam, image: &[u8]) {
    ram.reserve_service_memory(image, |size| {
        let bytes = Box::leak((0..size+PAGE).map(|_| core::sync::atomic::AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice());
        let start = bytes.as_ptr().align_offset(PAGE);
        bytes.get_mut(start..start+size)
    }).unwrap();
}

// Both service images use the same linker layout. Each must receive its own
// physical backing for every writable private segment, including tmpfs.
#[cfg(peer_image_test)]
#[test]
fn peer_service_writable_segments_have_private_backing() {
    static MAIN: GuestRam = GuestRam::new();
    static PEER: GuestRam = GuestRam::with_rpc_endpoints(&[], &guest_memory::PEER_ENDPOINTS);
    let role = guest_memory_layout::DomainKind::Service;
    let images = [
        include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")).as_slice(),
        include_bytes!(concat!(env!("GUEST_DIR"), "/peer-service.elf")).as_slice(),
    ];
    let mut tables = [ExtendedPageTable::new(), ExtendedPageTable::new()];
    for ((ram, image), table) in [&MAIN, &PEER].into_iter().zip(images).zip(&mut tables) {
        reserve_service_storage(ram, image);
        table.init(ram, role, image).expect("service ELF load");
        table.check_isolation(ram, role);
    }
    #[cfg(upstream_link_test)]
    check_private_service_grants(&tables);
    if guest_memory_layout::FORK_VM_COUNT == 0 {
        let probe = STACK_TOP - 224 * 1024;
        for (table, mount) in tables.iter().zip([LAUNCH.workload_tmpfs_path, LAUNCH.peer_tmpfs_path]) {
            assert_eq!(table.permissions(probe), if mount.is_some_and(|p| !p.is_empty()) { 3 } else { 0 });
        }
    }
    // The same socket slot names separate request, reply and timer state in each service.
    let first = MAIN.rpc_endpoints().socket_endpoint(0).unwrap();
    let second = PEER.rpc_endpoints().socket_endpoint(0).unwrap();
    assert!(!core::ptr::eq(first.own, second.own));
    assert!(!core::ptr::eq(first.peer, second.peer));
    let before = second.socket_control().monotonic_ms.load(core::sync::atomic::Ordering::Relaxed);
    PEER.rpc_endpoints().set_clock(0, true);
    let wall = &second.socket_control().realtime_ms;
    wall.store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
    MAIN.rpc_endpoints().advance_clocks(100);
    assert_eq!(wall.load(core::sync::atomic::Ordering::Relaxed), u64::MAX);
    assert_eq!(second.socket_control().monotonic_ms.load(core::sync::atomic::Ordering::Relaxed), before);
    PEER.rpc_endpoints().advance_clocks(101);
    PEER.rpc_endpoints().set_clock(0, false);
    wall.store(u64::MAX, core::sync::atomic::Ordering::Relaxed);
    PEER.rpc_endpoints().advance_clocks(102);
    // File timestamps update even when nobody waits on a socket timer.
    assert_ne!(wall.load(core::sync::atomic::Ordering::Relaxed), u64::MAX);
    assert_eq!(second.socket_control().monotonic_ms.load(core::sync::atomic::Ordering::Relaxed), 101);
    let mut process = forwarded_linux_syscalls::SyscallState::with_rpc_endpoints(0, PEER.rpc_endpoints());
    let mut registers = [0; 15];
    registers[0] = service_request_encoding::SOCKET;
    registers[5] = 2; // AF_INET
    registers[4] = 1; // SOCK_STREAM
    assert!(process.call(&MAIN, &mut registers).is_none());
    assert_eq!(process.call(&PEER, &mut registers), Some(true));
    let server = guest_memory_layout::RpcEndpoint {
        outbound: guest_memory_layout::RpcDirection::SocketReturn, own: second.peer, peer: second.own,
    };
    let mut request = [0; service_request_encoding::HEADER];
    assert!(matches!(server.receive(&mut request), guest_memory_layout::ReceiveResult::Message(service_request_encoding::HEADER)));
    assert_eq!(&request[..8], &service_request_encoding::SOCKET.to_le_bytes());
    assert!(server.send(&3u64.to_le_bytes()));
    assert!(process.ready(&PEER, &mut registers[0]));
    assert_eq!(registers[0], 3);
    let temp = guest_memory_layout::TEMP_BLOCK_BASE;
    let mut starts = [temp; 2];
    for (i, quota) in [LAUNCH.workload_tmpfs_mib, LAUNCH.peer_tmpfs_mib].into_iter().enumerate() {
        if let Some((base, len)) = provisioned_storage(quota) {
            starts[i] = base;
            assert_eq!(tables[i].permissions(temp), 0);
            assert_eq!(tables[i].permissions(starts[i] + len - 1), 3);
            assert_eq!(tables[i].permissions(starts[i] + len), 0);
            let owner = [&MAIN, &PEER][i];
            let last = starts[i] + len - 1;
            assert!(owner.write(last, &[0x53]));
            let mut result = [0];
            assert!(owner.read(last, &mut result));
            assert_eq!(result, [0x53]);
            assert!(!owner.write(last + 1, &[0x53]));
            println!("service {i} storage: {len} bytes, final GPA {last:#x}");

        }
        assert_eq!(tables[i].permissions(starts[i]), 3);
    }
    for page in (0..STACK_TOP).step_by(PAGE) {
        if tables[0].permissions(page) == 3 && tables[1].permissions(page) == 3
            && !(guest_memory_layout::BASE..=guest_memory_layout::TEST_REPORT).contains(&page) {
            assert_ne!(MAIN.physical(page).unwrap(), PEER.physical(page).unwrap());
        }
    }
    let high = 4 << 20;
    for page in (high..high + guest_memory_layout::SERVICE_PRIVATE_BYTES).step_by(PAGE) {
        assert_eq!(tables[0].permissions(page), 3);
        assert_eq!(tables[1].permissions(page), 3);
        assert_ne!(MAIN.physical(page).unwrap(), PEER.physical(page).unwrap());
    }
    assert!(MAIN.write(starts[0], b"main"));
    assert!(PEER.write(starts[1], b"peer"));
    let mut value = [0; 4];
    assert!(MAIN.read(starts[0], &mut value));
    assert_eq!(&value, b"main");
}

// Exercise real independently packaged ELF roots while both address spaces are live.
#[cfg(peer_image_test)]
#[test]
fn both_images_enter_their_own_executable_or_interpreter() {
    #[allow(dead_code)]
    mod peer { include!(env!("PEER_IMAGE_FILES")); }
    static MAIN_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static PEER_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static MAIN: GuestRam = GuestRam::with_linux_pages(&MAIN_BANK);
    static PEER: GuestRam = GuestRam::with_test_bank(&PEER_BANK, peer::FILES, &guest_memory::PEER_ENDPOINTS);
    let mut tables = [ExtendedPageTable::new(), ExtendedPageTable::new()];
    for ((ram, role, elf), table) in [
        (&MAIN, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM),
        (&PEER, guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL), include_bytes!(env!("PEER_PROGRAM")).as_slice()),
    ].into_iter().zip(&mut tables) {
        table.init(ram, role, elf).expect("load ELF with its image interpreter");
        let contexts = if role == guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL) {
            guest_memory_layout::PEER_THREAD_CAPACITY
        } else { guest_memory_layout::APPLICATION_THREADS };
        for thread_index in 0..contexts {
            let mut rsp0 = [0; 8];
            assert!(ram.read(guest_memory::tss_address(thread_index) + 4, &mut rsp0));
            let stack = ram.guest_kernel_context(thread_index);
            assert_eq!(usize::from_le_bytes(rsp0), stack);
            assert_eq!(table.permissions(stack - 8), 3);
            assert_eq!(table.permissions(stack - PAGE), 0);
            let mut pte = [0; 8];
            assert!(ram.read(guest_memory::guest_pte_address(GuestVirtAddr(stack)), &mut pte));
            // Present and writable in the guest kernel, inaccessible to user mode.
            assert_eq!(u64::from_le_bytes(pte) & 7, 3, "trap stack {thread_index} of {contexts}");
        }
        let mut base = [0; 8];
        assert!(ram.read(guest_memory::BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, interpreter_bias), &mut base));
        let base = usize::from_le_bytes(base);
        let start = ram.start(role).0 as usize;
        let mut code = [0; 16];
        assert!(ram.read(start, &mut code));
        let (loader, base) = if let Some(header) = elf_headers(elf).find(|h| h[..4] == 3u32.to_le_bytes()) {
            assert_ne!(base, 0, "dynamic image requires an interpreter");
            let path = elf[elf_word(header, 8)..][..elf_word(header, 32)].strip_suffix(&[0]).unwrap();
            (ram.image_executable(path).unwrap(), base)
        } else {
            assert_eq!(base, 0, "static image must not have an interpreter");
            let pie = elf[16..18] == 3u16.to_le_bytes();
            (elf, if pie { guest_memory_layout::SERVICE_STORAGE_BASE } else { 0 })
        };
        let entry = elf_word(loader, 24);
        assert_eq!(start, base + entry);
        let segment = elf_headers(loader).find(|h| {
            let addr = elf_word(h, 16);
            h[..4] == 1u32.to_le_bytes() && (addr..addr + elf_word(h, 32)).contains(&entry)
        }).unwrap();
        let offset = elf_word(segment, 8) + (entry - elf_word(segment, 16));
        assert_eq!(code, loader[offset..][..code.len()]);
        table.check_isolation(ram, role);
    }
    if guest_memory_layout::PRIVATE_ETHERNET && !guest_memory_layout::LAUNCH.auxiliary.has_fork_group() && guest_memory::LINUX_END > 128 << 20 {
        let allocation = 131 << 20;
        assert!(MAIN.physical(guest_memory::APPLICATION_END).is_none());
        assert_eq!(MAIN.map_anonymous(guest_memory::APPLICATION_END, 3), Err(12));
        if guest_memory::APPLICATION_END == 128 << 20 {
            assert_eq!(MAIN.map_anonymous(allocation, 3), Err(12));
        } else {
            let page = MAIN.map_anonymous(PAGE, 3).unwrap();
            assert!(page >= 128 << 20 && page < guest_memory::APPLICATION_END);
            assert!(MAIN.user_range(page, PAGE, true));
            tables[0].check_isolation(&MAIN, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION));
            MAIN.change_anonymous(page, PAGE, None).unwrap();
        }
        let address = PEER.map_anonymous(allocation, 3).expect("large peer heap grant");
        assert!(PEER.user_range(address, allocation, true));
        if guest_memory::LINUX_END > 512 << 20 {
            assert!(address >= 512 << 20);
            let code = PEER.map_file(&[0xc3], 0, 0, PAGE, 5, false).unwrap();
            let alias = code + guest_memory::LINUX_END;
            assert!(alias >= 1 << 30);
            assert_eq!((tables[1].permissions(code), tables[1].permissions(alias)), (1, 5));
            tables[1].check_isolation(&PEER, guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL));
            PEER.change_anonymous(code, PAGE, None).unwrap();
            assert_eq!(tables[1].permissions(alias), 0);
        }
        tables[1].check_isolation(&PEER, guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL));
    }
    let request = include_bytes!(env!("PEER_LAUNCH"));
    let mut launch = exec_arguments::ExecArguments::new();
    let mut trailing = request.to_vec();
    trailing.push(0);
    assert_eq!(launch.capture_image_launch(&trailing, peer::EXECUTABLE_PATH), Err(22));
    assert_eq!(launch.capture_image_launch(&request[..request.len() - 1], peer::EXECUTABLE_PATH), Err(14));
    launch.capture_image_launch(request, peer::EXECUTABLE_PATH).unwrap();
    launch.install(&PEER, 1).unwrap();
    let mut filename = [0; 8];
    assert!(PEER.read(guest_memory::BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_filename), &mut filename));
    let mut path = vec![0; peer::EXECUTABLE_PATH.len() + 1];
    assert!(PEER.read(usize::from_le_bytes(filename), &mut path));
    assert_eq!(path.pop(), Some(0));
    assert_eq!(path, peer::EXECUTABLE_PATH);
    let mut counts = [0; 16];
    assert!(PEER.read(guest_memory::BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, exec_counts), &mut counts));
    assert_eq!(elf_word(&counts, 0), peer::ARGS.len());
    assert_eq!(elf_word(&counts, 8), peer::ENVIRONMENT.len());
    for (index, expected) in peer::ARGS.iter().chain(peer::ENVIRONMENT).enumerate() {
        let mut pointer = [0; 8];
        assert!(PEER.read(launch_packet_limits::INITIAL_SP + index * 8, &mut pointer));
        let mut value = vec![0; expected.len() + 1];
        assert!(PEER.read(usize::from_le_bytes(pointer), &mut value));
        assert_eq!(value.pop(), Some(0));
        assert_eq!(value, *expected);
    }
    assert_ne!(MAIN.physical(guest_memory::BOOT_INFO), PEER.physical(guest_memory::BOOT_INFO));
    if guest_memory_layout::LAUNCH.container {
        let address = PEER.map_anonymous(guest_memory::PAGE, 3).unwrap();
        assert!(PEER.write(address, b"old process"));
        let replacement = peer::FILES.iter().find(|(path, _)| *path == "/usr/bin/bash")
            .map_or(include_bytes!(env!("PEER_PROGRAM")).as_slice(), |(_, image)| *image);
        tables[1].reload_process(&PEER, guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL), replacement).unwrap();
        assert!(!PEER.user_range(address, guest_memory::PAGE, true));
        // A shell which replaced its image forks from that new executable.
        static CHILD_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
        static CHILD_RAM: GuestRam = GuestRam::with_test_bank(&CHILD_BANK, peer::FILES, &guest_memory::PEER_ENDPOINTS);
        let mut child_ept = ExtendedPageTable::new();
        child_ept.init(&CHILD_RAM, guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL), replacement).unwrap();
        let page = PEER.map_anonymous(guest_memory::PAGE, 3).unwrap();
        assert!(PEER.write(page, b"parent"));
        assert!(PEER.copy_process_image(&MAIN).is_none());
        PEER.copy_process_image(&CHILD_RAM).unwrap();
        let mut data = [0; 6];
        assert!(CHILD_RAM.read(page, &mut data));
        assert_eq!(&data, b"parent");
        assert_ne!(PEER.physical(page), CHILD_RAM.physical(page));
        assert!(CHILD_RAM.write(page, b"child!"));
        assert!(PEER.read(page, &mut data));
        assert_eq!(&data, b"parent");
        child_ept.check_isolation(&CHILD_RAM, guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL));
        tables[1].check_isolation(&PEER, guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL));
        tables[0].check_isolation(&MAIN, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION));
    }
}

#[test]
fn runtime_interpreter_is_loaded_from_borrowed_bytes_on_an_empty_boot() {
    // A position-independent ELF with one RX segment and optional PT_INTERP.
    fn pie(program: bool) -> [u8; 256] {
        let mut elf = [0; 256];
        elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16] = 3;
        elf[18] = 62;
        elf[24] = 224;
        elf[32] = 64;
        elf[54] = 56;
        elf[56] = if program { 2 } else { 1 };
        elf[64] = 1;
        elf[68] = 5;
        elf[96..104].copy_from_slice(&256u64.to_le_bytes());
        elf[104..112].copy_from_slice(&256u64.to_le_bytes());
        if program {
            elf[120] = 3;
            elf[128] = 192;
            elf[152] = 4;
            elf[192..196].copy_from_slice(b"/ld\0");
        }
        elf
    }
    static HIGH: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_test_image(&HIGH, &[]);
    let kind = guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    let mut ept = ExtendedPageTable::new();
    let mut loader = pie(false);
    loader[224] = 0xcc;
    ept.init_with_loader(&RAM, kind, &pie(true), |path| {
        (path == b"/ld").then_some(loader.as_slice())
    }).unwrap();
    loader.fill(0);
    let mut instruction = [0];
    assert!(RAM.read(guest_memory_layout::SERVICE_STORAGE_BASE + PAGE + 224, &mut instruction));
    assert_eq!(instruction, [0xcc]);
    ept.check_isolation(&RAM, kind);
}

#[test]
fn dynamic_program_requires_its_interpreter_in_the_selected_image() {
    let program = crate::TEST_PROGRAM;
    let ph = usize::try_from(u64::from_le_bytes(program[32..40].try_into().unwrap())).unwrap();
    let count = u16::from_le_bytes(program[56..58].try_into().unwrap()) as usize;
    if !(0..count).any(|i| program[ph + i * 56..][..4] == 3u32.to_le_bytes()) { return; }
    static HIGH_PAGES: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static CHILD_RAM: GuestRam = GuestRam::with_linux_pages(&HIGH_PAGES);
    let role = guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    static EMPTY: GuestRam = {
        static EMPTY_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
        GuestRam::with_test_image(&EMPTY_BANK, &[])
    };
    assert!(ExtendedPageTable::new().init(&EMPTY, role, program).is_none());
    let mut ept = ExtendedPageTable::new();
    // Runtime launches must never fall back to files from the boot volume.
    assert!(ept.init_with_loader(&CHILD_RAM, role, program, |_| None).is_none());
    let mut staged = ExtendedPageTable::new();
    staged.init_with_loader(&EMPTY, role, program, |path| CHILD_RAM.image_executable(path)).unwrap();
    staged.check_isolation(&EMPTY, role);
    let mut ept = ExtendedPageTable::new();
    ept.init(&CHILD_RAM, role, program).unwrap();
    ept.check_isolation(&CHILD_RAM, role);
}

#[test]
fn runtime_file_read_and_mapping_survive_staging_and_retire_with_private_service() {
    use toy_abi::image_directory::{write_directory, ImageEntry, ImageKind};
    static HIGH: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static ENDPOINTS: guest_memory::RpcEndpointTable = guest_memory::RpcEndpointTable::new();
    static RAM: GuestRam = GuestRam::with_test_bank(&HIGH, &[], &ENDPOINTS);
    let mut directory = [0; 512];
    let entry = ImageEntry {
        path: b"lib/test.so", kind: ImageKind::Regular { offset: 1, size: 5 },
        mode: 0o644, uid: 0, gid: 0, inode: 1, mtime: 0, link: b"", pax: b"",
    };
    let len = write_directory([entry].into_iter(), &mut directory).unwrap();
    let mut payload = *b"-first";
    use toy_abi::image_handoff::ImageLimits;
    let limits = ImageLimits {
        memory_pages: 256, writable_pages: 0, writable_files: 0, vcpus: 1,
        ipv4: [10, 0, 2, 15], listen_port: core::num::NonZeroU16::new(9123),
    };
    assert!(RAM.mount_runtime_files(&directory[..len], &payload, ImageLimits { writable_files: u64::MAX, ..limits }).is_none());
    assert!(RAM.mount_runtime_files(&directory[..len], &payload, ImageLimits { writable_pages: u64::MAX, ..limits }).is_none());
    RAM.mount_runtime_files(&directory[..len], &payload, limits).unwrap();
    payload.fill(0);
    assert!(RAM.mount_runtime_files(&directory[..len], &payload, limits).is_none());
    let mut ept = ExtendedPageTable::new();
    let kind = guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    ept.init_with_loader(&RAM, kind, crate::TEST_PROGRAM, |path| {
        guest_memory::workload::FILES.iter().find(|(name, _)| name.as_bytes() == path).map(|f| f.1)
    }).unwrap();
    let pages = guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let table = pool.table(0).unwrap();
    let fd = table.open(0, false).unwrap();
    let addr = RAM.map_packaged_file(0, 0, 0, PAGE, 3, false).unwrap();
    let mut bytes = [0; 5];
    assert!(RAM.read(addr, &mut bytes));
    assert_eq!(&bytes, b"first");
    assert!(RAM.write(addr, &[0; 5]));
    let args = [fd, addr as u64, 5, 0, 0, 0];
    assert_eq!(workload_package::syscall(&RAM, &table, service_request_encoding::READ, args), Some(Ok(5)));
    assert!(RAM.read(addr, &mut bytes));
    assert_eq!(&bytes, b"first");
    assert!(RAM.with_image_file(1, |_, _| ()).is_none());
    ENDPOINTS.reset_retired();
    assert!(!RAM.has_image_files());
    RAM.mount_runtime_files(&directory[..len], b"-fresh", ImageLimits { ipv4: [10, 0, 2, 16], listen_port: None, ..limits }).unwrap();
    assert_eq!(RAM.with_image_file(0, |_, data| data == b"fresh"), Some(true));
    ENDPOINTS.reset_retired();
}

#[test]
fn same_packaged_file_index_reads_and_maps_only_the_process_image() {
    if guest_memory::workload::FILES.is_empty() { return; }
    static BANKS: [guest_memory::LinuxPages; 2] = [const { guest_memory::LinuxPages::new() }; 2];
    let pages = guest_memory_layout::PackageDescriptorPool::test_pages();
    let package_pool = guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let table = package_pool.table(0).unwrap();
    let fd = table.open(0, false).unwrap();
    for (image_pages, expected) in BANKS.iter().zip([b"first".as_slice(), b"second".as_slice()]) {
        let mut image = vec![("/fixture", expected)];
        image.extend_from_slice(guest_memory::workload::FILES);
        let ram = GuestRam::with_test_image(image_pages, image.leak());
        let mut ept = ExtendedPageTable::new();
        ept.init(&ram, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
        let shared = |prot| workload_package::syscall(&ram, &table, 9, [0, PAGE as u64, prot, 1, fd, 0]).unwrap();
        assert_eq!(shared(3), Err(13));
        let view = shared(1).unwrap();
        let mut contents = [0; 6];
        assert!(ram.read(view, &mut contents[..expected.len()]));
        assert_eq!(&contents[..expected.len()], expected);
        assert!(!ram.user_range(view, PAGE, true));
        assert!(ram.discard(view, PAGE).is_err());
        ram.change_anonymous(view, PAGE, Some(0)).unwrap();
        assert_eq!(ram.change_anonymous(view, PAGE, Some(3)), Err(13));
        ram.change_anonymous(view, PAGE, Some(1)).unwrap();
        ram.change_anonymous(view, PAGE, None).unwrap();
        let addr = ram.map_packaged_file(0, 0, 0, PAGE, 3, false).unwrap();
        let mut bytes = [0; 6];
        assert!(ram.read(addr, &mut bytes[..expected.len()]));
        assert_eq!(&bytes[..expected.len()], expected);
        assert!(ram.write(addr, &[0; 6]));
        assert_eq!(workload_package::syscall(&ram, &table, service_request_encoding::PREAD,
            [fd, addr as u64, 6, 0, 0, 0]), Some(Ok(expected.len())));
        assert!(ram.read(addr, &mut bytes[..expected.len()]));
        assert_eq!(&bytes[..expected.len()], expected);
    }
}

#[test]
fn configured_exec_program_loads_in_its_own_vm() {
    if !guest_memory_layout::EXEC_CHILD { return; }
    static HIGH_PAGES: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static CHILD_RAM: GuestRam = GuestRam::with_linux_pages(&HIGH_PAGES);
    let (_, elf) = guest_memory::workload::FILES.iter()
        .find(|(name, _)| *name == guest_memory::workload::EXEC_PROGRAM_PATH)
        .expect("configured exec program must be packaged");
    let role = guest_memory_layout::DomainKind::Process(LaunchGrants::EXEC_GROUP);
    let mut ept = ExtendedPageTable::new();
    ept.init(&CHILD_RAM, role, elf).expect("load configured exec program");
    ept.check_isolation(&CHILD_RAM, role);
}

#[test]
fn passenger_core_has_a_guarded_trap_stack_for_each_admitted_thread() {
    if guest_memory_layout::CORE_THREADS == 1 { return; }
    static HIGH_PAGES: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static CHILD_RAM: GuestRam = GuestRam::with_linux_pages(&HIGH_PAGES);
    let mut ept = ExtendedPageTable::new();
    let elf = guest_memory::workload::FILES.iter().find(|(name, _)| *name == guest_memory::workload::EXEC_PROGRAM_PATH).unwrap().1;
    ept.init(&CHILD_RAM, guest_memory_layout::DomainKind::Process(LaunchGrants::FORK_GROUP), elf).unwrap();
    for thread_index in 0..guest_memory_layout::CORE_THREADS {
        let context = CHILD_RAM.guest_kernel_context(thread_index);
        assert_eq!(ept.permissions(context), 3);
        assert_eq!(ept.permissions(context - PAGE), 0);
        assert!(!CHILD_RAM.user_range(context, 8, true));
        let mut rsp = [0; 8];
        assert!(CHILD_RAM.read(guest_memory::tss_address(thread_index) + 4, &mut rsp));
        assert_eq!(u64::from_le_bytes(rsp), context as u64);
    }
    ept.check_isolation(&CHILD_RAM, guest_memory_layout::DomainKind::Process(LaunchGrants::FORK_GROUP));
}

#[test]
fn fork_shares_only_explicit_anonymous_frames_and_last_unmap_releases_them() {
    if !guest_memory_layout::LAUNCH.has_fork_pool() && !guest_memory_layout::LAUNCH.auxiliary.has_fork_group() { return; }
    static SOURCE_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static CHILD_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    #[cfg(peer_image_test)]
    #[allow(dead_code)]
    mod peer { include!(env!("PEER_IMAGE_FILES")); }
    #[cfg(peer_image_test)]
    const fn test_ram(high: &'static guest_memory::LinuxPages) -> GuestRam {
        GuestRam::with_test_bank(high, peer::FILES, &guest_memory::PEER_ENDPOINTS)
    }
    #[cfg(not(peer_image_test))]
    const fn test_ram(high: &'static guest_memory::LinuxPages) -> GuestRam { GuestRam::with_linux_pages(high) }
    static SOURCE: GuestRam = test_ram(&SOURCE_BANK);
    static CHILD_RAM: GuestRam = test_ram(&CHILD_BANK);
    #[cfg(peer_image_test)]
    let (elf, source_role, child_role) = (include_bytes!(env!("PEER_PROGRAM")), guest_memory_layout::DomainKind::Process(LaunchGrants::SHARED_POOL), guest_memory_layout::DomainKind::Process(LaunchGrants::for_fork_vm(0)));
    #[cfg(not(peer_image_test))]
    let (elf, source_role, child_role) = (crate::TEST_PROGRAM, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), guest_memory_layout::DomainKind::Process(LaunchGrants::FORK_GROUP));
    let mut parent = ExtendedPageTable::new();
    let mut fork_ept = ExtendedPageTable::new();
    parent.init(&SOURCE, source_role, elf).unwrap();
    fork_ept.init(&CHILD_RAM, child_role, elf).unwrap();
    let pages = guest_memory::SHARED_PAGES;
    assert_eq!(SOURCE.map_shared(usize::MAX, 3), Err(12));
    assert_eq!(SOURCE.map_shared(PAGE, 7), Err(22));
    if pages >= 3 {
        let start = SOURCE.map_shared(pages * PAGE - 1, 3).unwrap();
        assert_eq!(SOURCE.map_shared(1, 3), Err(12));
        assert!(SOURCE.write(start + PAGE - 1, b"ab"));
        SOURCE.copy_process_image(&CHILD_RAM).unwrap();
        let mut bytes = [0; 2];
        assert!(CHILD_RAM.read(start + PAGE - 1, &mut bytes));
        assert_eq!(&bytes, b"ab");
        assert!(CHILD_RAM.write(start + pages * PAGE - 1, b"z"));
        assert!(SOURCE.read(start + pages * PAGE - 1, &mut bytes[..1]));
        assert_eq!(bytes[0], b'z');
        CHILD_RAM.change_anonymous(start, pages * PAGE, Some(1)).unwrap();
        assert!(!CHILD_RAM.user_range(start, pages * PAGE, true));
        CHILD_RAM.change_anonymous(start + PAGE, PAGE, None).unwrap();
        assert!(!CHILD_RAM.read(start + PAGE - 1, &mut bytes));
        assert_eq!(CHILD_RAM.change_anonymous(start, pages * PAGE, Some(3)), Err(12));
        assert_eq!(fork_ept.permissions(start), 1);
        assert_eq!(fork_ept.permissions(start + PAGE), 0);
        assert_eq!(fork_ept.permissions(start + 2 * PAGE), 1);
        fork_ept.check_isolation(&CHILD_RAM, child_role);
        CHILD_RAM.change_anonymous(start, pages * PAGE, None).unwrap();
        CHILD_RAM.change_anonymous(start, pages * PAGE, None).unwrap();
        assert_eq!(fork_ept.permissions(start), 0);
        assert_eq!(fork_ept.permissions(start + 2 * PAGE), 0);
        assert_eq!(parent.permissions(start), 3);
        fork_ept.check_isolation(&CHILD_RAM, child_role);
        CHILD_RAM.release_shared();
        SOURCE.change_anonymous(start, pages * PAGE, None).unwrap();
        let cleared = SOURCE.map_shared(pages * PAGE, 3).unwrap();
        assert!(SOURCE.read(cleared + PAGE - 1, &mut bytes));
        assert_eq!(bytes, [0; 2]);
        SOURCE.release_shared();
    }
    let page = SOURCE.map_shared(1280, 3).unwrap();
    assert!(SOURCE.write(page, &[7]));
    assert!(CHILD_RAM.physical(page).is_none());
    SOURCE.copy_process_image(&CHILD_RAM).unwrap();
    assert_eq!(SOURCE.physical(page), CHILD_RAM.physical(page));
    assert!(CHILD_RAM.write(page, &[19]));
    let mut seen = [0];
    assert!(SOURCE.read(page, &mut seen));
    assert_eq!(seen, [19]);
    CHILD_RAM.change_anonymous(page, PAGE, Some(1)).unwrap();
    assert_eq!(CHILD_RAM.discard(page, 1), Ok(()));
    assert_eq!(CHILD_RAM.discard(page, PAGE + 1), Err(12));
    assert!(SOURCE.read(page, &mut seen));
    assert_eq!(seen, [19]);
    assert!(!CHILD_RAM.user_range(page, 1, true));
    assert_eq!(fork_ept.permissions(page), 1);
    assert_eq!(parent.permissions(page), 3);
    assert!(SOURCE.user_range(page, 1, true));
    parent.check_isolation(&SOURCE, source_role);
    fork_ept.check_isolation(&CHILD_RAM, child_role);
    SOURCE.change_anonymous(page, PAGE, None).unwrap();
    assert!(SOURCE.physical(page).is_none());
    let fresh = SOURCE.map_shared(1, 3).unwrap();
    assert_ne!(SOURCE.physical(fresh), CHILD_RAM.physical(page));
    assert!(SOURCE.read(fresh, &mut seen));
    assert_eq!(seen, [0]);
    assert!(CHILD_RAM.read(page, &mut seen));
    assert_eq!(seen, [19]);
    CHILD_RAM.release_shared();
    assert_eq!(fork_ept.permissions(page), 0);
    assert!(CHILD_RAM.physical(page).is_none());
    assert!(SOURCE.user_range(fresh, PAGE, true));
    SOURCE.change_anonymous(fresh, PAGE, None).unwrap();
}

#[test]
fn fork_image_copies_private_data_and_rebuilds_file_execute_grants() {
    if !(LAUNCH.container || LAUNCH.auxiliary.has_fork_group() || LAUNCH.image_memory_mib > 64) { return; }
    static SOURCE_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static TARGET_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static SOURCE: GuestRam = GuestRam::with_linux_pages(&SOURCE_BANK);
    static TARGET: GuestRam = GuestRam::with_linux_pages(&TARGET_BANK);
    let elf = crate::TEST_PROGRAM;
    let mut parent = ExtendedPageTable::new();
    let mut fork_ept = ExtendedPageTable::new();
    parent.init(&SOURCE, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), elf).unwrap();
    fork_ept.init(&TARGET, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), elf).unwrap();
    let code = SOURCE.map_file(&[0xc3], 0, 0, PAGE, 5, false).unwrap();
    let data = SOURCE.map_anonymous(PAGE, 3).unwrap();
    assert!(SOURCE.write(data, b"parent"));
    // A reused child may still have an executable alias where the parent has data.
    assert_eq!(TARGET.map_anonymous(PAGE, 3).unwrap(), code);
    let stale = TARGET.map_file(&[0xc3], 0, 0, PAGE, 5, false).unwrap();
    assert_eq!(stale, data);
    // A child-only executable mapping must be withdrawn before slot reuse.
    let orphan = TARGET.map_file(&[0xc3], 0, 0, PAGE, 5, false).unwrap();
    assert!(!SOURCE.user_range(orphan, 1, false));
    assert_eq!(fork_ept.permissions(orphan + guest_memory::LINUX_END), 5);
    assert_eq!(fork_ept.permissions(data + guest_memory::LINUX_END), 5);
    assert!(SOURCE.copy_process_image(&SOURCE).is_none());
    for _ in 0..2 {
        SOURCE.copy_process_image(&TARGET).unwrap();
        assert_eq!(fork_ept.permissions(data + guest_memory::LINUX_END), 0);
        assert_eq!(fork_ept.permissions(data), 3);
        assert!(!TARGET.user_range(orphan, 1, false));
        assert_eq!(fork_ept.permissions(orphan + guest_memory::LINUX_END), 0);
        let mut entry = [0xff; 8];
        assert!(TARGET.read(guest_memory::guest_pte_address(GuestVirtAddr(orphan)), &mut entry));
        assert_eq!(entry, [0; 8]);
    }
    let mut bytes = [0; 6];
    assert!(TARGET.read(data, &mut bytes));
    assert_eq!(&bytes, b"parent");
    assert!(TARGET.write(data, b"worker"));
    assert!(SOURCE.read(data, &mut bytes));
    assert_eq!(&bytes, b"parent");
    assert_ne!(SOURCE.physical(code), TARGET.physical(code));
    assert_eq!(fork_ept.permissions(code), 1);
    assert_eq!(fork_ept.permissions(code + guest_memory::LINUX_END), 5);
    assert!(!TARGET.user_range(code, 1, true));
    if LAUNCH.container || LAUNCH.auxiliary.has_fork_group() {
        let old_generation = TARGET.ept_generation();
        let grant = guest_memory::PROCESS_GRANT_BASE;
        fork_ept.set_grant(&TARGET, 0, Some(true)).unwrap();
        TARGET.write(grant, b"keep");
        fork_ept.reload_process(&TARGET, guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION), elf).unwrap();
        assert!(TARGET.ept_generation() > old_generation);
        assert!(!TARGET.user_range(data, 1, true));
        assert_eq!(fork_ept.permissions(code + guest_memory::LINUX_END), 0);
        assert_eq!(fork_ept.permissions(grant), 3);
        let mut kept = [0; 4];
        assert!(TARGET.read(grant, &mut kept));
        assert_eq!(&kept, b"keep");
        let fresh = TARGET.map_anonymous(PAGE, 3).unwrap();
        assert!(TARGET.read(fresh, &mut bytes));
        assert_eq!(bytes, [0; 6]);
        assert!(SOURCE.read(data, &mut bytes));
        assert_eq!(&bytes, b"parent");
    }
}

#[test]
fn fixed_fork_vm_elf_uses_private_pages_across_the_shared_mapping_window() {
    if guest_memory_layout::FORK_VM_COUNT == 0 { return; }
    static HIGH: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    const fn fork_vm(high: &'static guest_memory::LinuxPages) -> GuestRam {
        if guest_memory_layout::LAUNCH.has_fork_pool() {
            GuestRam::with_test_bank(high, guest_memory::workload::FILES, &guest_memory::PEER_ENDPOINTS)
        } else { GuestRam::with_linux_pages(high) }
    }
    static RAM: GuestRam = fork_vm(&HIGH);
    let mut elf = vec![0; PAGE + 1];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&62u16.to_le_bytes());
    elf[24..32].copy_from_slice(&(STACK_TOP as u64).to_le_bytes());
    elf[32..40].copy_from_slice(&64u64.to_le_bytes());
    elf[54..56].copy_from_slice(&56u16.to_le_bytes());
    elf[56..58].copy_from_slice(&2u16.to_le_bytes());
    for (i, (offset, addr, size, perms)) in [
        (0, STACK_TOP - PAGE, PAGE, 6u32), (PAGE, STACK_TOP, 1, 5),
    ].into_iter().enumerate() {
        let h = &mut elf[64 + i * 56..][..56];
        h[..4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        h[4..8].copy_from_slice(&perms.to_le_bytes());
        for (field, value) in h[8..].chunks_exact_mut(8).zip([offset, addr, addr, size, size, PAGE]) {
            field.copy_from_slice(&(value as u64).to_le_bytes());
        }
    }
    elf[PAGE] = 0xc3;
    let mut ept = ExtendedPageTable::new();
    let role = guest_memory_layout::DomainKind::Process(LaunchGrants::for_fork_vm(0));
    ept.init(&RAM, role, &elf).unwrap();
    for field in 0..guest_memory_layout::MAX_THREAD_CONTEXTS {
        let header = RAM.guest_kernel_context(field);
        assert_eq!(ept.permissions(header), 3);
        assert_eq!(ept.permissions(header - PAGE), 0);
        assert!(!RAM.user_range(header, 8, false));
        assert!(!RAM.user_range(header, 8, true));
    }
    let cpu_out = STACK_TOP - 16;
    let node_out = STACK_TOP - 8;
    assert_eq!(forwarded_linux_syscalls::getcpu(&RAM, cpu_out, node_out, 1), 0);
    let mut out = [0; 4];
    assert!(RAM.read(cpu_out, &mut out));
    assert_eq!(u32::from_le_bytes(out), 1);
    assert!(RAM.read(node_out, &mut out));
    assert_eq!(u32::from_le_bytes(out), 0);
    assert_eq!(forwarded_linux_syscalls::getcpu(&RAM, cpu_out, RAM.guest_kernel_context(0), 0) as i64, -14);
    assert!(RAM.read(cpu_out, &mut out));
    assert_eq!(u32::from_le_bytes(out), 1);
    assert_eq!(forwarded_linux_syscalls::getcpu(&RAM, 0, 0, 1), 0);
    assert_eq!(ept.permissions(STACK_TOP - PAGE), 3);
    assert_eq!(ept.permissions(STACK_TOP), 5);
    assert!(!RAM.user_range(STACK_TOP, 1, true));
    // A copy crossing from the stack into text must leave both pages intact.
    let mut before = [0; 2];
    RAM.copy_in(STACK_TOP - 1, &mut before).unwrap();
    assert!(!RAM.copy_out(STACK_TOP - 1, &[0xff; 2]));
    let mut after = [0; 2];
    RAM.copy_in(STACK_TOP - 1, &mut after).unwrap();
    assert_eq!(before, after);
    assert_eq!(RAM.copy_in(usize::MAX, &mut after), Err(14));
    assert!(!RAM.copy_out(usize::MAX, &before));
    // Even a single shared table must relocate when text occupies the low gap.
    let shared = RAM.map_shared(PAGE, 3).unwrap();
    assert!(shared >= 2 * STACK_TOP);
    assert!(RAM.write(shared, b"shared"));
    assert_eq!(ept.permissions(shared), 3);
    assert_eq!(ept.permissions(STACK_TOP), 5);
    ept.check_isolation(&RAM, role);
    static CHILD_BANK: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static CHILD_RAM: GuestRam = fork_vm(&CHILD_BANK);
    let mut fork_ept = ExtendedPageTable::new();
    fork_ept.init(&CHILD_RAM, role, &elf).unwrap();
    RAM.copy_process_image(&CHILD_RAM).unwrap();
    RAM.release_shared();
    assert_eq!(ept.permissions(shared), 0);
    let mut bytes = [0; 6];
    CHILD_RAM.copy_in(shared, &mut bytes).unwrap();
    assert_eq!(&bytes, b"shared");
    fork_ept.check_isolation(&CHILD_RAM, role);
    CHILD_RAM.release_shared();
    ept.check_isolation(&RAM, role);
    let loader = b"/lib64/ld-linux-x86-64.so.2";
    if !guest_memory::workload::FILES.iter().any(|(name, _)| name.as_bytes() == loader) { return; }
    elf[56..58].copy_from_slice(&3u16.to_le_bytes());
    let interp = &mut elf[176..232];
    interp[..4].copy_from_slice(&3u32.to_le_bytes());
    interp[8..16].copy_from_slice(&256u64.to_le_bytes());
    interp[32..40].copy_from_slice(&(loader.len() as u64 + 1).to_le_bytes());
    elf[256..256 + loader.len()].copy_from_slice(loader);
    ept.reload_process(&RAM, role, &elf).unwrap();
    for supervisor in [guest_memory::GUEST_KERNEL_ENTRY, guest_memory::SIGNAL_ACTIONS, guest_memory::LINUX_USER_START - PAGE] {
        assert!(!RAM.user_range(supervisor, 1, false));
        assert!(!RAM.user_range(supervisor, 1, true));
    }
    let page = RAM.stage_callback().unwrap();
    let alias = page + guest_memory::LINUX_END;
    assert_eq!((ept.permissions(page), ept.permissions(alias)), (3, 0));
    assert!(!RAM.seal_callback(page, 2));
    assert!(!RAM.seal_callback(page - PAGE, 4));
    assert!(RAM.seal_callback(page + 3, 4));
    assert_eq!((ept.permissions(page), ept.permissions(alias)), (1, 5));
    assert!(!RAM.user_range(page, 1, true));
    ept.check_isolation(&RAM, role);
    RAM.change_anonymous(page, PAGE, None).unwrap();
    assert_eq!(ept.permissions(alias), 0);
    assert!(!RAM.seal_callback(page, 4));
}

#[test]
fn reply_handles_select_only_their_container_endpoint_bank() {
    for endpoint_index in 0..=guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE + guest_memory_layout::ADDITIONAL_ENDPOINTS {
        assert_eq!(guest_memory::APPLICATION_ENDPOINTS.local_reply_index(endpoint_index), (endpoint_index < guest_memory_layout::APPLICATION_ENDPOINTS).then_some(endpoint_index));
        let peer = (guest_memory_layout::SOCKET_ENDPOINTS..guest_memory_layout::SOCKET_ENDPOINTS + guest_memory_layout::PEER_ENDPOINTS)
            .position(|id| id == endpoint_index);
        assert_eq!(guest_memory::PEER_ENDPOINTS.local_reply_index(endpoint_index), peer);
        assert_eq!(guest_memory::PROCESS_ENDPOINT_TABLES.len(), guest_memory_layout::PROCESS_LAYOUTS.len());
        for (table, layout) in guest_memory::PROCESS_ENDPOINT_TABLES.iter().zip(guest_memory_layout::PROCESS_LAYOUTS) {
            let expected = (layout.endpoint_index..layout.endpoint_index + layout.endpoints())
                .position(|id| id == endpoint_index);
            assert_eq!(table.local_reply_index(endpoint_index), expected);
        }
        if !guest_memory_layout::UPSTREAM_SERVICE {
            assert_eq!(guest_memory::UPSTREAM_ENDPOINTS.local_reply_index(endpoint_index), None);
        }
        if !guest_memory_layout::COMPANION_SERVICE {
            assert_eq!(guest_memory::COMPANION_ENDPOINTS.local_reply_index(endpoint_index), None);
        }
    }
}

// Reuse the first two EPTs, including any configured tmpfs backing.
#[cfg(upstream_link_test)]
fn check_private_service_grants(service_tables: &[ExtendedPageTable; 2]) {
    use guest_memory_layout::{RpcDirection::*, DomainKind};
    assert!(guest_memory_layout::UPSTREAM_SERVICE);
    let check = |ept: &ExtendedPageTable| {
        for dir in [Tx, AuxiliaryRequest, Request] {
            assert_eq!(ept.permissions(dir.address()), 3);
            assert_eq!(ept.permissions(dir.reverse().address()), 1);
        }
    };
    for table in service_tables { check(table); }
    static SERVICES: [GuestRam; 2] = [
        GuestRam::with_rpc_endpoints(&[], &guest_memory::UPSTREAM_ENDPOINTS),
        GuestRam::with_rpc_endpoints(&[], &guest_memory::COMPANION_ENDPOINTS),
    ];
    let additional = include_bytes!(concat!(env!("GUEST_DIR"), "/second-service.elf")).as_slice();
    let fourth = if guest_memory_layout::LOOPBACK_SERVICE {
        Some(include_bytes!(concat!(env!("GUEST_DIR"), "/loopback-service.elf")).as_slice())
    } else if guest_memory_layout::PAIR_COPY {
        Some(include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")).as_slice())
    } else { None };
    for (ram, image) in SERVICES.iter().zip([additional].into_iter().chain(fourth)) {
        let mut ept = ExtendedPageTable::new();
        reserve_service_storage(ram, image);
        ept.init(ram, DomainKind::Service, image).expect("additional service ELF load");
        if core::ptr::eq(ram, &SERVICES[0]) {
            let end = (4 << 20) + guest_memory_layout::SERVICE_PRIVATE_BYTES;
            assert_eq!(ept.permissions(end), 0);
            if guest_memory_layout::LARGE_SERVICE_STACK {
                assert_eq!(ram.start(DomainKind::Service).1 as usize + 8, end);
                assert_eq!(ept.permissions(end - 1), 3);
            }
        } else if guest_memory_layout::LOOPBACK_SERVICE {
            if let Some(mib) = LAUNCH.loopback_tmpfs_mib.filter(|v| !v.is_empty()) {
                let end = (4 << 20) + guest_memory_layout::SERVICE_PRIVATE_BYTES + mib.parse::<usize>().unwrap() * 256 * 4112;
                assert_eq!(ept.permissions(end - 1), 3);
                assert_eq!(ept.permissions(end), 0);
                assert!(ram.write(end - 1, &[1]));
                assert!(!ram.write(end, &[1]));
            }
        }
        ept.check_isolation(ram, DomainKind::Service);
        check(&ept);
    }
}

#[test]
fn pooled_threads_span_processes_without_growing_local_contexts() {
    use guest_memory_layout::{ImageBudget, ProcessLayout, THREAD_CONTEXT_LIMIT};
    let layout = ProcessLayout {
        endpoint_index: 0, threads: THREAD_CONTEXT_LIMIT + 9, helpers: 0,
        first_fork_vm: 0, fork_vms: 1,
    };
    let grant = ImageBudget::from_layout(0, &[layout]).unwrap();
    assert_eq!(grant.threads, THREAD_CONTEXT_LIMIT);
    let process = guest_memory_layout::DomainKind::Process(LaunchGrants::from_image(grant));
    assert!(process.accepts_reply(layout.threads - 1, 0, &[]));
    assert!(!process.accepts_reply(layout.threads, 0, &[]));
}

#[test]
fn process_entries_pack_independent_thread_budgets() {
    let budgets = [1, 3, 2, 4, 1, 2, 1];
    let layout = guest_memory_layout::process_layout::<7>(37, &budgets.map(|n| (n, 0)));
    let mut endpoint_index = 37;
    let mut helpers = 0;
    for (i, layout_entry) in layout.iter().enumerate() {
        assert_eq!(layout_entry.helpers, helpers);
        assert_eq!(layout_entry.threads, budgets[i]);
        for local in 0..layout_entry.threads {
            assert_eq!(layout_entry.local(endpoint_index), Some(local));
            assert_eq!(layout.iter().filter(|s| s.local(endpoint_index).is_some()).count(), 1);
            endpoint_index += 1;
        }
        helpers += layout_entry.threads - 1;
        assert_eq!(layout_entry.local(endpoint_index), None);
        assert_eq!(layout_entry.local(usize::MAX), None);
    }
    assert!(guest_memory_layout::process_layout::<0>(0, &[]).is_empty());
}

#[test]
#[cfg(peer_image_test)]
fn tmpfs_mapping_uses_only_the_serving_banks_payload_and_pins_until_last_unmap() {
    use guest_memory_layout::{RpcDirection, RpcEndpoint, ReceiveResult, DomainKind};
    use core::sync::atomic::{AtomicU8, Ordering::Acquire};
    use guest_memory::{LinuxPages, RpcEndpointTable};
    if guest_memory_layout::FILE_PAGES < 2 { return; }
    #[allow(dead_code)]
    mod peer { include!(env!("PEER_IMAGE_FILES")); }
    static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
    static SERVICE: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    static HIGH: LinuxPages = LinuxPages::new();
    static CLIENT: GuestRam = GuestRam::with_test_bank(&HIGH, peer::FILES, &RPC_ENDPOINTS);
    static OTHER: RpcEndpointTable = RpcEndpointTable::new();
    static FOREIGN: GuestRam = GuestRam::with_test_bank(&HIGH, peer::FILES, &OTHER);
    let storage_mib = (guest_memory_layout::FILE_PAGES / 256 + 1).max(4);
    SERVICE.reserve_storage(Some(&storage_mib.to_string()), |size| {
        let data = Box::leak((0..size+PAGE).map(|_| AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice());
        let start = data.as_ptr().align_offset(PAGE);
        data.get_mut(start..start+size)
    }).unwrap();
    SERVICE.publish_file_data().unwrap();
    assert!(SERVICE.publish_file_data().is_none());
    let mut ept = ExtendedPageTable::new();
    ept.init(&CLIENT, DomainKind::Process(LaunchGrants::SHARED_POOL), include_bytes!(env!("PEER_PROGRAM"))).unwrap();
    assert_eq!(FOREIGN.map_tmpfs(0, PAGE, 3), Err(19));
    let endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    let mut process = forwarded_linux_syscalls::SyscallState::with_rpc_endpoints(0, &RPC_ENDPOINTS);
    let mut file_map = |first: i64, len: u64, prot: u64, flags: u64| {
        let mut regs = [0; 15];
        regs[0] = 9;
        regs[4] = len;
        regs[3] = prot;
        regs[9] = flags;
        regs[7] = 16;
        assert_eq!(process.call(&CLIENT, &mut regs), Some(true));
        let mut packet = [0; 32];
        assert_eq!(service.receive(&mut packet), ReceiveResult::Message(32));
        let mode = if flags == 2 { service_request_encoding::PRIVATE_SNAPSHOT } else { prot };
        assert_eq!(packet.as_slice(), [9u64, 16, len, mode].map(u64::to_le_bytes).concat());
        assert!(service.send(&first.to_le_bytes()));
        assert!(process.mapping_ready());
        assert!(!process.ready(&CLIENT, &mut regs[0]));
        process.finish_mapping(&CLIENT);
        assert!(process.ready(&CLIENT, &mut regs[0]));
        regs[0] as i64
    };
    // Fill the window through the final file page, including every EPT
    // table boundary. Releasing it must make the whole range reusable.
    let pages = guest_memory::SHARED_PAGES.min(guest_memory_layout::FILE_PAGES);
    let first = (guest_memory_layout::FILE_PAGES - pages) as i64;
    let span = pages * PAGE;
    let start = usize::try_from(file_map(first, span as u64, 3, 1)).unwrap();
    let last = start + span - PAGE;
    assert_eq!(ept.permissions(last), 3);
    if pages == guest_memory::SHARED_PAGES {
        assert_eq!(CLIENT.map_tmpfs(0, PAGE, 1), Err(12));
    }
    CLIENT.change_anonymous(start, span, None).unwrap();
    assert_eq!(ept.permissions(last), 0);
    let reused = CLIENT.map_tmpfs(first as usize, span, 1).unwrap();
    assert_eq!(CLIENT.discard(reused, span), Ok(()));
    assert_eq!(reused, start);
    assert_eq!(ept.permissions(last), 1);
    CLIENT.release_shared();
    let snapshot = usize::try_from(file_map(0, PAGE as u64, 1, 2)).unwrap();
    assert_eq!(ept.permissions(snapshot), 1);
    assert_eq!(CLIENT.change_anonymous(snapshot, PAGE, Some(3)), Err(13));
    CLIENT.change_anonymous(snapshot, PAGE, None).unwrap();
    let mut map = |first, len, prot| file_map(first, len, prot, 1);
    let mut rw = |first| map(first, 2 * PAGE as u64, 3);
    assert_eq!(rw(-9), -9);
    assert_eq!(rw(i64::MAX), -22);
    assert_eq!(rw(guest_memory_layout::FILE_PAGES as i64 - 1), -22);
    let addr = usize::try_from(rw(0)).unwrap();
    let alias = usize::try_from(rw(0)).unwrap();
    assert_ne!(addr, alias);
    let refs = guest_memory_layout::FilePinPage::counter(&CLIENT.rpc_endpoints().file_pins, 0).unwrap();
    assert_eq!(refs.load(Acquire), 2);
    assert_eq!(ept.permissions(addr), 3);
    if guest_memory_layout::SERVICE_PRIVATE_BYTES != 0 {
        assert!(SERVICE.write((4 << 20) + PAGE - 1, b"xy"));
    }
    assert!(CLIENT.write(addr + PAGE - 1, b"ab"));
    let mut data = [0; 2];
    if guest_memory_layout::SERVICE_PRIVATE_BYTES != 0 {
        assert!(SERVICE.read((4 << 20) + PAGE - 1, &mut data));
        assert_eq!(&data, b"xy");
    }
    assert!(SERVICE.read((4 << 20) + guest_memory_layout::SERVICE_PRIVATE_BYTES + PAGE - 1, &mut data));
    assert_eq!(&data, b"ab");
    assert!(CLIENT.read(alias + PAGE - 1, &mut data));
    assert_eq!(&data, b"ab");
    assert_eq!(CLIENT.change_anonymous(addr, PAGE, Some(5)), Err(22));
    ept.check_isolation(&CLIENT, DomainKind::Process(LaunchGrants::SHARED_POOL));
    CLIENT.change_anonymous(addr, 2 * PAGE, None).unwrap();
    assert_eq!(refs.load(Acquire), 1);
    CLIENT.release_shared();
    assert_eq!(refs.load(Acquire), 0);
    assert_eq!(ept.permissions(alias), 0);
    let ro = usize::try_from(map(0, 4, 1)).unwrap();
    assert_eq!(ept.permissions(ro), 1);
    assert!(!CLIENT.user_range(ro, 4, true));
    CLIENT.change_anonymous(ro, PAGE, Some(0)).unwrap();
    if guest_memory_layout::LAUNCH.has_fork_pool() {
        static CHILD_HIGH: LinuxPages = LinuxPages::new();
        static CHILD_RAM: GuestRam = GuestRam::with_test_bank(&CHILD_HIGH, peer::FILES, &RPC_ENDPOINTS);
        let mut fork_ept = ExtendedPageTable::new();
        fork_ept.init(&CHILD_RAM, DomainKind::Process(LaunchGrants::for_fork_vm(0)), include_bytes!(env!("PEER_PROGRAM"))).unwrap();
        CLIENT.copy_process_image(&CHILD_RAM).unwrap();
        assert_eq!(refs.load(Acquire), 2);
        assert_eq!(CHILD_RAM.change_anonymous(ro, PAGE, Some(3)), Err(13));
        CHILD_RAM.change_anonymous(ro, PAGE, Some(1)).unwrap();
        assert_eq!(fork_ept.permissions(ro), 1);
        CHILD_RAM.release_shared();
    }
    assert_eq!(CLIENT.change_anonymous(ro, PAGE, Some(3)), Err(13));
    assert_eq!(ept.permissions(ro), 0);
    CLIENT.change_anonymous(ro, PAGE, Some(1)).unwrap();
    assert_eq!(ept.permissions(ro), 1);
    ept.check_isolation(&CLIENT, DomainKind::Process(LaunchGrants::SHARED_POOL));
    CLIENT.release_shared();
    assert_eq!(refs.load(Acquire), 0);
    // Keep a small mapping live so the file crosses a leaf-table boundary.
    if guest_memory::SHARED_PAGES > 2 * STACK_TOP / PAGE && guest_memory_layout::FILE_PAGES >= STACK_TOP / PAGE {
        let small = CLIENT.map_shared(PAGE, 3).unwrap();
        let first = usize::try_from(map(0, STACK_TOP as u64, 3)).unwrap();
        let second = usize::try_from(map(0, STACK_TOP as u64, 1)).unwrap();
        assert_eq!(first, small + PAGE);
        assert_eq!(second, first + STACK_TOP);
        let offset = STACK_TOP - PAGE - 1;
        assert!(CLIENT.write(first + offset, b"xy"));
        assert!(CLIENT.read(second + offset, &mut data));
        assert_eq!(&data, b"xy");
        assert!(!CLIENT.user_range(second + offset, 2, true));
        CLIENT.change_anonymous(first, STACK_TOP, None).unwrap();
        assert_eq!(ept.permissions(first + offset + 1), 0);
        assert_eq!(ept.permissions(second + offset + 1), 1);
        ept.check_isolation(&CLIENT, DomainKind::Process(LaunchGrants::SHARED_POOL));
        CLIENT.release_shared();
        assert_eq!(refs.load(Acquire), 0);
    }
}

#[test]
fn contiguous_file_views_publish_one_generation_per_transition() {
    if guest_memory::workload::FILES.is_empty() { return; }
    static HEAP_PAGES: guest_memory::LinuxPages = guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HEAP_PAGES);
    let role = guest_memory_layout::DomainKind::Process(LaunchGrants::APPLICATION);
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let initial = RAM.ept_generation().value();
    let length = 3 * PAGE;
    let start = RAM.map_file(&[0xc3], 0, 0, length, 5, false).unwrap();
    assert_eq!(RAM.ept_generation().value(), initial + 1);
    for page in (start..start + length).step_by(PAGE) {
        assert_eq!(ept.permissions(page), 1);
        assert_eq!(ept.permissions(page + guest_memory::LINUX_END), 5);
    }
    ept.check_isolation(&RAM, role);
    RAM.change_anonymous(start, length, Some(3)).unwrap();
    assert_eq!(RAM.ept_generation().value(), initial + 2);
    for page in (start..start + length).step_by(PAGE) {
        assert_eq!(ept.permissions(page), 3);
        assert_eq!(ept.permissions(page + guest_memory::LINUX_END), 0);
    }
    RAM.change_anonymous(start, length, None).unwrap();
    assert_eq!(RAM.ept_generation().value(), initial + 2);
    ept.check_isolation(&RAM, role);
}
