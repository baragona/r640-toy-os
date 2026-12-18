#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Core scheduler and VM-exit loop: launches VMs, runs vCPUs on each core,
// dispatches exits (syscalls, hypercalls, faults), and handles fork/exec/exit.
use crate::guest_memory_layout::LAUNCH;
use crate::guest_memory_layout::ProcessGrants;
use super::{
    capabilities::{self, MemoryBankReservation, ContainerId, ContainerMembership, CapabilityRight, CapabilityTable, EndpointIndex, VmId},
    core_rendezvous, exec_arguments,
    exit_dispatch::{self, CPUID_EXIT, PAUSE_EXIT, RDTSC_EXIT, TIMER_EXIT},
    fork_state::{ForkGroupLifecycle, ForkLease, ForkState},
    forwarded_linux_syscalls::{self, exit_route, SyscallRoute},
    guest_memory::{self, ExtendedPageTable, GuestRam, PageTable},
    guest_memory_layout::{
        self, is_application_fork_vm, ComponentKind, DEVICE_HANDLE, DIAGNOSTIC, RPC_ENDPOINT_BASE, PEER_RPC_ENDPOINT_HANDLE, FORK_GROUP_ENABLED,
        FILE_RECOVERY_TEST,
    },
    i350_mmio_grant::I350Device,
    monitor_lock::MonitorLock,
    nic_driver_calls, pci_configuration,
    resource_manager_calls::{
        ContainerGrants,
        ASSIGN_DEVICE, ASSIGN_MEMORY, ATTACH_PROCESS_VM, ATTACH_SERVICE_VM, BIND_REPLY,
        CANCEL_MEMORY, CONTAINER_EXEC_STATUS, CONTAINER_TOKEN, CREATE_CONTAINER, EXEC_CONTAINER,
        EXEC_FAULTED, EXEC_RUNNING, FIND_CONTROL, FIND_DEVICE, FIND_RPC_ENDPOINT, FIND_NAMESPACE,
        FREE_MEMORY_BANK, GRANT, MAP_READ, MAP_WRITE, PAGE_BASE, GRANT_PAGE_COUNT, REMAINING_COUNT,
        REVOKE, SET_QUANTUM, STOP_CONTAINER, UNBIND_REPLY, UNMAP, WAIT, WAIT_HANDLE,
    },
    run_queue::{self, VcpuDoorbells, ReplyHint, WaitHint},
    serial_progress_log,
    shim_local_syscalls::{self, CopyOp},
    syscall_exit_profile,
    vcpu_lifecycle::{self, RuntimeRequest},
    vmcs_fields, vmx, vtd_iommu,
    thread_group::{self, FatalSignal, ParentBinding, TermAction},
    CORES,
};
use crate::{cpu_tables_and_registers, mmio, start_application_processors, tsc_ticks, MemoryMap};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

mod vm_schedule;
mod monitor_core;
mod manager_dispatch;
mod image_calls;
mod syscall_dispatch;
mod fork_signals;

use vm_schedule::{VM_SCHEDULES, VCPU_SCHEDULES};
pub use monitor_core::{run, ap, CORE_STACK_BYTES};
use manager_dispatch::MANAGER;
use syscall_dispatch::handle_syscall_exit;
use fork_signals::signal_fork_vm;
use image_calls::handle_image_call;

#[allow(dead_code)]
mod peer_image {
    include!(concat!(env!("GUEST_DIR"), "/peer-process.rs"));
}
#[allow(dead_code)]
mod loopback_image {
    include!(concat!(env!("GUEST_DIR"), "/loopback-process.rs"));
}
#[allow(dead_code)]
mod upstream_image {
    include!(concat!(env!("GUEST_DIR"), "/second-process.rs"));
}
// Both prefork groups can launch a subprocess, but only one descriptor table and
// one exec image are reserved. Hold ownership from vfork through child exit.
// A forked worker can also replace its image in the dormant exec VM. It keeps
// the worker's PID and descriptor table while the original vCPU is suspended.
static EXEC_LEASE: ForkLease = ForkLease::new();
static MANAGER_EXEC_STATUS: AtomicU32 = AtomicU32::new(u32::MAX);

// After a fork child execs in VM 0 its former VM 3 has no live thread.
static FORK_GROUP: ForkGroupLifecycle = ForkGroupLifecycle::new();
static FORK_GROUP_EXEC_PID: AtomicU32 = AtomicU32::new(0);
const RESTART_ON_TEMPFAIL: bool =
    LAUNCH.linux_restart_on_tempfail;
const _: () = assert!(!RESTART_ON_TEMPFAIL || FORK_GROUP_ENABLED);
static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);
const SSH: bool = matches!(LAUNCH.linux_executable.expect("LINUX_EXECUTABLE required").as_bytes(), b"dropbearmulti");
const BASE_COMPONENTS: [ComponentKind; 5] = [
    if guest_memory_layout::EXEC_CHILD {
        ComponentKind::Process(ProcessGrants::EXEC_GROUP)
    } else if FILE_RECOVERY_TEST {
        ComponentKind::Process(ProcessGrants::RESERVED_EXEC)
    } else {
        ComponentKind::Process(ProcessGrants::RESPONSE)
    },
    ComponentKind::Service,
    if guest_memory_layout::PRIVATE_ETHERNET {
        ComponentKind::Process(ProcessGrants::SHARED_POOL)
    } else {
        ComponentKind::NicDriver
    },
    if guest_memory_layout::PRIVATE_ETHERNET {
        ComponentKind::Service
    } else if FORK_GROUP_ENABLED {
        ComponentKind::Process(ProcessGrants::FORK_GROUP)
    } else if SSH {
        ComponentKind::Process(ProcessGrants::stream_writer())
    } else if FILE_RECOVERY_TEST {
        ComponentKind::Process(ProcessGrants::single(crate::guest_memory_layout::AUXILIARY_ENDPOINT))
    } else {
        ComponentKind::Process(ProcessGrants::AUXILIARY_RESPONSE)
    },
    ComponentKind::Process(ProcessGrants::APPLICATION),
];
const ORIGINAL_VMS: usize = BASE_COMPONENTS.len();
const UPSTREAM_PROCESS: usize = ORIGINAL_VMS + guest_memory_layout::FORK_VM_COUNT;
const COMPANION_PROCESS: usize = UPSTREAM_PROCESS + 2;
const EXTRA_VMS: usize = 2 * guest_memory_layout::ADDITIONAL_PROCESSES;
const VM_COUNT: usize = UPSTREAM_PROCESS + EXTRA_VMS;
const COMPONENTS: [ComponentKind; VM_COUNT] = {
    let mut components = [ComponentKind::Process(ProcessGrants::APPLICATION); VM_COUNT];
    let mut i = 0;
    while i < VM_COUNT {
        components[i] = match i {
            _ if i >= UPSTREAM_PROCESS && (i - UPSTREAM_PROCESS) % 2 == 0 => ComponentKind::Process(ProcessGrants::from_image(
                guest_memory_layout::ImageGrant::from_layout(process_index(i), &guest_memory_layout::PROCESS_LAYOUTS).unwrap(),
            )),
            _ if i >= UPSTREAM_PROCESS => ComponentKind::Service,
            _ if i < ORIGINAL_VMS => BASE_COMPONENTS[i],
            _ => ComponentKind::Process(ProcessGrants::for_fork_vm(i - ORIGINAL_VMS)),
        };
        i += 1;
    }
    components
};
const IMAGES: [&[u8]; 5] = [
    if FILE_RECOVERY_TEST {
        include_bytes!(env!("LINUX_HTTPD"))
    } else {
        include_bytes!(concat!(env!("GUEST_DIR"), "/app.elf"))
    },
    include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")),
    include_bytes!(concat!(env!("GUEST_DIR"), "/driver.elf")),
    if SSH {
        include_bytes!(env!("SHELL_ELF"))
    } else if FILE_RECOVERY_TEST || FORK_GROUP_ENABLED {
        include_bytes!(env!("LINUX_HTTPD"))
    } else {
        include_bytes!(concat!(env!("GUEST_DIR"), "/auxiliary.elf"))
    },
    include_bytes!(env!("LINUX_HTTPD")),
];
const LINUX_ID: usize = 4;
const FORK_VM_QUEUE_BASE: usize = LINUX_ID + guest_memory_layout::APPLICATION_THREADS;
const VCPUS: usize = FORK_VM_QUEUE_BASE
    + EXTRA_VMS
    + guest_memory_layout::FORK_VM_COUNT * guest_memory_layout::FORK_VM_VCPU_COUNT;
const PROFILE: bool =
    LAUNCH.syscall_exits;
const _: () = assert!(
    !PROFILE || LAUNCH.monitor_serial
);
static EXIT_PAGES: [syscall_exit_profile::ExitProfilePage; VCPUS * PROFILE as usize] =
    [const { syscall_exit_profile::ExitProfilePage::new() }; VCPUS * PROFILE as usize];

fn vm_index(id: usize) -> usize {
    if id >= FORK_VM_QUEUE_BASE {
        ORIGINAL_VMS + (id - FORK_VM_QUEUE_BASE) / guest_memory_layout::FORK_VM_VCPU_COUNT
    } else {
        id.min(LINUX_ID)
    }
}
static THREADS: MonitorLock<thread_group::ThreadGroup> = MonitorLock::new(thread_group::ThreadGroup::new());
static SHARED_POOL_IMAGE: ProcessImage = ProcessImage {
    files: peer_image::FILES,
    programs: peer_image::EXECUTABLES,
    executable: AtomicUsize::new(usize::MAX),
    exec_pid: AtomicU32::new(0),
    launch: Some((peer_image::LAUNCH_PACKET, peer_image::EXECUTABLE_PATH)),
    service: &[],
    threads: MonitorLock::new(thread_group::ThreadGroup::with_rpc_endpoints(
        0, guest_memory_layout::PEER_THREAD_CAPACITY, &guest_memory::PEER_ENDPOINTS,
    )),
};

fn process_image(layout: Option<usize>) -> &'static ProcessImage {
    match layout {
        Some(index) => &PROCESS_IMAGES[index],
        None => &SHARED_POOL_IMAGE,
    }
}

const HELPER_COUNT: usize = match guest_memory_layout::PROCESS_LAYOUTS.last() {
    Some(last) => last.helpers + last.threads - 1,
    None => 0,
};
static PROCESS_HELPERS: [MonitorLock<vmx::VirtualCpu>; HELPER_COUNT] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; HELPER_COUNT];
struct ProcessImage {
    files: guest_memory::ImageFiles,
    programs: &'static [&'static str],
    executable: AtomicUsize,
    exec_pid: AtomicU32,
    launch: Option<(&'static [u8], &'static [u8])>,
    service: &'static [u8],
    threads: MonitorLock<thread_group::ThreadGroup>,
}
impl ProcessImage {
    const fn new(
        index: usize,
        files: guest_memory::ImageFiles,
        programs: &'static [&'static str],
        launch: Option<(&'static [u8], &'static [u8])>,
        service: &'static [u8],
    ) -> Self {
        let threads = thread_group::ThreadGroup::with_rpc_endpoints(
            0,
            guest_memory_layout::PROCESS_LAYOUTS[index].contexts(),
            guest_memory::PROCESS_ENDPOINT_TABLES[index],
        );
        Self {
            files,
            programs,
            executable: AtomicUsize::new(usize::MAX),
            exec_pid: AtomicU32::new(0),
            launch,
            service,
            threads: MonitorLock::new(threads),
        }
    }
}
static PROCESS_IMAGES: [ProcessImage; guest_memory_layout::ADDITIONAL_PROCESSES] =
    include!(concat!(env!("GUEST_DIR"), "/process-images.rs"));
const fn process_index(vm: usize) -> usize {
    (vm - UPSTREAM_PROCESS) / 2
}
static AUXILIARY_THREADS: MonitorLock<thread_group::ThreadGroup> = MonitorLock::new(
    thread_group::ThreadGroup::with_endpoint(guest_memory_layout::AUXILIARY_ENDPOINT, 1),
);
static FORK_THREADS: MonitorLock<thread_group::ThreadGroup> = MonitorLock::new(
    thread_group::ThreadGroup::child_group(ComponentKind::Process(ProcessGrants::FORK_GROUP).application_endpoint_index().unwrap()),
);
static EXEC_GROUP_THREADS: MonitorLock<thread_group::ThreadGroup> =
    MonitorLock::new(thread_group::ThreadGroup::with_endpoint(
        guest_memory_layout::exec_thread_endpoint_index(0),
        guest_memory_layout::EXEC_THREADS,
    ));
struct ForkVmState {
    trace_sequence: AtomicU64,
    signal: AtomicU64,
    parent: ParentBinding,
    // Root VM plus one, inherited at fork rather than following a parent
    // slot that could have been released or recycled since the fork.
    tree: AtomicUsize,
    // A forked child must begin with the same ELF layout as its parent before
    // copying the mutable pages. Only a monitor-validated exec changes this tag.
    image: AtomicU32,
    executable: AtomicUsize,
    exec_pid: AtomicU32,
    threads: MonitorLock<thread_group::ThreadGroup>,
}
static FORK_VMS: [ForkVmState; guest_memory_layout::FORK_VM_COUNT] = [const { ForkVmState {
    trace_sequence: AtomicU64::new(0),
    signal: AtomicU64::new(0),
    parent: ParentBinding::new(),
    tree: AtomicUsize::new(0),
    image: AtomicU32::new(0),
    executable: AtomicUsize::new(usize::MAX),
    exec_pid: AtomicU32::new(0),
    threads: MonitorLock::new(thread_group::ThreadGroup::child_group(0)),
} }; guest_memory_layout::FORK_VM_COUNT];

static RAM: [GuestRam; VM_COUNT] = {
    let mut guests = [const { GuestRam::new() }; VM_COUNT];
    if guest_memory_layout::PRIVATE_ETHERNET {
        guests[2] = GuestRam::with_rpc_endpoints(peer_image::FILES, &guest_memory::PEER_ENDPOINTS);
        guests[3] = GuestRam::with_rpc_endpoints(&[], &guest_memory::PEER_ENDPOINTS);
    }
    if guest_memory_layout::LAUNCH.has_fork_pool() {
        let mut vm = ORIGINAL_VMS;
        while vm < UPSTREAM_PROCESS {
            let fork_vm = vm - ORIGINAL_VMS;
            guests[vm] = match guest_memory_layout::fork_vm_bank(fork_vm) {
                None if is_application_fork_vm(fork_vm) => GuestRam::new(),
                Some(process_index) => GuestRam::with_rpc_endpoints(
                    PROCESS_IMAGES[process_index].files,
                    guest_memory::PROCESS_ENDPOINT_TABLES[process_index],
                ),
                None => GuestRam::with_rpc_endpoints(peer_image::FILES, &guest_memory::PEER_ENDPOINTS),
            };
            vm += 1;
        }
    }
    let mut index = 0;
    while index < PROCESS_IMAGES.len() {
        let vm = UPSTREAM_PROCESS + 2 * index;
        let endpoints = guest_memory::PROCESS_ENDPOINT_TABLES[index];
        guests[vm] = GuestRam::with_rpc_endpoints(PROCESS_IMAGES[index].files, endpoints);
        guests[vm + 1] = GuestRam::with_rpc_endpoints(&[], endpoints);
        index += 1;
    }
    guests
};
pub(crate) fn reserve_guest_memory(
    mut allocate: impl FnMut(usize) -> Option<&'static mut [AtomicU8]>,
) -> Option<()> {
    guest_memory::reserve_fork_vm_banks(&mut allocate)?;
    for (role, ram) in COMPONENTS.iter().zip(&RAM) {
        if *role != ComponentKind::Service {
            continue;
        }
        ram.reserve_service_memory(&mut allocate)?;
    }
    Some(())
}
const BELL_BANKS: usize = (VCPUS + 1).div_ceil(run_queue::DOORBELLS_PER_WORD);
static BELLS: VcpuDoorbells<BELL_BANKS> = VcpuDoorbells::new();
const CHECK_TABLES: bool =
    LAUNCH.check_guest_tables;
const _: () = assert!(!CHECK_TABLES || DIAGNOSTIC);
static EPTS: [MonitorLock<ExtendedPageTable>; VM_COUNT] = [const { MonitorLock::new(ExtendedPageTable::new()) }; VM_COUNT];
fn fork_vm_report(fork_vm: usize) -> usize {
    guest_memory_layout::TEST_REPORT
        + guest_memory_layout::REPORT_FORK_VMS
        + fork_vm * guest_memory_layout::FORK_VM_REPORT_SIZE
}
// Keep the target PID in the low 31 bits and recheck the request after a stop.
// An untagged PID means SIGKILL. A default SIGINT or SIGTERM becomes irreversible
// before draining IPC, even if a second vCPU was about to change its mask.
const SIGNAL_REQUEST: u64 = 1 << 32;
const SIGNAL_DRAIN: u64 = 1 << 33;
// Target PIDs are positive i32 values. The upper 30 bits carry
// the sender, bounded by allocate_process_id().
const INTERRUPT_REQUEST: u64 = 1 << 31;
const SENDER_SHIFT: u32 = 34;

fn drain_request(pid: u64, signal: FatalSignal) -> u64 {
    (pid & i32::MAX as u64) | SIGNAL_DRAIN | ((signal as u64) << SENDER_SHIFT)
}

// A helper can already hold a queue claim when its sibling starts teardown.
fn fork_vm_draining(role: ComponentKind) -> bool {
    role.fork_vm_index().is_some_and(|index| {
        let request = FORK_VMS[index].signal.load(Ordering::Acquire);
        request != 0 && request & SIGNAL_REQUEST == 0
    })
}

fn process_tree(vm: usize) -> usize {
    match COMPONENTS[vm] {
        ComponentKind::Process(ProcessGrants { fork_vm: Some(index), .. }) => FORK_VMS[index].tree.load(Ordering::Acquire),
        _ => vm + 1,
    }
}

fn fork_vm_parent_vm(index: usize) -> Option<usize> {
    FORK_VMS[index].parent.vm().map(|vm| vm.0).filter(|&vm| vm < COMPONENTS.len())
}

fn fork_vm_parent(index: usize) -> Option<ComponentKind> {
    fork_vm_parent_vm(index).map(|vm| COMPONENTS[vm])
}

fn fork_vm_generation(index: usize) -> Option<u32> {
    let endpoint_index = guest_memory_layout::fork_vm_endpoint_index(guest_memory_layout::local_fork_vm(index));
    let mail = RAM[ORIGINAL_VMS + index]
        .rpc_endpoints()
        .socket_endpoint(endpoint_index)?;
    Some(
        mail.socket_control()
            .fork_generation
            .load(Ordering::Acquire),
    )
}

// Close both partitions before releasing the translation stop or reporting the
// PID to its parent. An older exit waiting for that stop must be discarded.
fn stop_fork_vm_vcpus(fork_vm: usize) {
    let base = QUEUE_BASES[ORIGINAL_VMS + fork_vm];
    for admission in VCPU_SCHEDULES[base..base + guest_memory_layout::FORK_VM_VCPU_COUNT].iter().map(|vcpu| &vcpu.admission) {
        admission.set_context_ready(false);
    }
}

// Preserve terminations when Passenger reuses a short-lived helper's VM slot.
fn publish_fork_vm_termination(fork_vm: usize, status: thread_group::ProcessTermination) -> Option<()> {
    // Several process VMs can have the same role but distinct wait queues.
    let parent = thread_group(fork_vm_parent_vm(fork_vm)?);
    parent.wait(|group| {
        FORK_VMS[fork_vm].signal.store(0, Ordering::Release);
        let pid = RAM[ORIGINAL_VMS + fork_vm]
            .rpc_endpoints()
            .socket_endpoint(guest_memory_layout::fork_vm_endpoint_index(
                guest_memory_layout::local_fork_vm(fork_vm),
            ))?
            .socket_control()
            .fork_generation
            .swap(0, Ordering::AcqRel)
            & !guest_memory_layout::EXEC_GENERATION;
        if guest_memory_layout::LAUNCH.has_fork_pool() {
            RAM[ORIGINAL_VMS + fork_vm]
                .rpc_endpoints()
                .fork_vm_commands
                .get(guest_memory_layout::local_fork_vm(fork_vm))?
                .wait(|cmd| *cmd = guest_memory::CommandLine::new());
        }
        if group.fork_vm_pid_at(fork_vm) == Some(thread_group::ProcessId(pid as i32)) {
            group.fork_vm_terminated(fork_vm, status)?;
        }
        FORK_VMS[fork_vm].tree.store(0, Ordering::Release);
        FORK_VMS[fork_vm].parent.release();
        Some(())
    })
}

fn report_exit(role: ComponentKind, fault: bool, code: u32, rip: u64) {
    if !DIAGNOSTIC {
        return;
    }
    let source = match role {
        ComponentKind::Process(ProcessGrants::APPLICATION) => 0,
        ComponentKind::Process(ProcessGrants::EXEC_GROUP) => 1,
        ComponentKind::Process(ProcessGrants::FORK_GROUP) => 2,
        ComponentKind::Process(ProcessGrants { fork_vm: Some(fork_vm_index), .. }) => 3 + fork_vm_index,
        _ => return,
    };
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let offset = guest_memory_layout::TEST_REPORT
        + guest_memory_layout::REPORT_EXITS
        + (seq as usize % 8) * 16;
    let label =
        ((seq + 1) << 48) | ((source as u64) << 40) | (u64::from(fault) << 32) | u64::from(code);
    RAM[1].write(offset + 8, &rip.to_le_bytes());
    RAM[1].write(offset, &label.to_le_bytes());
}
fn check_tables(index: usize) {
    if CHECK_TABLES {
        EPTS[index].wait(|ept| ept.check_isolation(&RAM[index], COMPONENTS[index]));
        TABLE_CHECKS.fetch_add(1, Ordering::Relaxed);
    }
}
fn change_grant(vm: usize, index: usize, writable: Option<bool>) -> Option<()> {
    let _closed = VM_SCHEDULES.get(vm)?.translations
        .stop(start_application_processors::kick);
    EPTS.get(vm)?
        .wait(|ept| ept.set_grant(&RAM[vm], index, writable))?;
    check_tables(vm);
    Some(())
}
static TABLE_CHECKS: AtomicU64 = AtomicU64::new(0);
static PARKS: AtomicU64 = AtomicU64::new(0);
static REPLY_BELLS: AtomicU64 = AtomicU64::new(0);
static IDLE_RETURNS: AtomicU64 = AtomicU64::new(0);
static INVALIDATIONS: AtomicU64 = AtomicU64::new(0);

fn wake_finished_futex(group: &thread_group::ThreadGroup, id: usize) {
    if VCPU_SCHEDULES[id].futex.parked() && !group.futex_waiting(id - QUEUE_BASES[vm_index(id)]) {
        VCPU_SCHEDULES[id].futex.clear();
        BELLS.ring(id);
    }
}

fn thread_group(vm: usize) -> &'static MonitorLock<thread_group::ThreadGroup> {
    match COMPONENTS[vm] {
        ComponentKind::Process(ProcessGrants { image: Some(grant), .. }) => &process_image(grant.layout_index).threads,
        ComponentKind::Process(ProcessGrants { fork_vm: Some(index), .. }) => &FORK_VMS[index].threads,
        ComponentKind::Process(ProcessGrants::APPLICATION) => &THREADS,
        ComponentKind::Process(ProcessGrants::EXEC_GROUP) | ComponentKind::Process(ProcessGrants::RESERVED_EXEC) => &EXEC_GROUP_THREADS,
        ComponentKind::Process(ProcessGrants::FORK_GROUP) => &FORK_THREADS,
        _ => &AUXILIARY_THREADS,
    }
}

fn service_timers(ms: u64) {
    guest_memory::publish_clock(ms);
    if DIAGNOSTIC {
        for (i, count) in [
            &guest_memory::JIT_PUBLISH,
            &guest_memory::JIT_REOPEN,
            &TABLE_CHECKS,
        ]
        .into_iter()
        .enumerate()
        {
            RAM[1].write(
                guest_memory_layout::TEST_REPORT + guest_memory_layout::REPORT_JIT + 8 * i,
                &count.load(Ordering::Relaxed).to_le_bytes(),
            );
        }
        for (i, count) in [&PARKS, &REPLY_BELLS, &IDLE_RETURNS, &INVALIDATIONS]
            .into_iter()
            .enumerate()
        {
            RAM[1].write(
                guest_memory_layout::TEST_REPORT + guest_memory_layout::REPORT_SCHEDULER + 8 * i,
                &count.load(Ordering::Relaxed).to_le_bytes(),
            );
        }
    }
    for (ram, role) in RAM.iter().zip(COMPONENTS) {
        if role == ComponentKind::Service {
            ram.rpc_endpoints().advance_clocks(ms);
        }
        // DMA, stream cursors and TCP deadlines can advance without an RPC.
        // The tick below wakes idle cores after all poll waits are released.
        if let Some(wait) = ram.rpc_endpoints().poll_wait(role) {
            wait.expire();
        }
    }
    for (id, state) in VCPU_SCHEDULES.iter().map(|vcpu| &vcpu.futex).enumerate() {
        // A published reply must eventually run its client even when the
        // notification was missed. Never consume the reply on the timer core.
        if BELLS.is_sleeping(id) {
            let vm = vm_index(id);
            if COMPONENTS[vm].uses_linux_shim()
                && VCPU_SCHEDULES[id].reply.ready(|endpoint| {
                    RAM[vm]
                        .rpc_endpoints()
                        .socket_endpoint(endpoint)
                        .is_some_and(|m| m.unread())
                })
            {
                thread_group(vm).with(|group| {
                    if group.has_socket_reply(id - QUEUE_BASES[vm]) {
                        BELLS.wake_socket(id);
                    }
                });
            }
        }
        if !state.due(ms) {
            continue;
        }
        let group = thread_group(vm_index(id));
        group.with(|group| wake_finished_futex(group, id));
    }
    // Also release idle pool cores to reconsider affinity and queue transfers.
    BELLS.tick();
}

const CAPABILITY_COUNT: usize =
    guest_memory_layout::SOCKET_BELL_BASE as usize + guest_memory_layout::SOCKET_ENDPOINTS;
static CAPS: [MonitorLock<CapabilityTable<CAPABILITY_COUNT>>; VM_COUNT] = [const { MonitorLock::new(CapabilityTable::new()) }; VM_COUNT];

// A queue bank is a VM namespace. The current images retain their original
// external vCPU numbers for the guest ABI and hardware diagnostics.
const QUEUE_MASKS: [usize; VM_COUNT + 1] = {
    let mut queue_masks = [1; VM_COUNT + 1];
    let mut vm = ORIGINAL_VMS;
    while vm < VM_COUNT {
        queue_masks[vm] = (1 << guest_memory_layout::FORK_VM_VCPU_COUNT) - 1;
        vm += 1;
    }
    queue_masks[LINUX_ID] = (1 << guest_memory_layout::APPLICATION_THREADS) - 1;
    queue_masks
};
static RUN_QUEUE: run_queue::RunQueue<{ VM_COUNT + 1 }> = run_queue::RunQueue::new(QUEUE_MASKS);
const MANAGER_BANK: usize = VM_COUNT;
const MANAGER_VCPU: usize = VCPUS;
const QUEUE_BASES: [usize; VM_COUNT + 1] = {
    let mut bases = [0; VM_COUNT + 1];
    let mut i = 0;
    while i <= VM_COUNT {
        bases[i] = if i <= LINUX_ID {
            i
        } else {
            FORK_VM_QUEUE_BASE + (i - ORIGINAL_VMS) * guest_memory_layout::FORK_VM_VCPU_COUNT
        };
        i += 1;
    }
    bases
};
const POOL_SIZE: usize = guest_memory_layout::THREAD_POOL_LIMIT;
static APPLICATION_PTHREADS: [MonitorLock<vmx::VirtualCpu>; guest_memory_layout::APPLICATION_HELPERS] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; guest_memory_layout::APPLICATION_HELPERS];
static POOLED_PTHREADS: [MonitorLock<vmx::VirtualCpu>; POOL_SIZE] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; POOL_SIZE];
// The primary's subprocess can replace itself while holding its single vCPU.
static SUBPROCESS_EXEC_GENERATION: AtomicU32 = AtomicU32::new(0);
static SUBPROCESS_EXECUTABLE: AtomicUsize = AtomicUsize::new(usize::MAX);

fn publish_fork_vm_helpers(vm: usize, group: &thread_group::ThreadGroup) {
    if guest_memory_layout::FORK_VM_VCPU_COUNT == 2 {
        let partition = QUEUE_BASES[vm] + 1;
        let ready = run_queue::partition_threads(
            group.live_mask(),
            guest_memory_layout::MAX_THREAD_CONTEXTS,
            1,
            2,
        ) != 0;
        VCPU_SCHEDULES[partition].admission.set_context_ready(ready);
        if ready {
            BELLS.ring(partition);
        }
    }
}

fn publish_thread_contexts(group: &thread_group::ThreadGroup) {
    let live = group.live_mask();
    for (thread_index, admission) in VCPU_SCHEDULES[LINUX_ID..FORK_VM_QUEUE_BASE].iter().map(|vcpu| &vcpu.admission).enumerate() {
        admission.set_context_ready(live & (1 << thread_index) != 0);
    }
    BELLS.tick();
}

fn cpu_storage(id: usize) -> Option<&'static MonitorLock<vmx::VirtualCpu>> {
    CPUS.get(VCPU_SCHEDULES.get(id)?.vmcs_index.load(Ordering::Acquire))
}
static CPUS: [MonitorLock<vmx::VirtualCpu>; VCPUS] = [const { MonitorLock::new(vmx::VirtualCpu::new()) }; VCPUS];
// Bit N permits execution on logical monitor core N. The NIC is served
// by a core-local MMIO handle on the boot core.
fn affinity(id: usize) -> usize {
    VM_SCHEDULES[vm_index(id)].placement.load(Ordering::Acquire) as usize
}
// Each helper runs under its process's queue claim and detaches before
// that claim can move to another physical core.
static EXEC_PTHREADS: [MonitorLock<vmx::VirtualCpu>; guest_memory_layout::EXEC_THREADS - 1] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; guest_memory_layout::EXEC_THREADS - 1];
const DEDICATED_PEER_HELPERS: usize = if guest_memory_layout::LAUNCH.has_fork_pool() {
    0
} else {
    guest_memory_layout::PEER_THREAD_CAPACITY.saturating_sub(1)
};
static PEER_PTHREADS: [MonitorLock<vmx::VirtualCpu>; DEDICATED_PEER_HELPERS] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; DEDICATED_PEER_HELPERS];
fn deliver_fork_signal(cpu: &mut vmx::VirtualCpu, id: usize, partition: usize) -> Option<bool> {
    if let Some(index) = COMPONENTS[vm_index(id)].fork_vm_index() {
        let request = FORK_VMS[index].signal.load(Ordering::Acquire);
        'signal: {
            if request == 0 {
                break 'signal;
            }
            if partition != 0 {
                if request & SIGNAL_REQUEST != 0 {
                    break 'signal;
                }
                return Some(true);
            }
            let _stop = VM_SCHEDULES[vm_index(id)].translations.stop(start_application_processors::kick);
            // The prior occupant may have exited while we waited for its peers.
            if !VCPU_SCHEDULES[id].admission.runnable()
                || FORK_VMS[index].signal.load(Ordering::Acquire) != request
            {
                return Some(true);
            }
            let requested = if request & INTERRUPT_REQUEST != 0 {
                FatalSignal::Interrupt
            } else {
                FatalSignal::Terminated
            };
            let fatal = if request & SIGNAL_DRAIN != 0 {
                FatalSignal::from_drain_code(request >> SENDER_SHIFT)?
            } else if request & SIGNAL_REQUEST == 0 {
                FatalSignal::Killed
            } else {
                let sender = (request >> SENDER_SHIFT) as u32;
                match FORK_VMS[index].threads.wait(|group| {
                    group.request_signal(&RAM[vm_index(id)], requested, sender)
                }) {
                    TermAction::Deferred => break 'signal,
                    TermAction::Consumed => {
                        // A concurrently posted SIGKILL must survive this acknowledgement.
                        let _ = FORK_VMS[index].signal.compare_exchange(
                            request,
                            0,
                            Ordering::Relaxed,
                            Ordering::Relaxed,
                        );
                        break 'signal;
                    }
                    TermAction::Terminate => {
                        let drain = drain_request(request, requested);
                        if FORK_VMS[index].signal
                            .compare_exchange(
                                request,
                                drain,
                                Ordering::Relaxed,
                                Ordering::Relaxed,
                            )
                            .is_err()
                        {
                            return Some(true);
                        }
                        requested
                    }
                }
            };
            let drained = FORK_VMS[index].threads.wait(|group| {
                group.try_retire_signalled_group(RAM[vm_index(id)].rpc_endpoints())
            });
            if drained {
                cpu.spin_reply = None;
                RAM[vm_index(id)].release_shared();
                stop_fork_vm_vcpus(index);
                drop(_stop);
                publish_fork_vm_termination(
                    index,
                    thread_group::ProcessTermination::Signal(fatal),
                )?;
            }
            return Some(true);
        }
    }
    Some(false)
}

fn run_partition(hw: &vmx::VmxHardware, cpu: &mut vmx::VirtualCpu, id: usize, partition: usize, device: Option<&mut I350Device>, previous: &mut Option<usize>, core: usize, ept_seen: &mut [guest_memory::EptGeneration]) -> Option<()> {
    let helpers = if let Some(grant) = COMPONENTS[vm_index(id)].image_grant() {
        Some((thread_group(vm_index(id)), grant.threads))
    } else if id == 0 && guest_memory_layout::EXEC_THREADS > 1 {
        Some((&EXEC_GROUP_THREADS, guest_memory_layout::EXEC_THREADS))
    } else if id == 3
        && guest_memory_layout::CORE_THREADS > 1
        && FORK_GROUP.has_exec_parent()
    {
        Some((&FORK_THREADS, guest_memory_layout::CORE_THREADS))
    } else if let Some(index) = COMPONENTS[vm_index(id)].fork_vm_index() {
        Some((
            &FORK_VMS[index].threads,
            guest_memory_layout::MAX_THREAD_CONTEXTS,
        ))
    } else {
        None
    };
    let helper = helpers.and_then(|(threads, limit)| {
        threads.wait(|group| {
            let partitions = if COMPONENTS[vm_index(id)].fork_vm_index().is_some() {
                guest_memory_layout::FORK_VM_VCPU_COUNT
            } else {
                1
            };
            let live = run_queue::partition_threads(group.live_mask(), limit, partition, partitions);
            // The queue claim owns the cursor until yield, even after migration.
            let turn = &VCPU_SCHEDULES[id].cursor;
            let mut cursor = turn.load(Ordering::Relaxed);
            let next =
                run_queue::next_runnable(live, &mut cursor, |s| group.helper_blocked(s));
            turn.store(cursor, Ordering::Relaxed);
            let thread_index = next?;
            if thread_index == 0 {
                return None;
            }
            let memory_bank_index = match COMPONENTS[vm_index(id)] {
                ComponentKind::Process(ProcessGrants { image: Some(grant), .. }) => grant.layout_index,
                ComponentKind::Process(ProcessGrants { fork_vm: Some(fork_vm), .. }) => guest_memory_layout::fork_vm_bank(fork_vm),
                _ => None,
            };
            if let Some(memory_bank_index) = memory_bank_index {
                let layout = guest_memory_layout::PROCESS_LAYOUTS[memory_bank_index];
                let helpers = PROCESS_HELPERS
                    .get(layout.helpers..layout.helpers + layout.threads - 1)?;
                if layout.fork_vms != 0 {
                    let (index, tid) = group.pooled_helper(thread_index)?;
                    Some((thread_index, helpers.get(index)?, Some(tid), threads))
                } else {
                    Some((thread_index, helpers.get(thread_index - 1)?, None, threads))
                }
            } else if COMPONENTS[vm_index(id)].fork_vm_index().is_some_and(is_application_fork_vm) {
                let (index, tid) = group.pooled_helper(thread_index)?;
                Some((thread_index, APPLICATION_PTHREADS.get(index)?, Some(tid), threads))
            } else if COMPONENTS[vm_index(id)] == ComponentKind::Process(ProcessGrants::SHARED_POOL) && !guest_memory_layout::LAUNCH.has_fork_pool() {
                Some((thread_index, PEER_PTHREADS.get(thread_index - 1)?, None, threads))
            } else if POOL_SIZE != 0 {
                let (index, tid) = group.pooled_helper(thread_index)?;
                Some((thread_index, &POOLED_PTHREADS[index], Some(tid), threads))
            } else {
                (group.live_mask() & (1 << thread_index) != 0).then_some((
                    thread_index,
                    &EXEC_PTHREADS[thread_index - 1],
                    None,
                    threads,
                ))
            }
        })
    });
    if let Some((thread_index, context, tid, group)) = helper {
        let vm = vm_index(id);
        context.wait(|thread| {
            // A different VM may already own this backing VMCS by the
            // time our queue claim gets its lock. Preserve its state.
            if let Some(tid) = tid {
                if !group.wait(|g| g.pooled_helper(thread_index).is_some_and(|(_, id)| id == tid)) {
                    return Some(());
                }
            }
            if !thread.alive || tid.is_some_and(|tid| thread.generation != tid) {
                let pointer = EPTS[vm].wait(|table| table.pointer());
                thread.init(
                    hw,
                    pointer,
                    Some(thread_index),
                    vmx::VmEntry::User(RAM[vm].start(COMPONENTS[vm])),
                    VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed),
                )?;
                thread.generation = 0;
            }
            thread.set_quantum(VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed));
            let result = step(
                hw,
                thread,
                id,
                (thread_index, tid),
                device,
                previous,
                core,
                &mut ept_seen[vm],
            );
            thread.detach()?;
            if !thread.alive {
                cpu.alive = false;
            }
            result
        })
    } else if partition != 0 && COMPONENTS[vm_index(id)].fork_vm_index().is_some() {
        Some(())
    } else {
        step(
            hw,
            cpu,
            id,
            (partition, None),
            device,
            previous,
            core,
            &mut ept_seen[vm_index(id)],
        )
    }
}

fn apply_exec_generation(hw: &vmx::VmxHardware, cpu: &mut vmx::VirtualCpu, id: usize, result: Option<()>, partition: usize) -> Option<()> {
    if result.is_some() {
        let vm = vm_index(id);
        let pid = match COMPONENTS[vm] {
            ComponentKind::Process(ProcessGrants::EXEC_GROUP) => SUBPROCESS_EXEC_GENERATION.swap(0, Ordering::AcqRel),
            ComponentKind::Process(ProcessGrants::FORK_GROUP) => FORK_GROUP_EXEC_PID.swap(0, Ordering::AcqRel),
            ComponentKind::Process(ProcessGrants { image: Some(grant), .. }) if partition == 0 => process_image(grant.layout_index)
                .exec_pid
                .swap(0, Ordering::AcqRel),
            ComponentKind::Process(ProcessGrants { fork_vm: Some(index), .. }) if partition == 0 => {
                FORK_VMS[index].exec_pid.swap(0, Ordering::AcqRel)
            }
            _ => 0,
        };
        if pid != 0 {
            if COMPONENTS[vm] == ComponentKind::Process(ProcessGrants::FORK_GROUP) {
                VCPU_SCHEDULES[id].cursor.store(0, Ordering::Relaxed);
            }
            let pointer = EPTS[vm].wait(|table| table.pointer());
            cpu.init(
                hw,
                pointer,
                Some(0),
                vmx::VmEntry::Supervisor((
                    guest_memory::SHIM_ENTRY as u64,
                    guest_memory::SHIM_STACK_TOP as u64,
                )),
                VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed),
            )?;
            cpu.regs.gpr[5] = RAM[vm].shim_context(0) as u64;
            cpu.generation = pid;
        }
    }
    Some(())
}

fn finish_exec_group(hw: &vmx::VmxHardware, cpu: &mut vmx::VirtualCpu, id: usize, result: Option<()>) -> Option<()> {
    if COMPONENTS[vm_index(id)] == ComponentKind::Process(ProcessGrants::EXEC_GROUP) && (!cpu.alive || result.is_none()) {
        // The worker may already be reading the pipes or waiting for this PID.
        let status = VM_SCHEDULES[0].exit_code.load(Ordering::Acquire);
        let clean_exit = result.is_some() && !cpu.alive && status <= u8::MAX.into();
        if guest_memory_layout::EXEC_THREADS > 1 {
            for helper in &EXEC_PTHREADS {
                helper.wait(|thread| thread.alive = false);
            }
            VCPU_SCHEDULES[id].cursor.store(0, Ordering::Relaxed);
        }
        if clean_exit {
            // This role has one vCPU. Its queue claim stays held while its
            // process RAM and VMCS are restored. The worker cannot submit
            // a new exec until it observes the exec slot released below.
            let _stopped = VM_SCHEDULES[id].translations.stop(start_application_processors::kick);
            let (_, pointer) =
                initialize_image(id, guest_memory::launch_packet_limits::EXEC, true)?;
            let quantum = VM_SCHEDULES[id].quantum.load(Ordering::Relaxed);
            cpu.init(
                hw,
                pointer,
                Some(0),
                vmx::VmEntry::Supervisor((
                    guest_memory::SHIM_ENTRY as u64,
                    guest_memory::SHIM_STACK_TOP as u64,
                )),
                quantum,
            )?;
            cpu.regs.gpr[5] = RAM[id].shim_context(0) as u64;
            cpu.generation = 1;
            SUBPROCESS_EXECUTABLE.store(usize::MAX, Ordering::Relaxed);
            let endpoint = ComponentKind::Process(ProcessGrants::EXEC_GROUP).application_endpoint_index()?;
            EXEC_GROUP_THREADS.wait(|g| {
                *g = thread_group::ThreadGroup::with_rpc_endpoints(
                    endpoint,
                    guest_memory_layout::EXEC_THREADS,
                    RAM[vm_index(id)].rpc_endpoints(),
                );
                g.syscall().select_file_table(endpoint)
            })?;
            VM_SCHEDULES[id].exit_code.store(u32::MAX, Ordering::Relaxed);
        }
        let owner = EXEC_LEASE.state();
        let child_status = if status == u32::MAX {
            128
        } else {
            status as u8
        };
        if owner == ForkState::ExecutingChild {
            cpu_storage(3)?.wait(|_| {
                FORK_THREADS.wait(|fork_vm| fork_vm.retire_group());
                FORK_GROUP.retire();
                RAM[3]
                    .rpc_endpoints()
                    .socket_endpoint(3)?
                    .socket_control()
                    .vfork_generation
                    .store(0, Ordering::Release);
                RAM[LINUX_ID]
                    .rpc_endpoints()
                    .socket_endpoint(0)?
                    .socket_control()
                    .fork_generation
                    .store(0, Ordering::Release);
                Some(())
            })?;
            THREADS.wait(|parent| parent.child_exited(child_status));
        } else if owner != ForkState::ExecutingManagedProcess {
            let parent = match owner {
                ForkState::Vforking(LINUX_ID) => &THREADS,
                ForkState::Vforking(3) => &FORK_THREADS,
                _ => return None,
            };
            parent.wait(|g| g.finish_exec(child_status))?;
        }
        EXEC_LEASE.finish(clean_exit);
        if owner == ForkState::ExecutingManagedProcess {
            if guest_memory_layout::LAUNCH.container {
                let endpoint = guest_memory_layout::exec_thread_endpoint_index(0);
                RAM[0]
                    .rpc_endpoints()
                    .socket_endpoint(endpoint)?
                    .socket_control()
                    .exited_generation
                    .fetch_add(1, Ordering::Release);
            }
            MANAGER_EXEC_STATUS.store(
                if clean_exit { status } else { EXEC_FAULTED },
                Ordering::Release,
            );
            serial_progress_log::record(
                b"health",
                0,
                MANAGER_EXEC_STATUS.load(Ordering::Relaxed),
            );
            BELLS.ring(MANAGER_VCPU);
        }
    }
    Some(())
}

fn restart_application(hw: &vmx::VmxHardware, cpu: &mut vmx::VirtualCpu, id: usize, result: Option<()>) -> Option<()> {
    if id == LINUX_ID
        && result.is_some()
        && !cpu.alive
        && RESTART_REQUESTED.swap(false, Ordering::AcqRel)
    {
        let _stopped = VM_SCHEDULES[LINUX_ID].translations.stop(start_application_processors::kick);
        let pid = THREADS.wait(|group| group.relaunch())?;
        let (_, pointer) =
            initialize_image(id, guest_memory::launch_packet_limits::MAIN, true)?;
        RAM[id]
            .write(
                guest_memory::BOOT_INFO
                    + core::mem::offset_of!(
                        guest_memory::launch_packet_limits::LaunchPacket,
                        exec_pid
                    ),
                &u64::from(pid).to_le_bytes(),
            )
            .then_some(())?;
        let endpoints = RAM[id].rpc_endpoints();
        for table in 0..guest_memory_layout::BASE_THREAD_CAPACITY {
            let packages = endpoints.packages().table(table)?;
            packages.close_all();
            let request = endpoints.socket_endpoint(table)?.socket_control();
            request.fork_generation.store(0, Ordering::Relaxed);
            request.vfork_generation.store(0, Ordering::Relaxed);
        }
        endpoints
            .socket_endpoint(0)?
            .socket_control()
            .service_generation
            .store(pid, Ordering::Release);
        cpu.init(
            hw,
            pointer,
            Some(0),
            vmx::VmEntry::Supervisor((
                guest_memory::SHIM_ENTRY as u64,
                guest_memory::SHIM_STACK_TOP as u64,
            )),
            VM_SCHEDULES[id].quantum.load(Ordering::Relaxed),
        )?;
        cpu.regs.gpr[5] = RAM[id].shim_context(0) as u64;
        cpu.generation = pid;
        VM_SCHEDULES[id].exit_code.store(u32::MAX, Ordering::Relaxed);
        THREADS.wait(|group| publish_thread_contexts(group));
    }
    Some(())
}

const NAMESPACE_BASE: usize = 6;
const MEMORY_BASE: usize = DEVICE_HANDLE + 1;
const _: () =
    assert!(MEMORY_BASE + guest_memory::MEMORY_BANKS <= guest_memory_layout::FORK_VM_SCHEDULE);
const PEER_ENDPOINTS: usize = guest_memory_layout::PEER_ENDPOINTS;
const MANAGER_HANDLES: usize =
    guest_memory_layout::REPLY_END + guest_memory_layout::COMPANION_SERVICE as usize;
const _: () = assert!(MANAGER_HANDLES <= 1 << 24);
// An assigned process VM keeps its owner across fork, exec and VM-slot reuse.
static CONTAINER_OWNER: [ContainerMembership; VM_COUNT] = [const { ContainerMembership::empty() }; VM_COUNT];
fn same_container(source: usize, destination: usize) -> bool {
    let owner = CONTAINER_OWNER[source].owner();
    owner.is_some() && owner == CONTAINER_OWNER[destination].owner()
}

fn initialize_image(i: usize, argument: u64, reload: bool) -> Option<(usize, u64)> {
    let role = COMPONENTS[i];
    let kind = match role {
        ComponentKind::Process(ProcessGrants::EXEC_GROUP) => 2,
        ComponentKind::Process(ProcessGrants::FORK_GROUP) if FORK_GROUP.uses_exec_image() => 2,
        ComponentKind::Process(ProcessGrants { fork_vm: Some(fork_vm), .. }) => match fork_vm_parent(fork_vm) {
            Some(ComponentKind::Process(ProcessGrants::FORK_GROUP) | ComponentKind::Process(ProcessGrants::EXEC_GROUP)) => 2,
            Some(ComponentKind::Process(ProcessGrants { fork_vm: Some(parent), .. })) => FORK_VMS[parent].image.load(Ordering::Relaxed).max(1),
            _ => 1,
        },
        _ => 1,
    };
    let launch = match role {
        ComponentKind::Process(ProcessGrants { image: Some(grant), .. }) => process_image(grant.layout_index).launch,
        _ => None,
    };
    let image = if let Some((_, path)) = launch {
        if argument != guest_memory::launch_packet_limits::EXEC {
            return None;
        }
        RAM[i]
            .image_files()
            .iter()
            .find(|(name, _)| name.as_bytes() == path)?
            .1
    } else if i >= UPSTREAM_PROCESS && role == ComponentKind::Service {
        PROCESS_IMAGES.get(process_index(i))?.service
    } else if role.image_grant().is_some() {
        if argument != guest_memory::launch_packet_limits::MAIN {
            return None;
        }
        IMAGES[LINUX_ID]
    } else if role.fork_vm_index().is_some_and(is_application_fork_vm) {
        let fork_vm = i.checked_sub(ORIGINAL_VMS)?;
        let inherited = match fork_vm_parent(fork_vm) {
            Some(ComponentKind::Process(ProcessGrants { fork_vm: Some(parent), .. })) => FORK_VMS[parent].executable.load(Ordering::Relaxed),
            Some(ComponentKind::Process(ProcessGrants::EXEC_GROUP)) => SUBPROCESS_EXECUTABLE.load(Ordering::Relaxed),
            Some(ComponentKind::Process(ProcessGrants::APPLICATION)) | None => usize::MAX,
            _ => return None,
        };
        FORK_VMS[fork_vm].executable.store(inherited, Ordering::Relaxed);
        if let Some(path) = guest_memory::workload::EXECUTABLES.get(inherited) {
            RAM[i]
                .image_files()
                .iter()
                .find(|(name, _)| name == path)?
                .1
        } else if kind == 2 {
            RAM[i]
                .image_files()
                .iter()
                .find(|(name, _)| *name == guest_memory::workload::EXEC_PROGRAM_PATH)?
                .1
        } else {
            IMAGES[LINUX_ID]
        }
    } else if guest_memory_layout::LAUNCH.has_fork_pool() && role.fork_vm_index().is_some() {
        let fork_vm = i.checked_sub(ORIGINAL_VMS)?;
        let image = process_image(guest_memory_layout::fork_vm_bank(fork_vm));
        let (programs, initial, leader) = (image.programs, image.launch?.1, &image.executable);
        let inherited = match fork_vm_parent(fork_vm) {
            Some(ComponentKind::Process(ProcessGrants { fork_vm: Some(parent), .. })) => FORK_VMS[parent].executable.load(Ordering::Relaxed),
            Some(ComponentKind::Process(ProcessGrants { image: Some(_), .. })) | None => leader.load(Ordering::Relaxed),
            _ => return None,
        };
        FORK_VMS[fork_vm].executable.store(inherited, Ordering::Relaxed);
        let path = programs
            .get(inherited)
            .map(|s| s.as_bytes())
            .unwrap_or(initial);
        RAM[i]
            .image_files()
            .iter()
            .find(|(name, _)| name.as_bytes() == path)?
            .1
    } else if kind == 1 {
        IMAGES[i.min(LINUX_ID)]
    } else {
        let path = guest_memory::workload::FORK_PROGRAMS.iter().find(|(_, tag)| *tag == kind)?.0;
        RAM[i]
            .image_files()
            .iter()
            .find(|(name, _)| *name == path)?
            .1
    };
    if let Some(fork_vm) = role.fork_vm_index() {
        FORK_VMS[fork_vm].image.store(kind, Ordering::Relaxed);
    }
    let loaded = initialize_elf(i, argument, reload, image)?;
    if let Some((packet, path)) = launch {
        static LAUNCH: MonitorLock<exec_arguments::ExecArguments> =
            MonitorLock::new(exec_arguments::ExecArguments::new());
        LAUNCH
            .wait(|args| {
                args.capture_image_launch(packet, path)?;
                args.install(&RAM[i], 1)
            })
            .ok()?;
    }
    Some(loaded)
}

fn initialize_elf(i: usize, argument: u64, reload: bool, image: &[u8]) -> Option<(usize, u64)> {
    let role = COMPONENTS[i];
    let initialize = |ept: &mut ExtendedPageTable| {
        let size = if reload {
            ept.reload_process(&RAM[i], role, image)?
        } else {
            ept.init(&RAM[i], role, image)?
        };
        Some((size, ept.pointer()))
    };
    let (size, pointer) = EPTS[i].wait(initialize)?;
    check_tables(i);
    if role.uses_linux_shim() {
        RAM[i]
            .write(
                guest_memory::BOOT_INFO
                    + core::mem::offset_of!(guest_memory::launch_packet_limits::LaunchPacket, variant),
                &argument.to_le_bytes(),
            )
            .then_some(())?;
        for word in 0..2 {
            RAM[i]
                .write(
                    guest_memory::BOOT_INFO
                        + core::mem::offset_of!(guest_memory::launch_packet_limits::LaunchPacket, entropy)
                        + 8 * word,
                    &cpu_tables_and_registers::random_word()?.to_ne_bytes(),
                )
                .then_some(())?;
        }
    }
    Some((size, pointer))
}

fn init_vcpu(hw: &vmx::VmxHardware, i: usize, id: usize, pointer: u64, quantum: u32) -> Option<()> {
    let role = COMPONENTS[i];
    cpu_storage(id)?.with(|cpu| {
        cpu.init(
            hw,
            pointer,
            role.uses_linux_shim().then_some(id - QUEUE_BASES[i]),
            if role.uses_linux_shim()
                && !matches!(role, ComponentKind::Process(ProcessGrants::FORK_GROUP) | ComponentKind::Process(ProcessGrants { fork_vm: Some(_), .. }))
                && id == QUEUE_BASES[i]
            {
                vmx::VmEntry::Supervisor((
                    guest_memory::SHIM_ENTRY as u64,
                    guest_memory::SHIM_STACK_TOP as u64,
                ))
            } else {
                vmx::VmEntry::User(RAM[i].start(role))
            },
            quantum,
        )?;
        if let Some(endpoint_base) = role
            .application_endpoint_index()
            .filter(|_| role.fork_vm_index().is_none() || id == QUEUE_BASES[i])
        {
            let endpoint = RAM[i]
                .rpc_endpoints()
                .socket_endpoint(endpoint_base + (id - QUEUE_BASES[i]))?;
            let table = if let Some(n) = role.fork_vm_index() {
                guest_memory_layout::fork_vm_table(guest_memory_layout::local_fork_vm(n))
            } else {
                endpoint_base
            };
            endpoint
                .socket_control()
                .file_table
                .store(table as u8, Ordering::Release);
        }
        if role.uses_linux_shim()
            && !matches!(role, ComponentKind::Process(ProcessGrants::FORK_GROUP) | ComponentKind::Process(ProcessGrants { fork_vm: Some(_), .. }))
            && id == QUEUE_BASES[i]
        {
            cpu.regs.gpr[5] = RAM[i].shim_context(0) as u64;
        }
        cpu.generation = if role.image_grant().is_some()
            || id == LINUX_ID
            || role.uses_linux_shim()
                && !matches!(role, ComponentKind::Process(ProcessGrants::FORK_GROUP) | ComponentKind::Process(ProcessGrants { fork_vm: Some(_), .. }))
                && id < LINUX_ID
        {
            1
        } else {
            0
        };
        if affinity(id) != 1 {
            cpu.detach()?;
        }
        Some(())
    })?
}
// Only the boot core receives the BAR. Keep the DMA tables permanently pinned,
// including after a partially completed VT-d activation.
static NIC_DOMAIN: MonitorLock<vtd_iommu::DmaDomain> = MonitorLock::new(vtd_iommu::DmaDomain::new());
#[derive(Default)]
struct NicAssignment {
    bar: Option<mmio::MmioWindow>,
    device: Option<I350Device>,
}
impl NicAssignment {
    fn prepare(&mut self, ram: &GuestRam, dma_size: usize) -> Option<()> {
        let bar = self.bar.take()?; // Hardware setup is one-shot even on failure.
        let pages = ram.dma_pages(guest_memory::DMA, dma_size)?;
        let remapper = pci_configuration::remapping_registers()?;
        // Descriptor rings, eight RX pages, then eight TX pages.
        let mut access = [vtd_iommu::DmaAccess::Read; 17];
        access[0] = vtd_iommu::DmaAccess::ReadWrite;
        let rx = if vtd_iommu::supports_write_only(&remapper)? {
            vtd_iommu::DmaAccess::Write
        } else {
            vtd_iommu::DmaAccess::ReadWrite
        };
        access[1..9].fill(rx);
        NIC_DOMAIN.wait(|domain| {
            domain.install(
                remapper,
                pci_configuration::nic_bdf(),
                guest_memory::DMA,
                pages,
                &access,
            )
        })?;
        pci_configuration::command(pci_configuration::DeviceAccess::MmioOnly);
        self.device = I350Device::open(bar);
        if self.device.is_none() {
            pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
        }
        self.device.as_ref().map(|_| ())
    }
}

static RUN_START: AtomicU64 = AtomicU64::new(0);
fn elapsed_ms() -> Option<u64> {
    let (s, n) = tsc_ticks::clock(1)?;
    Some(s * 1000 + n / 1_000_000)
}

const USER_PAGE_FAULT: u64 = 0x8000_0b0e;

enum ThreadEntry { Ready, Blocked, Mapping }

fn prepare_thread(cpu: &mut vmx::VirtualCpu, id: usize, thread_index: usize, expected_tid: Option<u32>, g: &mut thread_group::ThreadGroup) -> Option<ThreadEntry> {
    let role = COMPONENTS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    // A pooled VMCS belongs to the selected thread incarnation. The
    // slot may have been recycled while the scheduler took its lock.
    if expected_tid.is_some_and(|tid| g.pooled_helper(thread_index).map(|(_, id)| id) != Some(tid))
    {
        return Some(ThreadEntry::Blocked);
    }
    if thread_index != 0 && g.vfork_active() {
        return Some(ThreadEntry::Blocked);
    }
    if role == ComponentKind::Process(ProcessGrants::FORK_GROUP) && FORK_GROUP.take_first_entry() {
        cpu.generation = 0;
    }
    // Under the group lock only prepare can consume a pending timeout.
    // An earlier wake or signal already removed or replaced the wait.
    let timed = PROFILE && g.pending_futex_timeout(thread_index);
    let (generation, regs, select) = cpu.preparation();
    let ready = g.prepare_for_entry(thread_index, generation, ram, regs, select)?;
    if timed && !g.pending_futex_timeout(thread_index) {
        EXIT_PAGES[id].futex_timeout();
    }
    if ready {
        if let Some(rip) = g.syscall().script_retry() {
            vmx::resume_syscall(rip)?;
        }
    }
    if !ready && g.syscall().mapping_ready() {
        return Some(ThreadEntry::Mapping);
    }
    if !ready
        && (matches!(
            role,
            ComponentKind::Process(ProcessGrants { image: Some(_), .. }) | ComponentKind::Process(ProcessGrants { fork_vm: Some(_), .. })
        ) || role == ComponentKind::Process(ProcessGrants::EXEC_GROUP) && guest_memory_layout::EXEC_THREADS > 1
            || role == ComponentKind::Process(ProcessGrants::FORK_GROUP)
                && guest_memory_layout::CORE_THREADS > 1
                && FORK_GROUP.has_exec_parent())
    {
        // Several threads share this vCPU. Parking its queue claim
        // for one pending call would also park unrelated threads.
        if g.syscall().needs_clock() {
            ram.rpc_endpoints().set_clock(g.syscall().endpoint_index(), true);
        }
    } else if !ready {
        if let Some(endpoint) = g.syscall().waiting_endpoint_index() {
            if g.syscall().needs_clock() {
                ram.rpc_endpoints().set_clock(endpoint, true);
            }
            let rpc_endpoint = ram.rpc_endpoints().socket_endpoint(endpoint)?;
            VCPU_SCHEDULES[id].reply.publish(endpoint);
            BELLS.park_socket(id);
            if rpc_endpoint.arm_for_reply() {
                if DIAGNOSTIC {
                    PARKS.fetch_add(1, Ordering::Relaxed);
                }
            } else {
                BELLS.wake_socket(id);
            }
        } else if g.futex_waiting(thread_index) {
            VCPU_SCHEDULES[id].futex.publish(g.wait_deadline(thread_index));
            BELLS.wait(id);
        }
    } else {
        let endpoint = g.syscall().endpoint_index();
        let rpc_endpoint = ram.rpc_endpoints().socket_endpoint(endpoint)?;
        if rpc_endpoint.own.waiting_for_reply.load(Ordering::Relaxed) != 0 {
            rpc_endpoint.own.waiting_for_reply.store(0, Ordering::Relaxed);
        }
        ram.rpc_endpoints().set_clock(endpoint, false);
    }
    Some(if ready { ThreadEntry::Ready } else { ThreadEntry::Blocked })
}

fn record_vm_exit(id: usize, core: usize, reason: u64) -> Option<()> {
    let current_vm = vm_index(id);
    let role = COMPONENTS[vm_index(id)];
    const CONTROL_REGISTER_EXIT: u64 = 28;
    if PROFILE && reason == CONTROL_REGISTER_EXIT {
        EXIT_PAGES[id].control_register(vmx::read(vmcs_fields::EXIT_QUALIFICATION)?);
    }
    if LAUNCH.monitor_serial && role == ComponentKind::Process(ProcessGrants::SHARED_POOL) {
        static EXITS: AtomicU64 = AtomicU64::new(0);
        let sample = EXITS.fetch_add(1, Ordering::Relaxed) + 1;
        if sample <= 4 || sample.is_power_of_two() {
            serial_progress_log::record(b"vmexit", current_vm, reason as u32);
        }
    }
    if DIAGNOSTIC {
        // CPU lock covers this vCPU’s mask. Record an actual VM run, after exit.
        let addr = guest_memory_layout::TEST_REPORT + 160 + id * 4;
        let mut bytes = [0; 4];
        RAM[1].read(addr, &mut bytes);
        let seen = u32::from_le_bytes(bytes);
        if seen & (1 << core) == 0 {
            if id < FORK_VM_QUEUE_BASE {
                RAM[1].write(addr, &(seen | (1 << core)).to_le_bytes());
            }
        }
    }
    Some(())
}

fn handle_shim_exit(cpu: &mut vmx::VirtualCpu, id: usize, reason: u64, thread_index: usize, guest_ticks: Option<u64>) -> Option<bool> {
    let ram = &RAM[vm_index(id)];
    let threads = thread_group(vm_index(id));
    if PROFILE && reason == CPUID_EXIT {
        EXIT_PAGES[id].helper(cpu.regs.gpr[0]);
    }
    if reason == CPUID_EXIT
        && cpu.regs.gpr[0] == u64::from(shim_local_syscalls::CLOCK_SAMPLE)
    {
        let (seconds, nanos) = match cpu.regs.gpr[2] {
            3 => guest_ticks.and_then(|ticks| {
                let ms = ticks.checked_div(tsc_ticks::ticks_for_us(1000))?;
                Some((ms / 1000, ms % 1000 * 1_000_000))
            }),
            _ => None,
        }
        .unwrap_or((u64::MAX, 0));
        cpu.regs.gpr[1] = nanos;
        cpu.regs.gpr[0] = u64::from(seconds as u32);
        cpu.regs.gpr[3] = seconds >> 32;
        vmx::advance()?;
        return Some(true);
    }
    if reason == CPUID_EXIT {
        if let Some(op) = CopyOp::decode(cpu.regs.gpr[0]) {
            let (a, b, arg) = (
                cpu.regs.gpr[5] as usize,
                cpu.regs.gpr[4] as usize,
                cpu.regs.gpr[3],
            );
            let value = threads.wait(|_| match op {
                CopyOp::Output => ram.copy_shim_output(thread_index, a, b, arg as usize).then_some(0),
                CopyOp::ExchangeWord => shim_local_syscalls::exchange_user(
                    a,
                    b,
                    arg.to_le_bytes(),
                    |src, dst| ram.copy_in(src, dst).is_ok(),
                    |dst, src| ram.copy_out(dst, src),
                )
                .map(u64::from_le_bytes),
            });
            cpu.regs.gpr[0] = u64::from(value.is_none());
            cpu.regs.gpr[3] = value.unwrap_or(0);
            vmx::advance()?;
        return Some(true);
        }
    }
    if reason == 0 && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == USER_PAGE_FAULT
    {
        if let Some(fix) = shim_local_syscalls::copy_fixup(
            vmx::read(vmcs_fields::GUEST_RIP)? as usize,
            vmx::read(vmcs_fields::EXIT_QUALIFICATION)? as usize,
            cpu.regs.gpr[5] as usize,
            cpu.regs.gpr[4] as usize,
        ) {
            vmx::resume_syscall(fix as u64)?;
            return Some(true);
        }
    }
    if reason == TIMER_EXIT {
        return Some(true);
    }
    Some(false)
}

fn resolve_memory_fault(id: usize, page_fault: bool, ring3: bool, reason: u64) -> Option<bool> {
    let role = COMPONENTS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let threads = thread_group(vm_index(id));
    if page_fault {
        let addr = vmx::read(vmcs_fields::EXIT_QUALIFICATION)? as usize;
        let error = vmx::read(vmcs_fields::EXIT_INTERRUPTION_ERROR)? as u32;
        if threads.wait(|_| ram.sparse_page_fault(addr, error)) {
            check_tables(vm_index(id));
            return Some(true);
        }
    }
    if ring3 && role.uses_linux_shim() && reason == 48 && {
        let address = vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? as usize;
        let access = vmx::read(vmcs_fields::EXIT_QUALIFICATION)?;
        threads.wait(|_| {
            let handled = (access & 7 == 4 && ram.sparse_fetch(address))
                || match role {
                    ComponentKind::Process(ProcessGrants::APPLICATION) => ram.code_fault(address, access),
                    ComponentKind::Process(ProcessGrants { fork_vm: Some(_), .. }) => ram.seal_callback(address, access),
                    _ => false,
                };
            if handled {
                check_tables(vm_index(id));
            }
            handled
        })
    } {
        return Some(true);
    }
    Some(false)
}

fn step(
    hw: &vmx::VmxHardware,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    context: (usize, Option<u32>),
    device: Option<&mut I350Device>,
    previous: &mut Option<usize>,
    core: usize,
    ept_seen: &mut guest_memory::EptGeneration,
) -> Option<()> {
    let role = COMPONENTS[vm_index(id)];
    let (thread_index, expected_tid) = context;
    let ram = &RAM[vm_index(id)];
    let threads = thread_group(vm_index(id));
    let started = guest_memory_layout::EXEC_CHILD && EXEC_LEASE.started();
    if role == ComponentKind::Process(ProcessGrants::EXEC_GROUP) && !started {
        return Some(());
    }
    if role == ComponentKind::Process(ProcessGrants::FORK_GROUP)
        && EXEC_LEASE.state() == ForkState::ExecutingChild
        && !FORK_GROUP.has_exec_parent()
    {
        return Some(());
    }
    // Two containers may schedule distinct VMs with the same service role.
    let current_vm = vm_index(id);
    let changed_vm = *previous != Some(current_vm);
    // Spin at most once per submitted syscall. This queue claim owns the
    // vCPU, but holds neither the thread-group lock nor a translation permit.
    if let Some(endpoint) = cpu.spin_reply.take() {
        if affinity(1) & !(1 << core) != 0 {
            let rpc_endpoint = ram.rpc_endpoints().socket_endpoint(endpoint)?;
            let start = tsc_ticks::read();
            let budget = tsc_ticks::ticks_for_us(40);
            while !rpc_endpoint.unread() && tsc_ticks::read().wrapping_sub(start) < budget {
                core::hint::spin_loop();
            }
        }
    }
    let translations = &VM_SCHEDULES[vm_index(id)].translations;
    let Some(permit) = translations.enter(core) else {
        return Some(());
    };
    // A core can claim a turn just before the manager suspends this slot.
    // Recheck under the same gate that serializes suspension with guest entry.
    if !VCPU_SCHEDULES[id].admission.runnable() || fork_vm_draining(role) {
        return Some(());
    }
    if role.uses_linux_shim() {
        match threads.wait(|group| prepare_thread(cpu, id, thread_index, expected_tid, group))? {
            ThreadEntry::Ready => {}
            ThreadEntry::Blocked => return Some(()),
            ThreadEntry::Mapping => {
                drop(permit);
                let _stopped = translations.stop(start_application_processors::kick);
                threads.wait(|g| {
                    if g.select_live(thread_index, thread_group::ThreadId(cpu.generation)) {
                        g.syscall().finish_mapping(ram);
                    }
                });
                return Some(());
            }
        }
        if DIAGNOSTIC
            && role == ComponentKind::Process(ProcessGrants::APPLICATION)
            && id == LINUX_ID
            && RUN_START.load(Ordering::Relaxed) == 0
        {
            RUN_START.store(elapsed_ms()?.saturating_add(1), Ordering::Relaxed);
        }
    } else {
        cpu.select()?;
    }
    refresh_translations(ram, ept_seen)?;
    let guest_start = role.uses_linux_shim().then(tsc_ticks::read);
    let (reason, ring3) = cpu.run(hw, changed_vm)?;
    let elapsed = guest_start.map(|start| tsc_ticks::read().saturating_sub(start));
    let forwarded = role.uses_linux_shim()
        && !ring3
        && reason == CPUID_EXIT
        && vmx::read(vmcs_fields::GUEST_RIP)? == guest_memory::SHIM_ENTRY as u64 + 144;
    if forwarded {
        vmx::forward_syscall(cpu.regs.gpr[2], cpu.regs.gpr[10])?;
    }
    let ring3 = ring3 || forwarded;
    let syscall_route = forwarded.then(|| exit_route(cpu.regs.gpr[0], cpu.regs.gpr[4]));
    let guest_ticks = elapsed
        .and_then(|ticks| threads.wait(|group| group.charge_guest(thread_index, thread_group::ThreadId(cpu.generation), ticks)));
    *previous = Some(current_vm);
    record_vm_exit(id, core, reason)?;
    // Host interrupts and preemption may interrupt the initial guest IRET frame.
    let in_shim = !ring3 && role.uses_linux_shim() && {
        let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
        (guest_memory::SHIM_ENTRY..guest_memory::SHIM_ENTRY + guest_memory::PAGE).contains(&rip)
    };
    if in_shim && handle_shim_exit(cpu, id, reason, thread_index, guest_ticks)? {
        return Some(());
    }
    if CHECK_TABLES && ring3 && role.uses_linux_shim() {
        assert_eq!(
            vmx::read(vmcs_fields::GUEST_CR3)?,
            guest_memory::guest_page_tables::PROCESS_ROOT as u64
        );
    }
    drop(permit);
    let exit = GuestExit { id, thread_index, reason, ring3, in_shim, syscall_route, started };
    exit.dispatch(cpu, device)
}

fn refresh_translations(ram: &GuestRam, ept_seen: &mut guest_memory::EptGeneration) -> Option<()> {
    let current = ram.ept_generation();
    if current.needs_refresh(ept_seen) {
        vmx::invalidate_current_ept()?;
        if DIAGNOSTIC {
            INVALIDATIONS.fetch_add(1, Ordering::Relaxed);
        }
        *ept_seen = current;
    }
    Some(())
}

struct GuestExit {
    id: usize,
    thread_index: usize,
    reason: u64,
    ring3: bool,
    in_shim: bool,
    syscall_route: Option<SyscallRoute>,
    started: bool,
}

impl GuestExit {
    // The entry permit has been dropped before this method can stop peers.
    fn dispatch(self, cpu: &mut vmx::VirtualCpu, device: Option<&mut I350Device>) -> Option<()> {
        let Self { id, thread_index, reason, ring3, syscall_route, started, .. } = self;
        let role = COMPONENTS[vm_index(id)];
        let ram = &RAM[vm_index(id)];
        let threads = thread_group(vm_index(id));
        let translations = &VM_SCHEDULES[vm_index(id)].translations;
        let forwarded = syscall_route.is_some();
        // Fork VM exits can retire all threads or publish a replacement process.
        // Check the exiting incarnation after the rendezvous, before using its RAM.
        let concurrent_fork_vm =
            role.fork_vm_index().is_some() && guest_memory_layout::FORK_VM_VCPU_COUNT > 1;
        let stop_fork_vm = concurrent_fork_vm && (forwarded || reason == 0 || reason == 48);
        let stop_for_syscall = syscall_route.is_some_and(|r| r != SyscallRoute::Concurrent);
        // VMX reports the faulting linear address in EXIT_QUALIFICATION for #PF.
        let page_fault = role.uses_linux_shim()
            && ring3
            && reason == 0
            && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == USER_PAGE_FAULT;
        let mut peers = 0;
        let _exclusive = (role.uses_linux_shim()
            && (stop_fork_vm || stop_for_syscall || page_fault || reason == 48))
            .then(|| {
                translations.stop(|mask| {
                    peers = mask;
                    start_application_processors::kick(mask);
                })
            });
        if stop_fork_vm
            && (!VCPU_SCHEDULES[id].admission.runnable()
                || fork_vm_draining(role)
                || !threads.wait(|group| group.select_live(thread_index, thread_group::ThreadId(cpu.generation))))
        {
            return Some(());
        }
        record_peer_stop(peers);
        if forwarded && syscall_route != Some(SyscallRoute::Shim) {
            let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
            if threads.wait(|_| ram.is_syscall(rip)) {
                return handle_syscall_exit(cpu, id, thread_index, rip, started, _exclusive);
            }
        }
        if resolve_memory_fault(id, page_fault, ring3, reason)? {
            return Some(());
        }
        self.dispatch_instruction(cpu, device, _exclusive)
    }

    fn dispatch_instruction(self, cpu: &mut vmx::VirtualCpu, device: Option<&mut I350Device>,
        exclusive: Option<core_rendezvous::RendezvousPermit<'_>>) -> Option<()> {
        let Self { id, reason, ring3, in_shim, .. } = self;
        let role = COMPONENTS[vm_index(id)];
        let ram = &RAM[vm_index(id)];
        // A migrating vCPU must continue the same virtual clock.
        if ring3
            && matches!(
                role,
                ComponentKind::Process(ProcessGrants::APPLICATION)
                    | ComponentKind::Process(ProcessGrants { fork_vm: Some(_), .. })
                    | ComponentKind::Process(ProcessGrants::FORK_GROUP)
                    | ComponentKind::Process(ProcessGrants::EXEC_GROUP)
                    | ComponentKind::Process(ProcessGrants { image: Some(_), .. })
            )
            && reason == RDTSC_EXIT
            && !ram.image_files().is_empty()
        {
            return exit_dispatch::rdtsc(&mut cpu.regs, &VM_SCHEDULES[vm_index(id)].last_tsc);
        }
        if ring3 && reason == CPUID_EXIT && handle_cpuid_exit(cpu, id, device)? {
            return Some(());
        }
        if ring3
            && (reason == 12
                || (reason == 0 && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == 0x8000_0b0d))
            && park_waiter(id)?
        {
            return Some(());
        }
        if (ring3 || in_shim) && exit_dispatch::interrupt(reason)? {
            return Some(());
        }
        if ring3 && reason == PAUSE_EXIT {
            return vmx::advance();
        }
        if reason != TIMER_EXIT || !ring3 {
            return handle_unexpected_exit(cpu, id, reason, ring3, exclusive);
        }
        Some(())
    }
}

fn record_peer_stop(peers: usize) {
    if DIAGNOSTIC && peers != 0 {
        let addr = guest_memory_layout::TEST_REPORT + 192;
        let mut bytes = [0; 4];
        RAM[1].read(addr, &mut bytes);
        RAM[1].write(
            addr,
            &u32::from_le_bytes(bytes).saturating_add(1).to_le_bytes(),
        );
        RAM[1].read(addr + 4, &mut bytes);
        RAM[1].write(
            addr + 4,
            &(u32::from_le_bytes(bytes) | peers as u32).to_le_bytes(),
        );
    }
}

fn handle_mapping_call(cpu: &mut vmx::VirtualCpu, id: usize, op: u32) -> Option<()> {
    let caps = &CAPS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let vm = vm_index(id);
    let access = match op & !255 {
        MAP_READ => Some(false),
        MAP_WRITE => Some(true),
        _ => None,
    };
    // Close admission before checking the handle. An authorized call
    // and its EPT update are serialized against capability revocation.
    let handle = u64::from(op & 255);
    if cpu.regs.gpr[2] != 0
        || !caps.wait(
            |s| matches!(s.get(handle), Some(CapabilityRight::Page { vm: VmId(owner), .. }) if owner == vm),
        )
    {
        cpu.regs.gpr[..4].copy_from_slice(&[u64::from(u32::MAX), 0, 0, 0]);
        return vmx::advance();
    }
    let _closed = VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
    let ok = caps.wait(|s| match s.get(handle) {
        Some(CapabilityRight::Page { vm: VmId(owner), index }) if owner == vm => {
            EPTS[vm].wait(|ept| ept.set_grant(ram, index, access))
        }
        _ => None,
    });
    if ok.is_some() {
        check_tables(vm);
    }
    cpu.regs.gpr[..4].copy_from_slice(&[
        if ok.is_some() { 0 } else { u64::from(u32::MAX) },
        0,
        0,
        0,
    ]);
    return vmx::advance();
}

fn handle_retirement_call(cpu: &mut vmx::VirtualCpu, id: usize) -> Option<()> {
    let caps = &CAPS[vm_index(id)];
    let accepted = caps
        .wait(|space| {
            let CapabilityRight::Retire(VmId(target)) = space.get(cpu.regs.gpr[2])? else {
                return None;
            };
            VCPU_SCHEDULES.get(*QUEUE_BASES.get(target)?)?.admission
                .request_retirement()
        })
        .is_some();
    if accepted {
        BELLS.tick();
    }
    cpu.regs.gpr[0] = if accepted { 0 } else { u64::MAX };
    return vmx::advance();
}

fn ring_doorbell(cpu: &mut vmx::VirtualCpu, id: usize) -> Option<bool> {
    let caps = &CAPS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let handled = caps.wait(|space| {
        match space.get(cpu.regs.gpr[2]) {
            Some(CapabilityRight::Signal(VmId(target))) => BELLS.ring(*QUEUE_BASES.get(target)?),
            Some(CapabilityRight::Reply { endpoint_index, vcpu }) => {
                let vcpu = vcpu.0;
                if !core::ptr::eq(ram.rpc_endpoints(), RAM.get(vm_index(vcpu))?.rpc_endpoints()) {
                    return None;
                }
                let local_endpoint = ram.rpc_endpoints().local_reply_index(endpoint_index.0)?;
                let endpoint = ram.rpc_endpoints().socket_endpoint(local_endpoint)?;
                if endpoint.unread()
                    && endpoint.own.waiting_for_reply.swap(0, Ordering::AcqRel) != 0
                {
                    BELLS.wake_socket(vcpu);
                }
                if DIAGNOSTIC {
                    REPLY_BELLS.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ => return Some(false),
        }
        Some(true)
    })?;
    Some(handled)
}

fn park_waiter(id: usize) -> Option<bool> {
    let caps = &CAPS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let parked = caps.wait(|space| {
        if space.get(0) != Some(CapabilityRight::Wait) {
            return Some(false);
        }
        let rip = vmx::read(vmcs_fields::GUEST_RIP)? as usize;
        if !ram.code_pair(rip, [0xf4, 0xc3]) {
            return Some(false);
        }
        vmx::resume_syscall(rip.checked_add(1)? as u64)?;
        BELLS.wait(id);
        Some(true)
    })?;
    Some(parked)
}

fn handle_cpuid_exit(cpu: &mut vmx::VirtualCpu, id: usize, device: Option<&mut I350Device>) -> Option<bool> {
    let role = COMPONENTS[vm_index(id)];
    let caps = &CAPS[vm_index(id)];
    let op = cpu.regs.gpr[0] as u32;
    if matches!(op & !255, MAP_READ | MAP_WRITE | UNMAP) {
        handle_mapping_call(cpu, id, op)?;
    } else if op == guest_memory_layout::IDLE_UNTIL_TICK_LEAF && !role.uses_linux_shim() {
        let endpoints = RAM[vm_index(id)].rpc_endpoints();
        let Some(wait) = endpoints.poll_wait(role) else { return Some(false) };
        vmx::advance()?;
        if tsc_ticks::clock(1).is_some() {
            wait.park(|| role == ComponentKind::Service && endpoints.has_requests());
        }
    } else if role == ComponentKind::Service && op == guest_memory_layout::RANDOM_WORD_LEAF {
        exit_dispatch::random_word(&mut cpu.regs)?;
    } else if op == guest_memory_layout::RETIRE_LEAF {
        handle_retirement_call(cpu, id)?;
    } else if op == guest_memory_layout::DOORBELL_LEAF && ring_doorbell(cpu, id)? {
        vmx::advance()?;
    } else if role.uses_linux_shim() {
        exit_dispatch::linux_cpuid(&mut cpu.regs)?;
    } else if op == nic_driver_calls::LEAF && caps.wait(|space| space.get(0)) == Some(CapabilityRight::Device) {
        let command = cpu.regs.gpr[2] as u32;
        let Some(result) = device.and_then(|d| d.call(command)) else { return Some(false) };
        if (nic_driver_calls::RX_TAIL..nic_driver_calls::TX_TAIL).contains(&command)
            && RAM[vm_index(id)].rpc_endpoints().service_wait.notify()
        {
            BELLS.tick();
        }
        cpu.regs.gpr[..4].copy_from_slice(&[u64::from(result as u32), 0, 0, result >> 32]);
        vmx::advance()?;
    } else {
        return Some(false);
    }
    Some(true)
}

fn handle_unexpected_exit(cpu: &mut vmx::VirtualCpu, id: usize, reason: u64, ring3: bool, exclusive: Option<core_rendezvous::RendezvousPermit<'_>>) -> Option<()> {
    let role = COMPONENTS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    if DIAGNOSTIC {
        if let Some(fork_vm) = role.fork_vm_index() {
            RAM[1].write(fork_vm_report(fork_vm) + 24, &(1 + reason).to_le_bytes());
        }
    }
    if DIAGNOSTIC
        && matches!(
            role,
            ComponentKind::Process(ProcessGrants::APPLICATION) | ComponentKind::Process(ProcessGrants { fork_vm: Some(_), .. }) | ComponentKind::Process(ProcessGrants::FORK_GROUP) | ComponentKind::Process(ProcessGrants::EXEC_GROUP)
        )
    {
        report_exit(
            role,
            true,
            reason as u32,
            vmx::read(vmcs_fields::GUEST_RIP)?,
        );
        let rsp = vmx::read(vmcs_fields::GUEST_RSP)?;
        for (i, value) in [
            vmx::read(vmcs_fields::EXIT_QUALIFICATION)?,
            rsp,
            cpu.regs.gpr[5],
            cpu.regs.gpr[4],
            cpu.regs.gpr[3],
            cpu.regs.gpr[2],
        ]
        .into_iter()
        .enumerate()
        {
            RAM[1].write(
                guest_memory_layout::TEST_REPORT + 32 + 8 * i,
                &value.to_le_bytes(),
            );
        }
        if ram.user_range(rsp as usize, 16, false) {
            let mut stack = [0; 16];
            ram.read(rsp as usize, &mut stack);
            RAM[1].write(guest_memory_layout::TEST_REPORT + 80, &stack);
        }
        RAM[1].write(
            guest_memory_layout::TEST_REPORT + 14,
            &(reason as u16).to_le_bytes(),
        );
        RAM[1].write(
            guest_memory_layout::TEST_REPORT + 16,
            &vmx::read(vmcs_fields::GUEST_RIP)?.to_le_bytes(),
        );
        RAM[1].write(
            guest_memory_layout::TEST_REPORT + 24,
            &vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?.to_le_bytes(),
        );
    }
    if let Some(fork_vm) = role.fork_vm_index() {
        if ring3 && reason == 0 {
            let info = vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?;
            if let Some(signal) = thread_group::FatalSignal::from_exception(info) {
                // A process signal consumes this exit before the VM fault log below.
                // Report the exception vector and signal without exposing guest addresses.
                let vector = u32::from(info as u8);
                serial_progress_log::record(b"exception", vm_index(id), (vector << 16) | signal as u32);
                // As for a fatal signal, sibling threads are stopped here.
                // Keep the VM pinned if another process still names it as parent.
                let has_children = (0..guest_memory_layout::FORK_VM_COUNT)
                    .any(|n| fork_vm_parent_vm(n) == Some(vm_index(id)));
                if !has_children {
                    // The leader drains outstanding RPCs on later turns, just
                    // as for a fatal signal. Preserve a racing SIGKILL.
                    let pid = fork_vm_generation(fork_vm)?;
                    let drain = drain_request(pid.into(), signal);
                    let _ = FORK_VMS[fork_vm].signal.fetch_update(
                        Ordering::Release,
                        Ordering::Relaxed,
                        |old| (old == 0 || old & SIGNAL_REQUEST != 0).then_some(drain),
                    );
                    BELLS.ring(QUEUE_BASES[vm_index(id)]);
                    return Some(());
                }
                stop_fork_vm_vcpus(fork_vm);
                drop(exclusive);
                publish_fork_vm_termination(
                    fork_vm,
                    thread_group::ProcessTermination::Signal(signal),
                )?;
                cpu.alive = false;
                return Some(());
            }
        }
    }
    if reason == 48 && LAUNCH.monitor_serial {
        serial_progress_log::record(
            b"fault-page",
            vm_index(id),
            (vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? >> 12) as u32,
        );
    }
    serial_progress_log::record(b"fault", vm_index(id), reason as u32);
    if DIAGNOSTIC && reason == 48 {
        // Last fatal EPT violation. Interpretation belongs to the diagnostic client.
        let base = guest_memory_layout::TEST_REPORT + guest_memory_layout::REPORT_EPT;
        let origin = ((vm_index(id) as u64) << 32) | u64::from(ring3);
        RAM[1].write(base, &origin.to_le_bytes());
        RAM[1].write(
            base + 8,
            &vmx::read(vmcs_fields::EXIT_QUALIFICATION)?.to_le_bytes(),
        );
        RAM[1].write(
            base + 16,
            &vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)?.to_le_bytes(),
        );
    }
    // A privilege failure or unsupported exit retires only this guest.
    cpu.alive = false;
    if role == ComponentKind::NicDriver {
        pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
    }
    Some(())
}

fn fork_child(
    group: &mut thread_group::ThreadGroup,
    id: usize,
    regs: &vmx::GuestRegisters,
) -> Option<u64> {
    let role = COMPONENTS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let from_exec_group = role == ComponentKind::Process(ProcessGrants::EXEC_GROUP);
    let owner = EXEC_LEASE.state();
    let ret = if !same_container(vm_index(id), 3)
        || (from_exec_group && owner != ForkState::ExecutingChild)
        || (!from_exec_group && owner == ForkState::ExecutingChild)
        || FORK_GROUP.has_exec_parent()
    {
        (-11i64) as u64
    } else {
        let _stopped = VM_SCHEDULES[3].translations.stop(start_application_processors::kick);
        FORK_THREADS.wait(|fork_group| {
            if fork_group.live_mask() != 0 {
                return Some((-11i64) as u64);
            }
            if FORK_GROUP.uses_exec_image() != from_exec_group {
                FORK_GROUP.select_image(from_exec_group);
                initialize_image(3, guest_memory::launch_packet_limits::MAIN, true)?;
            }
            let ret = group.fork_into(
                ram,
                fork_group,
                &RAM[3],
                regs,
                Some(regs.gpr[9] as usize),
                if from_exec_group {
                    thread_group::ForkTarget::Vfork
                } else {
                    thread_group::ForkTarget::Fork
                },
            )?;
            if (ret as i64) > 0 {
                FORK_GROUP.publish();
                BELLS.ring(3);
            }
            Some(ret)
        })?
    };
    Some(ret)
}

// True if the reserved subprocess path consumed the syscall.
fn handle_vfork_exec(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    thread_index: usize,
    call: (u64, u64),
    started: bool,
    fork_vm_vfork: bool,
) -> Option<bool> {
    let (nr, arg) = call;
    let role = COMPONENTS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    // An independently started primary has an idle exec VM. The
    // manager owns that slot in health-gated deployments.
    let is_application_exec = guest_memory_layout::LAUNCH.container
        && !guest_memory_layout::EXEC_AFTER_LISTEN
        && role == ComponentKind::Process(ProcessGrants::APPLICATION)
        && thread_index == 0;
    if is_application_exec || FORK_GROUP_ENABLED && matches!(role, ComponentKind::Process(ProcessGrants::FORK_GROUP) | ComponentKind::Process(ProcessGrants::APPLICATION)) {
        if nr == 59
            && guest_memory_layout::EXEC_CHILD
            && role == ComponentKind::Process(ProcessGrants::FORK_GROUP)
            && !group.vfork_active()
        {
            if FORK_GROUP.has_exec_parent() {
                return exec_from_fork_group(group, cpu, ram, thread_index, arg);
            }
            return exec_fork_child(group, cpu, id, started, arg);
        }
        if nr == 59 && guest_memory_layout::EXEC_CHILD && group.vfork_active() {
            return exec_vfork_child(group, cpu, id, started, arg, is_application_exec);
        }
        if group.vfork_active() && matches!(nr, 56 | 57 | 58 | 435) {
            cpu.regs.gpr[0] = (-11i64) as u64;
            return Some(true);
        }
        if (nr == 58 && !fork_vm_vfork) || (nr == 56 && arg == 0x4111) {
            let stack = if nr == 58 { 0 } else { cpu.regs.gpr[4] };
            if !EXEC_LEASE.claim(ForkState::Vforking(id)) {
                cpu.regs.gpr[0] = (-11i64) as u64;
            } else {
                cpu.regs.gpr[0] = group.vfork(ram, &mut cpu.regs, stack)?;
                if cpu.regs.gpr[0] != 0 {
                    EXEC_LEASE.cancel();
                }
            }
            return Some(true);
        }
        if matches!(nr, 60 | 231) && group.exit_vfork(ram, &mut cpu.regs, arg as u8)? {
            EXEC_LEASE.cancel();
            return Some(true);
        }
    }
    Some(false)
}

fn exec_from_fork_group(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    ram: &GuestRam,
    thread_index: usize,
    arg: u64,
) -> Option<bool> {
    // This handoff installs a fresh leader VMCS. Only the
    // single surviving thread after fork can use it.
    if thread_index != 0 || group.live_mask() != 1 {
        cpu.regs.gpr[0] = (-11i64) as u64;
        return Some(true);
    }
    static CAPTURE: MonitorLock<exec_arguments::ExecArguments> = MonitorLock::new(exec_arguments::ExecArguments::new());
    CAPTURE.wait(|args| {
        if let Err(errno) = args.capture(
            ram,
            guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
            arg as usize,
            [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
        ) {
            cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
            return Some(true);
        }
        let mut ids = [0; 8];
        ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
        let ids = u64::from_ne_bytes(ids);
        initialize_image(3, guest_memory::launch_packet_limits::EXEC, true)?;
        args.install(ram, ids).ok()?;
        group.reset_exec_signal_stack();
        for thread_index in 1..guest_memory_layout::CORE_THREADS {
            group.admit_thread(thread_index)?;
        }
        ram.rpc_endpoints()
            .socket_endpoint(3)?
            .socket_control()
            .vfork_generation
            .store(
                ids as u32 | guest_memory_layout::EXEC_GENERATION,
                Ordering::Release,
            );
        FORK_GROUP_EXEC_PID.store(ids as u32, Ordering::Release);
        Some(true)
    })
}

fn exec_fork_child(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    started: bool,
    arg: u64,
) -> Option<bool> {
    let ram = &RAM[vm_index(id)];
    if !same_container(vm_index(id), 0) || started || !EXEC_LEASE.claim(ForkState::ExecutingChild) {
        cpu.regs.gpr[0] = (-11i64) as u64;
        return Some(true);
    }
    let mut ids = [0; 8];
    ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
    let ids = u64::from_le_bytes(ids);
    if let Err(errno) = exec_arguments::prepare(
        ram,
        &RAM[0],
        guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
        arg as usize,
        [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
        ids,
    ) {
        EXEC_LEASE.cancel();
        cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
    } else {
        let table = group.syscall().endpoint_index();
        EXEC_GROUP_THREADS.wait(|exec| exec.syscall().select_file_table(table))?;
        ram.release_shared();
        group.retire_group();
        ram.rpc_endpoints()
            .socket_endpoint(0)?
            .socket_control()
            .fork_generation
            .store(
                ids as u32 | guest_memory_layout::EXEC_GENERATION,
                Ordering::Release,
            );
        EXEC_LEASE.start();
        BELLS.tick();
    }
    Some(true)
}

fn exec_vfork_child(
    group: &mut thread_group::ThreadGroup,
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    started: bool,
    arg: u64,
    is_application_exec: bool,
) -> Option<bool> {
    let ram = &RAM[vm_index(id)];
    let result = if started || !same_container(vm_index(id), 0) {
        Err(11)
    } else {
        let mut ids = [0; 8];
        ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
        exec_arguments::prepare(
            ram,
            &RAM[0],
            guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes(),
            arg as usize,
            [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
            u64::from_ne_bytes(ids),
        )
    };
    if let Err(errno) = result {
        cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
    } else {
        if is_application_exec {
            // The exec endpoint is distinct from the inherited file table.
            EXEC_GROUP_THREADS.wait(|exec| {
                exec.syscall()
                    .select_file_table(guest_memory_layout::SUBPROCESS_TABLE)
            })?;
        }
        group.begin_exec(ram, &mut cpu.regs)?;
        EXEC_LEASE.start();
        BELLS.tick();
    }
    Some(true)
}
