#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// CPU scheduler and VM-exit loop: launches VMs, runs vCPUs on each CPU,
// dispatches exits (syscalls, hypercalls, faults), and handles fork/exec/exit.
use crate::guest_memory_layout::LAUNCH;
use crate::guest_memory_layout::LaunchGrants;
use super::{
    rights::{self, PagePoolReservation, ContainerId, ContainerMembership, GrantRight, RightTable, EndpointIndex, VmId},
    cpu_rendezvous, exec_arguments,
    exit_dispatch::{self, CPUID_EXIT, PAUSE_EXIT, RDTSC_EXIT, TIMER_EXIT},
    fork_state::{ForkState, ProcessHandoff, ReservedGroup, ReservedGroups},
    forwarded_linux_syscalls::{self, exit_route, SyscallRoute},
    guest_memory::{self, ExtendedPageTable, GuestRam, PageTable},
    guest_memory_layout::{
        self, is_application_fork_vm, DomainKind, DEVICE_HANDLE, DIAGNOSTIC, RPC_ENDPOINT_BASE, PEER_RPC_ENDPOINT_HANDLE,
    },
    i350_mmio_grant::I350Device,
    monitor_lock::MonitorLock,
    nic_driver_calls, pci_configuration,
    resource_manager_calls::{
        HANDLE_MASK,
        ContainerGrants,
        ASSIGN_DEVICE, ASSIGN_MEMORY, ATTACH_PROCESS_VM, ATTACH_SERVICE_VM, BIND_REPLY,
        CANCEL_MEMORY, CONTAINER_EXEC_STATUS, CONTAINER_TOKEN, CREATE_CONTAINER, EXEC_CONTAINER,
        EXEC_FAULTED, EXEC_RUNNING, FIND_CONTROL, FIND_DEVICE, FIND_RPC_ENDPOINT, FIND_NAMESPACE,
        FREE_PAGE_POOL, GRANT, MAP_READ, MAP_WRITE, PAGE_BASE, GRANT_PAGE_COUNT, REMAINING_COUNT,
        REVOKE, SET_QUANTUM, STOP_CONTAINER, UNBIND_REPLY, UNMAP, WAIT, WAIT_HANDLE,
    },
    cpu_run_queue::{self, VcpuDoorbells, ReplyHint, WaitHint},
    serial_progress_log,
    guest_kernel_local_syscalls::{self, CopyOp},
    syscall_exit_profile,
    vcpu_lifecycle::{self, RuntimeRequest},
    vmcs_fields, vmx, vtd_iommu,
    thread_group::{self, FatalSignal, ParentBinding, TermAction},
};
use crate::{cpu_tables_and_registers, mmio, start_application_processors, tsc_ticks, MemoryMap};
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

mod vm_schedule;
mod monitor_cpu;
mod manager_dispatch;
mod process_reclaim;
mod image_calls;
mod fork_exec;
mod syscall_dispatch;
mod fork_signals;

use vm_schedule::{VM_SCHEDULES, VCPU_SCHEDULES};
pub(crate) use monitor_cpu::{run, ap, CPU_STACK_BYTES};
use manager_dispatch::MANAGER;
use syscall_dispatch::handle_syscall_exit;
use fork_signals::signal_fork_vm;
use image_calls::handle_image_call;

#[allow(dead_code)]
mod shared_pool_image {
    include!(concat!(env!("GUEST_DIR"), "/shared-pool.rs"));
}
static HANDOFFS: [ProcessHandoff; VM_COUNT] = [const { ProcessHandoff::new() }; VM_COUNT];

// An unattached VM can only observe its own initial state. Cross-VM
// handoffs require an explicit membership match in reserved_process.
fn handoff(vm: usize) -> &'static ProcessHandoff {
    &HANDOFFS[CONTAINER_OWNER[vm].owner().unwrap_or(VmId(vm)).0]
}

static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);
mod domain_layout;
use domain_layout::{process_index, ORIGINAL_VMS, UPSTREAM_PROCESS, COMPANION_PROCESS, EXTRA_VMS, VM_COUNT, DOMAIN_KINDS, IMAGES};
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
static PEER_FILESYSTEM: guest_memory::BootFilesystem = guest_memory::BootFilesystem::new(
    "peer.bin", shared_pool_image::PACKAGE_META, shared_pool_image::PAYLOAD_BYTES, shared_pool_image::FILES,
);

pub(crate) fn boot_filesystems() -> impl Iterator<Item = &'static guest_memory::BootFilesystem> {
    let primary = &guest_memory::APPLICATION_FILESYSTEM;
    // A replicated process reuses the primary image without reloading it.
    [primary, &PEER_FILESYSTEM].into_iter().chain(
        PROCESS_IMAGES.iter().map(|image| image.files)
            .filter(move |files| !core::ptr::eq(*files, primary)),
    )
}

static SHARED_POOL_IMAGE: ProcessImage = ProcessImage {
    files: &PEER_FILESYSTEM,
    programs: shared_pool_image::EXECUTABLES,
    executable: AtomicUsize::new(usize::MAX),
    exec_pid: AtomicU32::new(0),
    launch: Some((shared_pool_image::LAUNCH_PACKET, shared_pool_image::EXECUTABLE_PATH)),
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
    files: &'static guest_memory::BootFilesystem,
    programs: &'static [&'static str],
    executable: AtomicUsize,
    exec_pid: AtomicU32,
    launch: Option<(&'static [u8], &'static [u8])>,
    service: &'static [u8],
    threads: MonitorLock<thread_group::ThreadGroup>,
}
impl ProcessImage {
    // A replica starts from the application image without a separate packet.
    fn initial_path(&self) -> &'static [u8] {
        self.launch.map_or(guest_memory::workload::EXECUTABLE_PATH, |(_, path)| path)
    }

    const fn new(
        index: usize,
        files: &'static guest_memory::BootFilesystem,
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
static AUXILIARY_THREADS: MonitorLock<thread_group::ThreadGroup> = MonitorLock::new(
    thread_group::ThreadGroup::with_endpoint(guest_memory_layout::AUXILIARY_ENDPOINT, 1),
);
const RESERVED_GROUPS: ReservedGroups<VM_COUNT> = ReservedGroups::from_components(&DOMAIN_KINDS);
static FORK_GROUPS: [MonitorLock<thread_group::ThreadGroup>; RESERVED_GROUPS.forks] =
    [const { MonitorLock::new(thread_group::ThreadGroup::child_group(
        DomainKind::Process(LaunchGrants::FORK_GROUP).application_endpoint_index().unwrap(),
    )) }; RESERVED_GROUPS.forks];
static EXEC_GROUPS: [MonitorLock<thread_group::ThreadGroup>; RESERVED_GROUPS.execs] =
    [const { MonitorLock::new(thread_group::ThreadGroup::with_endpoint(
        guest_memory_layout::exec_thread_endpoint_index(0),
        guest_memory_layout::EXEC_THREADS,
    )) }; RESERVED_GROUPS.execs];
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
        guests[2] = GuestRam::with_filesystem(&PEER_FILESYSTEM, &guest_memory::PEER_ENDPOINTS);
        guests[3] = GuestRam::with_rpc_endpoints(&[], &guest_memory::PEER_ENDPOINTS);
    }
    if guest_memory_layout::LAUNCH.has_fork_pool() {
        let mut vm = ORIGINAL_VMS;
        while vm < UPSTREAM_PROCESS {
            let fork_vm = vm - ORIGINAL_VMS;
            guests[vm] = match guest_memory_layout::fork_vm_bank(fork_vm) {
                None if is_application_fork_vm(fork_vm) => GuestRam::new(),
                Some(process_index) => GuestRam::with_filesystem(
                    PROCESS_IMAGES[process_index].files,
                    guest_memory::PROCESS_ENDPOINT_TABLES[process_index],
                ),
                None => GuestRam::with_filesystem(&PEER_FILESYSTEM, &guest_memory::PEER_ENDPOINTS),
            };
            vm += 1;
        }
    }
    let mut index = 0;
    while index < PROCESS_IMAGES.len() {
        let vm = UPSTREAM_PROCESS + 2 * index;
        let endpoints = guest_memory::PROCESS_ENDPOINT_TABLES[index];
        guests[vm] = GuestRam::with_filesystem(PROCESS_IMAGES[index].files, endpoints);
        guests[vm + 1] = GuestRam::with_rpc_endpoints(&[], endpoints);
        index += 1;
    }
    guests
};
fn service_image(vm: usize) -> Option<&'static [u8]> {
    if vm >= UPSTREAM_PROCESS {
        Some(PROCESS_IMAGES.get(process_index(vm))?.service)
    } else {
        IMAGES.get(vm).copied()
    }
}

pub(crate) fn reserve_guest_memory(
    mut allocate: impl FnMut(usize) -> Option<&'static mut [AtomicU8]>,
    into_tables: fn(&'static mut [AtomicU8]) -> Option<&'static mut [guest_memory::EptLeafTable]>,
) -> Option<()> {
    MANAGER.wait(|manager| manager.ept.reserve_leaves(DomainKind::ResourceManager, &mut allocate, into_tables))?;
    manager_dispatch::MANAGER_RAM.bind_low_memory(allocate(guest_memory::STACK_TOP)?)?;
    let required = guest_memory::PAGE_POOLS.checked_sub(guest_memory_layout::RUNTIME_EXTRA_PAIRS)?;
    for index in 0..required {
        guest_memory::reserve_page_pool(index, &mut allocate)?;
    }
    for (vm, (role, ram)) in DOMAIN_KINDS.iter().zip(&RAM).enumerate() {
        if vm >= UPSTREAM_PROCESS && guest_memory_layout::RUNTIME_EXTRA_PAIRS != 0 { break; }
        EPTS.get(vm)?.wait(|ept| ept.reserve_leaves(*role, &mut allocate, into_tables))?;
        ram.bind_low_memory(allocate(guest_memory::STACK_TOP)?)?;
        if *role != DomainKind::Service {
            continue;
        }
        MANAGER.wait(|manager| manager.storage.provision(ram, service_image(vm)?, &mut allocate))?;
    }
    MANAGER.wait(|manager| {
        for (pair, index) in (required..guest_memory::PAGE_POOLS).enumerate() {
            let app = UPSTREAM_PROCESS.checked_add(pair.checked_mul(2)?)?;
            let service = app.checked_add(1)?;
            let ram = RAM.get(service)?;
            let image = service_image(service)?;
            let Some(frames) = allocate(2 * guest_memory::STACK_TOP) else { break };
            let (process_low, service_low) = frames.split_at_mut_checked(guest_memory::STACK_TOP)?;
            RAM.get(app)?.bind_low_memory(process_low)?;
            ram.bind_low_memory(service_low)?;
            let mut provision = |vm: usize| {
                let role = *DOMAIN_KINDS.get(vm)?;
                EPTS.get(vm)?.wait(|ept| ept.reserve_leaves(role, &mut allocate, into_tables))
            };
            if provision(app).is_none() || provision(service).is_none()
                || manager.storage.provision(ram, image, &mut allocate).is_none()
                || guest_memory::reserve_page_pool(index, &mut allocate).is_none()
            {
                break;
            }
            manager.runtime_pairs = pair.checked_add(1)?;
        }
        Some(())
    })
}
const BELL_BANKS: usize = (VCPUS + 1).div_ceil(cpu_run_queue::DOORBELLS_PER_WORD);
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
use thread_group::{SIGNAL_REQUEST, SIGNAL_DRAIN, SENDER_SHIFT};

fn drain_request(pid: u64, signal: FatalSignal) -> u64 {
    (pid & i32::MAX as u64) | SIGNAL_DRAIN | ((signal as u64) << SENDER_SHIFT)
}

// A helper can already hold a queue claim when its sibling starts teardown.
fn fork_vm_draining(role: DomainKind) -> bool {
    role.fork_vm_index().is_some_and(|index| {
        let request = FORK_VMS[index].signal.load(Ordering::Acquire);
        request != 0 && request & SIGNAL_REQUEST == 0
    })
}

fn process_tree(vm: usize) -> usize {
    match DOMAIN_KINDS[vm] {
        DomainKind::Process(LaunchGrants { fork_vm: Some(index), .. }) => FORK_VMS[index].tree.load(Ordering::Acquire),
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => vm + 1,
    }
}

fn fork_vm_parent_vm(index: usize) -> Option<usize> {
    FORK_VMS[index].parent.vm().map(|vm| vm.0).filter(|&vm| vm < DOMAIN_KINDS.len())
}

fn fork_vm_parent(index: usize) -> Option<DomainKind> {
    fork_vm_parent_vm(index).map(|vm| DOMAIN_KINDS[vm])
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

// Close both CPU assignments before releasing the translation stop or reporting the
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

fn report_exit(role: DomainKind, fault: bool, code: u32, rip: u64) {
    if !DIAGNOSTIC {
        return;
    }
    let source = match role {
        DomainKind::Process(LaunchGrants::APPLICATION) => 0,
        DomainKind::Process(LaunchGrants::EXEC_GROUP) => 1,
        DomainKind::Process(LaunchGrants::FORK_GROUP) => 2,
        DomainKind::Process(LaunchGrants { fork_vm: Some(fork_vm_index), .. }) => 3 + fork_vm_index,
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => return,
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
        EPTS[index].wait(|ept| ept.check_isolation(&RAM[index], DOMAIN_KINDS[index]));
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
    if let Some(index) = RESERVED_GROUPS.index[vm] {
        return match index {
            ReservedGroup::Fork(i) => &FORK_GROUPS[i],
            ReservedGroup::Exec(i) => &EXEC_GROUPS[i],
        };
    }
    match DOMAIN_KINDS[vm] {
        DomainKind::Process(LaunchGrants { image: Some(grant), .. }) => &process_image(grant.layout_index).threads,
        DomainKind::Process(LaunchGrants { fork_vm: Some(index), .. }) => &FORK_VMS[index].threads,
        DomainKind::Process(LaunchGrants::APPLICATION) => &THREADS,
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => &AUXILIARY_THREADS,
    }
}

// A stale hint can prompt a check, never deliver data or wake a futex.
// A busy group is retried on the next scan without holding the run queue.
fn poll_socket_reply(id: usize) {
    let vm = vm_index(id);
    if DOMAIN_KINDS[vm].uses_guest_kernel()
        && VCPU_SCHEDULES[id].reply.ready(|endpoint| {
            RAM[vm].rpc_endpoints().socket_endpoint(endpoint).is_some_and(|m| m.unread())
        })
    {
        thread_group(vm).with(|group| {
            if group.has_socket_reply(id - QUEUE_BASES[vm]) {
                BELLS.wake_socket(id);
            }
        });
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
    for (ram, role) in RAM.iter().zip(DOMAIN_KINDS) {
        if role == DomainKind::Service {
            ram.rpc_endpoints().advance_clocks(ms);
        }
        // DMA, stream cursors and TCP deadlines can advance without an RPC.
        // The tick below wakes idle CPUs after all poll waits are released.
        if let Some(wait) = ram.rpc_endpoints().poll_wait(role) {
            wait.expire();
        }
    }
    for (id, state) in VCPU_SCHEDULES.iter().map(|vcpu| &vcpu.futex).enumerate() {
        // Also recover a missed hardware wake or a change of placement.
        if BELLS.is_sleeping(id) {
            poll_socket_reply(id);
        }
        if !state.due(ms) {
            continue;
        }
        let group = thread_group(vm_index(id));
        group.with(|group| wake_finished_futex(group, id));
    }
    // Also release idle pool CPUs to reconsider affinity and queue transfers.
    BELLS.tick();
}

const RIGHT_COUNT: usize =
    guest_memory_layout::SOCKET_BELL_BASE as usize + guest_memory_layout::SOCKET_ENDPOINTS;
static RIGHT_TABLES: [MonitorLock<RightTable<RIGHT_COUNT>>; VM_COUNT] = [const { MonitorLock::new(RightTable::new()) }; VM_COUNT];

// Each VM owns as many queue words as its vCPU grant requires.
const WORD_BITS: usize = usize::BITS as usize;
const QUEUE_WORDS: usize = VM_COUNT + 1
    + (guest_memory_layout::APPLICATION_THREADS - 1) / WORD_BITS
    + guest_memory_layout::FORK_VM_COUNT * ((guest_memory_layout::FORK_VM_VCPU_COUNT - 1) / WORD_BITS);
struct QueueLayout {
    owners: [usize; QUEUE_WORDS],
    bases: [usize; QUEUE_WORDS],
    masks: [usize; QUEUE_WORDS],
}
const QUEUES: QueueLayout = {
    let mut layout = QueueLayout {
        owners: [0; QUEUE_WORDS], bases: [0; QUEUE_WORDS], masks: [0; QUEUE_WORDS],
    };
    let mut word = 0;
    let mut vm = 0;
    while vm <= MANAGER_BANK {
        let mut base = QUEUE_BASES[vm];
        let end = if vm == MANAGER_BANK { VCPUS + 1 } else { QUEUE_BASES[vm + 1] };
        while base < end {
            layout.owners[word] = vm;
            layout.bases[word] = base;
            layout.masks[word] = usize::MAX >> WORD_BITS.saturating_sub(end - base);
            base += WORD_BITS;
            word += 1;
        }
        vm += 1;
    }
    assert!(word == QUEUE_WORDS);
    layout
};
static CPU_RUN_QUEUE: cpu_run_queue::CpuRunQueue<QUEUE_WORDS> = cpu_run_queue::CpuRunQueue::new(QUEUES.masks);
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
fn publish_fork_vm_helpers(vm: usize, group: &thread_group::ThreadGroup) {
    let count = guest_memory_layout::FORK_VM_VCPU_COUNT;
    for assignment in 1..count {
        let helper_vcpu = QUEUE_BASES[vm] + assignment;
        let ready = cpu_run_queue::assigned_threads(
            group.live_threads(),
            guest_memory_layout::MAX_THREAD_CONTEXTS,
            assignment,
            count,
        ).next().is_some();
        VCPU_SCHEDULES[helper_vcpu].admission.set_context_ready(ready);
        if ready {
            BELLS.ring(helper_vcpu);
        }
    }
}

fn publish_thread_contexts(group: &thread_group::ThreadGroup) {
    for (thread_index, admission) in VCPU_SCHEDULES[LINUX_ID..FORK_VM_QUEUE_BASE].iter().map(|vcpu| &vcpu.admission).enumerate() {
        admission.set_context_ready(group.is_live(thread_index));
    }
    BELLS.tick();
}

fn cpu_storage(id: usize) -> Option<&'static MonitorLock<vmx::VirtualCpu>> {
    CPUS.get(VCPU_SCHEDULES.get(id)?.vmcs_index.load(Ordering::Acquire))
}
static CPUS: [MonitorLock<vmx::VirtualCpu>; VCPUS] = [const { MonitorLock::new(vmx::VirtualCpu::new()) }; VCPUS];
// Bit N permits execution on logical monitor CPU N. The NIC is served
// by a CPU-local MMIO handle on the boot CPU.
fn affinity(id: usize) -> usize {
    VM_SCHEDULES[vm_index(id)].placement.load(Ordering::Acquire)
}
// Each helper runs under its process's queue claim and detaches before
// that claim can move to another physical CPU.
static RESERVED_HELPERS: [MonitorLock<vmx::VirtualCpu>; RESERVED_GROUPS.helpers] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; RESERVED_GROUPS.helpers];
const DEDICATED_PEER_HELPERS: usize = if guest_memory_layout::LAUNCH.has_fork_pool() {
    0
} else {
    guest_memory_layout::PEER_THREAD_CAPACITY.saturating_sub(1)
};
static PEER_PTHREADS: [MonitorLock<vmx::VirtualCpu>; DEDICATED_PEER_HELPERS] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; DEDICATED_PEER_HELPERS];
fn deliver_fork_signal(cpu: &mut vmx::VirtualCpu, id: usize, cpu_assignment: usize) -> Option<bool> {
    if let Some(index) = DOMAIN_KINDS[vm_index(id)].fork_vm_index() {
        let request = FORK_VMS[index].signal.load(Ordering::Acquire);
        'signal: {
            if request == 0 {
                break 'signal;
            }
            if cpu_assignment != 0 {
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
            let fatal = if request & SIGNAL_REQUEST == 0 {
                if request & SIGNAL_DRAIN != 0 {
                    FatalSignal::from_drain_code(request >> SENDER_SHIFT)?
                } else {
                    FatalSignal::Killed
                }
            } else {
                let requested = thread_group::pending_signal(request)?;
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

fn run_cpu_assignment(hw: &vmx::VmxHardware, cpu: &mut vmx::VirtualCpu, id: usize, cpu_assignment: usize, device: Option<&mut I350Device>, previous: &mut Option<usize>, cpu_index: usize, ept_seen: &mut [guest_memory::EptGeneration]) -> Option<()> {
    let helpers = if let Some(grant) = DOMAIN_KINDS[vm_index(id)].image_budget() {
        Some((thread_group(vm_index(id)), grant.threads))
    } else if DOMAIN_KINDS[vm_index(id)] == DomainKind::Process(LaunchGrants::EXEC_GROUP)
        && guest_memory_layout::EXEC_THREADS > 1
    {
        Some((thread_group(vm_index(id)), guest_memory_layout::EXEC_THREADS))
    } else if DOMAIN_KINDS[vm_index(id)] == DomainKind::Process(LaunchGrants::FORK_GROUP)
        && guest_memory_layout::CORE_THREADS > 1
        && handoff(vm_index(id)).group.has_exec_parent()
    {
        Some((thread_group(vm_index(id)), guest_memory_layout::CORE_THREADS))
    } else if let Some(index) = DOMAIN_KINDS[vm_index(id)].fork_vm_index() {
        Some((
            &FORK_VMS[index].threads,
            guest_memory_layout::MAX_THREAD_CONTEXTS,
        ))
    } else {
        None
    };
    let helper = helpers.and_then(|(threads, limit)| {
        threads.wait(|group| {
            let cpu_assignments = if DOMAIN_KINDS[vm_index(id)].fork_vm_index().is_some() {
                guest_memory_layout::FORK_VM_VCPU_COUNT
            } else {
                1
            };
            let live = cpu_run_queue::assigned_threads(group.live_threads(), limit, cpu_assignment, cpu_assignments);
            // The queue claim owns the cursor until yield, even after migration.
            let turn = &VCPU_SCHEDULES[id].cursor;
            let mut cursor = turn.load(Ordering::Relaxed);
            let next =
                cpu_run_queue::next_runnable(live, &mut cursor, |s| group.helper_blocked(s));
            turn.store(cursor, Ordering::Relaxed);
            let thread_index = next?;
            if thread_index == 0 {
                return None;
            }
            let page_pool_index = match DOMAIN_KINDS[vm_index(id)] {
                DomainKind::Process(LaunchGrants { image: Some(grant), .. }) => grant.layout_index,
                DomainKind::Process(LaunchGrants { fork_vm: Some(fork_vm), .. }) => guest_memory_layout::fork_vm_bank(fork_vm),
                DomainKind::ResourceManager | DomainKind::Service
                    | DomainKind::NicDriver | DomainKind::Process(_) => None,
            };
            if let Some(page_pool_index) = page_pool_index {
                let layout = guest_memory_layout::PROCESS_LAYOUTS[page_pool_index];
                let helpers = PROCESS_HELPERS
                    .get(layout.helpers..layout.helpers + layout.threads - 1)?;
                if layout.fork_vms != 0 {
                    let (index, tid) = group.pooled_helper(thread_index)?;
                    Some((thread_index, helpers.get(index)?, Some(tid), threads))
                } else {
                    Some((thread_index, helpers.get(thread_index - 1)?, None, threads))
                }
            } else if DOMAIN_KINDS[vm_index(id)].fork_vm_index().is_some_and(is_application_fork_vm) {
                let (index, tid) = group.pooled_helper(thread_index)?;
                Some((thread_index, APPLICATION_PTHREADS.get(index)?, Some(tid), threads))
            } else if DOMAIN_KINDS[vm_index(id)] == DomainKind::Process(LaunchGrants::SHARED_POOL) && !guest_memory_layout::LAUNCH.has_fork_pool() {
                Some((thread_index, PEER_PTHREADS.get(thread_index - 1)?, None, threads))
            } else if POOL_SIZE != 0 {
                let (index, tid) = group.pooled_helper(thread_index)?;
                Some((thread_index, &POOLED_PTHREADS[index], Some(tid), threads))
            } else {
                group.is_live(thread_index).then_some((
                    thread_index,
                    RESERVED_HELPERS.get(RESERVED_GROUPS.ranges[vm_index(id)].clone())?.get(thread_index - 1)?,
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
                    vmx::VmEntry::User(RAM[vm].start(DOMAIN_KINDS[vm])),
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
                cpu_index,
                &mut ept_seen[vm],
            );
            thread.detach()?;
            if !thread.alive {
                cpu.alive = false;
            }
            result
        })
    } else if cpu_assignment != 0 && DOMAIN_KINDS[vm_index(id)].fork_vm_index().is_some() {
        Some(())
    } else {
        step(
            hw,
            cpu,
            id,
            (cpu_assignment, None),
            device,
            previous,
            cpu_index,
            &mut ept_seen[vm_index(id)],
        )
    }
}

fn apply_exec_generation(hw: &vmx::VmxHardware, cpu: &mut vmx::VirtualCpu, id: usize, result: Option<()>, cpu_assignment: usize) -> Option<()> {
    if result.is_some() {
        let vm = vm_index(id);
        let pid = match DOMAIN_KINDS[vm] {
            DomainKind::Process(LaunchGrants::APPLICATION | LaunchGrants::EXEC_GROUP)
                if cpu_assignment == 0 => VM_SCHEDULES[vm].exec_generation.swap(0, Ordering::AcqRel),
            DomainKind::Process(LaunchGrants::FORK_GROUP) => handoff(vm).exec_pid.swap(0, Ordering::AcqRel),
            DomainKind::Process(LaunchGrants { image: Some(grant), .. }) if cpu_assignment == 0 => process_image(grant.layout_index)
                .exec_pid
                .swap(0, Ordering::AcqRel),
            DomainKind::Process(LaunchGrants { fork_vm: Some(index), .. }) if cpu_assignment == 0 => {
                FORK_VMS[index].exec_pid.swap(0, Ordering::AcqRel)
            }
            DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
                | DomainKind::Process(_) => 0,
        };
        if pid != 0 {
            if DOMAIN_KINDS[vm] == DomainKind::Process(LaunchGrants::FORK_GROUP) {
                VCPU_SCHEDULES[id].cursor.store(0, Ordering::Relaxed);
            }
            let pointer = EPTS[vm].wait(|table| table.pointer());
            cpu.init(
                hw,
                pointer,
                Some(0),
                vmx::VmEntry::Supervisor((
                    guest_memory::GUEST_KERNEL_ENTRY as u64,
                    guest_memory::GUEST_KERNEL_STACK_TOP as u64,
                )),
                VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed),
            )?;
            cpu.regs.gpr[5] = RAM[vm].guest_kernel_context(0) as u64;
            cpu.generation = pid;
        }
    }
    Some(())
}

fn finish_exec_group(hw: &vmx::VmxHardware, cpu: &mut vmx::VirtualCpu, id: usize, result: Option<()>) -> Option<()> {
    if DOMAIN_KINDS[vm_index(id)] == DomainKind::Process(LaunchGrants::EXEC_GROUP) && (!cpu.alive || result.is_none()) {
        // The worker may already be reading the pipes or waiting for this PID.
        let vm = vm_index(id);
        let status = VM_SCHEDULES[vm].exit_code.load(Ordering::Acquire);
        let clean_exit = result.is_some() && !cpu.alive && status <= u8::MAX.into();
        if guest_memory_layout::EXEC_THREADS > 1 {
            for helper in &RESERVED_HELPERS[RESERVED_GROUPS.ranges[vm].clone()] {
                helper.wait(|thread| thread.alive = false);
            }
            VCPU_SCHEDULES[id].cursor.store(0, Ordering::Relaxed);
        }
        if clean_exit {
            // This role has one vCPU. Its queue claim stays held while its
            // process RAM and VMCS are restored. The worker cannot submit
            // a new exec until it observes the exec slot released below.
            let _stopped = VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
            let (_, pointer) =
                initialize_image(vm, guest_memory::launch_packet_limits::EXEC, true)?;
            let quantum = VM_SCHEDULES[vm].quantum.load(Ordering::Relaxed);
            cpu.init(
                hw,
                pointer,
                Some(0),
                vmx::VmEntry::Supervisor((
                    guest_memory::GUEST_KERNEL_ENTRY as u64,
                    guest_memory::GUEST_KERNEL_STACK_TOP as u64,
                )),
                quantum,
            )?;
            cpu.regs.gpr[5] = RAM[vm].guest_kernel_context(0) as u64;
            cpu.generation = 1;
            VM_SCHEDULES[vm].executable.store(usize::MAX, Ordering::Relaxed);
            let endpoint = DomainKind::Process(LaunchGrants::EXEC_GROUP).application_endpoint_index()?;
            thread_group(vm).wait(|g| {
                *g = thread_group::ThreadGroup::with_rpc_endpoints(
                    endpoint,
                    guest_memory_layout::EXEC_THREADS,
                    RAM[vm_index(id)].rpc_endpoints(),
                );
                g.syscall().select_file_table(endpoint)
            })?;
            VM_SCHEDULES[vm].exit_code.store(u32::MAX, Ordering::Relaxed);
        }
        let owner = handoff(vm_index(id)).lease.state();
        let child_status = if status == u32::MAX {
            128
        } else {
            status as u8
        };
        if owner == ForkState::ExecutingChild {
            let VmId(fork) = reserved_process(vm_index(id), LaunchGrants::FORK_GROUP)?;
            cpu_storage(QUEUE_BASES[fork])?.wait(|_| {
                thread_group(fork).wait(|fork_vm| fork_vm.retire_group());
                handoff(vm_index(id)).group.retire();
                RAM[fork]
                    .rpc_endpoints()
                    .socket_endpoint(guest_memory_layout::core_thread_endpoint_index(0))?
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
                ForkState::Vforking(parent) if DOMAIN_KINDS[vm_index(parent)] == DomainKind::Process(LaunchGrants::FORK_GROUP) => thread_group(vm_index(parent)),
                ForkState::Idle | ForkState::Vforking(_) | ForkState::ExecutingChild
                    | ForkState::ExecutingManagedProcess => return None,
            };
            parent.wait(|g| g.finish_exec(child_status))?;
        }
        handoff(vm_index(id)).lease.finish(clean_exit);
        if owner == ForkState::ExecutingManagedProcess {
            if guest_memory_layout::LAUNCH.container {
                let endpoint = guest_memory_layout::exec_thread_endpoint_index(0);
                RAM[vm]
                    .rpc_endpoints()
                    .socket_endpoint(endpoint)?
                    .socket_control()
                    .exited_generation
                    .fetch_add(1, Ordering::Release);
            }
            let result = if clean_exit { status } else { EXEC_FAULTED };
            handoff(vm).managed_status.store(result, Ordering::Release);
            serial_progress_log::record(b"health", vm, result);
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
                guest_memory::GUEST_KERNEL_ENTRY as u64,
                guest_memory::GUEST_KERNEL_STACK_TOP as u64,
            )),
            VM_SCHEDULES[id].quantum.load(Ordering::Relaxed),
        )?;
        cpu.regs.gpr[5] = RAM[id].guest_kernel_context(0) as u64;
        cpu.generation = pid;
        VM_SCHEDULES[id].exit_code.store(u32::MAX, Ordering::Relaxed);
        THREADS.wait(|group| publish_thread_contexts(group));
    }
    Some(())
}

const NAMESPACE_BASE: usize = 6;
const MEMORY_BASE: usize = DEVICE_HANDLE + 1;
const _: () =
    assert!(MEMORY_BASE + guest_memory::PAGE_POOLS <= guest_memory_layout::FORK_VM_SCHEDULE);
const PEER_ENDPOINTS: usize = guest_memory_layout::PEER_ENDPOINTS;
const MANAGER_HANDLES: usize =
    guest_memory_layout::REPLY_END + guest_memory_layout::COMPANION_SERVICE as usize;
const _: () = assert!(MANAGER_HANDLES <= 1 << 24);
// An assigned process VM keeps its owner across fork, exec and VM-slot reuse.
static CONTAINER_OWNER: [ContainerMembership; VM_COUNT] = [const { ContainerMembership::empty() }; VM_COUNT];
fn reserved_process(source: usize, grant: LaunchGrants) -> Option<VmId> {
    grant.unique_vm(&DOMAIN_KINDS, |vm| same_container(source, vm)).map(VmId)
}

fn same_container(source: usize, destination: usize) -> bool {
    let owner = CONTAINER_OWNER[source].owner();
    owner.is_some() && owner == CONTAINER_OWNER[destination].owner()
}

fn initialize_image(i: usize, argument: u64, reload: bool) -> Option<(usize, u64)> {
    let role = DOMAIN_KINDS[i];
    let kind = match role {
        DomainKind::Process(LaunchGrants::EXEC_GROUP) => 2,
        DomainKind::Process(LaunchGrants::FORK_GROUP) if handoff(i).group.uses_exec_image() => 2,
        DomainKind::Process(LaunchGrants { fork_vm: Some(fork_vm), .. }) => match fork_vm_parent(fork_vm) {
            Some(DomainKind::Process(LaunchGrants::FORK_GROUP) | DomainKind::Process(LaunchGrants::EXEC_GROUP)) => 2,
            Some(DomainKind::Process(LaunchGrants { fork_vm: Some(parent), .. })) => FORK_VMS[parent].image.load(Ordering::Relaxed).max(1),
            _ => 1,
        },
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => 1,
    };
    let launch = match role {
        DomainKind::Process(LaunchGrants { image: Some(grant), .. }) => process_image(grant.layout_index).launch,
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => None,
    };
    let image = if let Some((_, path)) = launch {
        if argument != guest_memory::launch_packet_limits::EXEC {
            return None;
        }
        RAM[i].image_executable(path)?
    } else if i >= UPSTREAM_PROCESS && role == DomainKind::Service {
        service_image(i)?
    } else if role.image_budget().is_some() {
        if argument != guest_memory::launch_packet_limits::MAIN {
            return None;
        }
        IMAGES[LINUX_ID]
    } else if role.fork_vm_index().is_some_and(is_application_fork_vm) {
        let fork_vm = i.checked_sub(ORIGINAL_VMS)?;
        let inherited = match fork_vm_parent(fork_vm) {
            Some(DomainKind::Process(LaunchGrants { fork_vm: Some(parent), .. })) => FORK_VMS[parent].executable.load(Ordering::Relaxed),
            Some(DomainKind::Process(LaunchGrants::APPLICATION | LaunchGrants::EXEC_GROUP)) =>
                VM_SCHEDULES[fork_vm_parent_vm(fork_vm)?].executable.load(Ordering::Relaxed),
            None => usize::MAX,
            _ => return None,
        };
        FORK_VMS[fork_vm].executable.store(inherited, Ordering::Relaxed);
        if let Some(path) = guest_memory::workload::EXECUTABLES.get(inherited) {
            RAM[i].image_executable(path.as_bytes())?
        } else if kind == 2 {
            RAM[i].image_executable(guest_memory::workload::EXEC_PROGRAM_PATH.as_bytes())?
        } else {
            IMAGES[LINUX_ID]
        }
    } else if guest_memory_layout::LAUNCH.has_fork_pool() && role.fork_vm_index().is_some() {
        let fork_vm = i.checked_sub(ORIGINAL_VMS)?;
        let image = process_image(guest_memory_layout::fork_vm_bank(fork_vm));
        let (programs, initial, leader) = (image.programs, image.initial_path(), &image.executable);
        let inherited = match fork_vm_parent(fork_vm) {
            Some(DomainKind::Process(LaunchGrants { fork_vm: Some(parent), .. })) => FORK_VMS[parent].executable.load(Ordering::Relaxed),
            Some(DomainKind::Process(LaunchGrants { image: Some(_), .. })) | None => leader.load(Ordering::Relaxed),
            _ => return None,
        };
        FORK_VMS[fork_vm].executable.store(inherited, Ordering::Relaxed);
        let path = programs
            .get(inherited)
            .map(|s| s.as_bytes())
            .unwrap_or(initial);
        RAM[i].image_executable(path)?
    } else if kind == 1 {
        IMAGES[i.min(LINUX_ID)]
    } else {
        let path = guest_memory::workload::FORK_PROGRAMS.iter().find(|(_, tag)| *tag == kind)?.0;
        RAM[i].image_executable(path.as_bytes())?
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
    initialize_address_space(i, argument, |ept, ram, role| {
        if reload {
            ept.reload_process(ram, role, image)
        } else {
            ept.init(ram, role, image)
        }
    })
}

fn initialize_address_space(
    i: usize,
    argument: u64,
    load: impl FnOnce(&mut ExtendedPageTable, &guest_memory::GuestRam, DomainKind) -> Option<usize>,
) -> Option<(usize, u64)> {
    let role = DOMAIN_KINDS[i];
    let (size, pointer) = EPTS[i].wait(|ept| {
        let size = load(ept, &RAM[i], role)?;
        Some((size, ept.pointer()))
    })?;
    check_tables(i);
    if role.uses_guest_kernel() {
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
    let role = DOMAIN_KINDS[i];
    cpu_storage(id)?.with(|cpu| {
        cpu.init(
            hw,
            pointer,
            role.uses_guest_kernel().then_some(id - QUEUE_BASES[i]),
            if role.uses_guest_kernel()
                && !matches!(role, DomainKind::Process(LaunchGrants::FORK_GROUP) | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }))
                && id == QUEUE_BASES[i]
            {
                vmx::VmEntry::Supervisor((
                    guest_memory::GUEST_KERNEL_ENTRY as u64,
                    guest_memory::GUEST_KERNEL_STACK_TOP as u64,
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
                .store(u16::try_from(table).ok()?, Ordering::Release);
        }
        if role.uses_guest_kernel()
            && !matches!(role, DomainKind::Process(LaunchGrants::FORK_GROUP) | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }))
            && id == QUEUE_BASES[i]
        {
            cpu.regs.gpr[5] = RAM[i].guest_kernel_context(0) as u64;
        }
        cpu.generation = if role.image_budget().is_some()
            || id == LINUX_ID
            || role.uses_guest_kernel()
                && !matches!(role, DomainKind::Process(LaunchGrants::FORK_GROUP) | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }))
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
// Only the boot CPU receives the BAR. Keep the DMA tables permanently pinned,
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
    let role = DOMAIN_KINDS[vm_index(id)];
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
    if role == DomainKind::Process(LaunchGrants::FORK_GROUP) && handoff(vm_index(id)).group.take_first_entry() {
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
            DomainKind::Process(LaunchGrants { image: Some(_), .. }) | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. })
        ) || role == DomainKind::Process(LaunchGrants::EXEC_GROUP) && guest_memory_layout::EXEC_THREADS > 1
            || role == DomainKind::Process(LaunchGrants::FORK_GROUP)
                && guest_memory_layout::CORE_THREADS > 1
                && handoff(vm_index(id)).group.has_exec_parent())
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
            // The boot CPU keeps scanning. Only placements that may
            // sleep through publication need a doorbell from the sender.
            if rpc_endpoint.park_for_reply(affinity(id) & 1 != 0) {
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

fn record_vm_exit(id: usize, cpu_index: usize, reason: u64) -> Option<()> {
    let current_vm = vm_index(id);
    let role = DOMAIN_KINDS[vm_index(id)];
    const CONTROL_REGISTER_EXIT: u64 = 28;
    if PROFILE && reason == CONTROL_REGISTER_EXIT {
        EXIT_PAGES[id].control_register(vmx::read(vmcs_fields::EXIT_QUALIFICATION)?);
    }
    if LAUNCH.monitor_serial && role == DomainKind::Process(LaunchGrants::SHARED_POOL) {
        static EXITS: AtomicU64 = AtomicU64::new(0);
        let sample = EXITS.fetch_add(1, Ordering::Relaxed) + 1;
        if sample <= 4 || sample.is_power_of_two() {
            serial_progress_log::record(b"vmexit", current_vm, reason as u32);
        }
    }
    if DIAGNOSTIC {
        if cpu_index >= u32::BITS as usize { return Some(()); } // Legacy diagnostic records only the low word.
        // CPU lock covers this vCPU’s mask. Record an actual VM run, after exit.
        let addr = guest_memory_layout::TEST_REPORT + 160 + id * 4;
        let mut bytes = [0; 4];
        RAM[1].read(addr, &mut bytes);
        let seen = u32::from_le_bytes(bytes);
        if seen & (1 << cpu_index) == 0 {
            if id < FORK_VM_QUEUE_BASE {
                RAM[1].write(addr, &(seen | (1 << cpu_index)).to_le_bytes());
            }
        }
    }
    Some(())
}

fn handle_guest_kernel_exit(cpu: &mut vmx::VirtualCpu, id: usize, reason: u64, thread_index: usize, guest_ticks: Option<u64>) -> Option<bool> {
    let ram = &RAM[vm_index(id)];
    let threads = thread_group(vm_index(id));
    if PROFILE && reason == CPUID_EXIT {
        EXIT_PAGES[id].helper(cpu.regs.gpr[0]);
    }
    if reason == CPUID_EXIT
        && cpu.regs.gpr[0] == u64::from(guest_kernel_local_syscalls::CLOCK_SAMPLE)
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
                CopyOp::Output => ram.copy_guest_kernel_output(thread_index, a, b, arg as usize).then_some(0),
                CopyOp::ExchangeWord => guest_kernel_local_syscalls::exchange_user(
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
        if let Some(fix) = guest_kernel_local_syscalls::copy_fixup(
            guest_memory::GUEST_KERNEL_IMAGE,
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
    let role = DOMAIN_KINDS[vm_index(id)];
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
    if ring3 && role.uses_guest_kernel() && reason == 48 && {
        let address = vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? as usize;
        let access = vmx::read(vmcs_fields::EXIT_QUALIFICATION)?;
        threads.wait(|_| {
            let handled = (access & 7 == 4 && ram.sparse_fetch(address))
                || match role {
                    DomainKind::Process(LaunchGrants::APPLICATION) => ram.code_fault(address, access),
                    DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }) => ram.seal_callback(address, access),
                    DomainKind::ResourceManager | DomainKind::Service
                        | DomainKind::NicDriver | DomainKind::Process(_) => false,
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
    cpu_index: usize,
    ept_seen: &mut guest_memory::EptGeneration,
) -> Option<()> {
    let role = DOMAIN_KINDS[vm_index(id)];
    let (thread_index, expected_tid) = context;
    let ram = &RAM[vm_index(id)];
    let threads = thread_group(vm_index(id));
    let started = guest_memory_layout::EXEC_CHILD && handoff(vm_index(id)).lease.started();
    if role == DomainKind::Process(LaunchGrants::EXEC_GROUP) && !started {
        return Some(());
    }
    if role == DomainKind::Process(LaunchGrants::FORK_GROUP)
        && handoff(vm_index(id)).lease.state() == ForkState::ExecutingChild
        && !handoff(vm_index(id)).group.has_exec_parent()
    {
        return Some(());
    }
    // Two containers may schedule distinct VMs with the same service role.
    let current_vm = vm_index(id);
    let changed_vm = *previous != Some(current_vm);
    // Spin at most once per submitted syscall. This queue claim owns the
    // vCPU, but holds neither the thread-group lock nor a translation permit.
    if let Some(endpoint) = cpu.spin_reply.take() {
        if affinity(1) & !(1 << cpu_index) != 0 {
            let rpc_endpoint = ram.rpc_endpoints().socket_endpoint(endpoint)?;
            let start = tsc_ticks::read();
            let budget = tsc_ticks::ticks_for_us(40);
            while !rpc_endpoint.unread() && tsc_ticks::read().wrapping_sub(start) < budget {
                core::hint::spin_loop();
            }
        }
    }
    let translations = &VM_SCHEDULES[vm_index(id)].translations;
    let Some(permit) = translations.enter(cpu_index) else {
        return Some(());
    };
    // A CPU can claim a turn just before the manager suspends this slot.
    // Recheck under the same gate that serializes suspension with guest entry.
    if !VCPU_SCHEDULES[id].admission.runnable() || fork_vm_draining(role) {
        return Some(());
    }
    if role.uses_guest_kernel() {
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
            && role == DomainKind::Process(LaunchGrants::APPLICATION)
            && id == LINUX_ID
            && RUN_START.load(Ordering::Relaxed) == 0
        {
            RUN_START.store(elapsed_ms()?.saturating_add(1), Ordering::Relaxed);
        }
    } else {
        cpu.select()?;
    }
    refresh_translations(ram, ept_seen)?;
    let guest_start = role.uses_guest_kernel().then(tsc_ticks::read);
    let (reason, ring3) = cpu.run(hw, changed_vm)?;
    let elapsed = guest_start.map(|start| tsc_ticks::read().saturating_sub(start));
    let forwarded = role.uses_guest_kernel()
        && !ring3
        && reason == CPUID_EXIT
        && vmx::read(vmcs_fields::GUEST_RIP)? == guest_memory::GUEST_KERNEL_ENTRY as u64 + 144;
    if forwarded {
        vmx::forward_syscall(cpu.regs.gpr[2], cpu.regs.gpr[10])?;
    }
    let ring3 = ring3 || forwarded;
    let syscall_route = forwarded.then(|| exit_route(cpu.regs.gpr[0], cpu.regs.gpr[4]));
    let guest_ticks = elapsed
        .and_then(|ticks| threads.wait(|group| group.charge_guest(thread_index, thread_group::ThreadId(cpu.generation), ticks)));
    *previous = Some(current_vm);
    record_vm_exit(id, cpu_index, reason)?;
    // Host interrupts and preemption may interrupt the initial guest IRET frame.
    let in_guest_kernel = !ring3 && role.uses_guest_kernel() && {
        let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
        (guest_memory::GUEST_KERNEL_ENTRY..guest_memory::GUEST_KERNEL_ENTRY + guest_memory::PAGE).contains(&rip)
    };
    if in_guest_kernel && handle_guest_kernel_exit(cpu, id, reason, thread_index, guest_ticks)? {
        return Some(());
    }
    if CHECK_TABLES && ring3 && role.uses_guest_kernel() {
        assert_eq!(
            vmx::read(vmcs_fields::GUEST_CR3)?,
            guest_memory::guest_page_tables::PROCESS_ROOT as u64
        );
    }
    drop(permit);
    let exit = GuestExit { id, thread_index, reason, ring3, in_guest_kernel, syscall_route, started };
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
    in_guest_kernel: bool,
    syscall_route: Option<SyscallRoute>,
    started: bool,
}

impl GuestExit {
    // The entry permit has been dropped before this method can stop peers.
    fn dispatch(self, cpu: &mut vmx::VirtualCpu, device: Option<&mut I350Device>) -> Option<()> {
        let Self { id, thread_index, reason, ring3, syscall_route, started, .. } = self;
        let role = DOMAIN_KINDS[vm_index(id)];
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
        let page_fault = role.uses_guest_kernel()
            && ring3
            && reason == 0
            && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == USER_PAGE_FAULT;
        let mut peers = 0;
        let _exclusive = (role.uses_guest_kernel()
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
        if forwarded && syscall_route != Some(SyscallRoute::GuestKernel) {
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
        exclusive: Option<cpu_rendezvous::RendezvousPermit<'_>>) -> Option<()> {
        let Self { id, reason, ring3, in_guest_kernel, .. } = self;
        let role = DOMAIN_KINDS[vm_index(id)];
        let ram = &RAM[vm_index(id)];
        // A migrating vCPU must continue the same virtual clock.
        if ring3
            && matches!(
                role,
                DomainKind::Process(LaunchGrants::APPLICATION)
                    | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. })
                    | DomainKind::Process(LaunchGrants::FORK_GROUP)
                    | DomainKind::Process(LaunchGrants::EXEC_GROUP)
                    | DomainKind::Process(LaunchGrants { image: Some(_), .. })
            )
            && reason == RDTSC_EXIT
            && ram.has_image_files()
        {
            return exit_dispatch::rdtsc(&mut cpu.regs, &VM_SCHEDULES[vm_index(id)].last_tsc);
        }
        if ring3 && reason == CPUID_EXIT {
            // Applications see only the Linux CPU model. Guest kernel calls
            // have already been dispatched at their ring-0 entry points.
            if role.uses_guest_kernel() {
                return exit_dispatch::linux_cpuid(&mut cpu.regs);
            }
            if handle_component_call(cpu, id, device)? {
                return Some(());
            }
        }
        if ring3
            && (reason == 12
                || (reason == 0 && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == 0x8000_0b0d))
            && park_waiter(id)?
        {
            return Some(());
        }
        if (ring3 || in_guest_kernel) && exit_dispatch::interrupt(reason)? {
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
    let right_table = &RIGHT_TABLES[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let vm = vm_index(id);
    let access = match op & !HANDLE_MASK {
        MAP_READ => Some(false),
        MAP_WRITE => Some(true),
        _ => None,
    };
    // Close admission before checking the handle. An authorized call
    // and its EPT update are serialized against right revocation.
    let handle = u64::from(op & HANDLE_MASK);
    if cpu.regs.gpr[2] != 0
        || !right_table.wait(
            |s| matches!(s.get(handle), Some(GrantRight::Page { vm: VmId(owner), .. }) if owner == vm),
        )
    {
        cpu.regs.gpr[..4].copy_from_slice(&[u64::from(u32::MAX), 0, 0, 0]);
        return vmx::advance();
    }
    let _closed = VM_SCHEDULES[vm].translations.stop(start_application_processors::kick);
    let ok = right_table.wait(|s| match s.get(handle) {
        Some(GrantRight::Page { vm: VmId(owner), index }) if owner == vm => {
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
    let right_table = &RIGHT_TABLES[vm_index(id)];
    let accepted = right_table
        .wait(|space| {
            let GrantRight::Retire(VmId(target)) = space.get(cpu.regs.gpr[2])? else {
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
    let right_table = &RIGHT_TABLES[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let handled = right_table.wait(|space| {
        match space.get(cpu.regs.gpr[2]) {
            Some(GrantRight::Signal(VmId(target))) => BELLS.ring(*QUEUE_BASES.get(target)?),
            Some(GrantRight::Reply { endpoint_index, vcpu }) => {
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
    let right_table = &RIGHT_TABLES[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    let parked = right_table.wait(|space| {
        if space.get(0) != Some(GrantRight::Wait) {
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

fn handle_component_call(cpu: &mut vmx::VirtualCpu, id: usize, device: Option<&mut I350Device>) -> Option<bool> {
    let role = DOMAIN_KINDS[vm_index(id)];
    let right_table = &RIGHT_TABLES[vm_index(id)];
    let op = cpu.regs.gpr[0] as u32;
    if matches!(op & !HANDLE_MASK, MAP_READ | MAP_WRITE | UNMAP) {
        handle_mapping_call(cpu, id, op)?;
    } else if op == guest_memory_layout::WAIT_FOR_REQUEST_LEAF && role == DomainKind::Service {
        vmx::advance()?;
        RAM[vm_index(id)].rpc_endpoints().wait_for_request();
    } else if op == guest_memory_layout::IDLE_UNTIL_TICK_LEAF && !role.uses_guest_kernel() {
        let endpoints = RAM[vm_index(id)].rpc_endpoints();
        if endpoints.poll_wait(role).is_none() { return Some(false); }
        vmx::advance()?;
        if tsc_ticks::clock(1).is_some() && endpoints.park_poller(role) {
            BELLS.tick();
        }
    } else if role == DomainKind::Service && op == guest_memory_layout::RANDOM_WORD_LEAF {
        exit_dispatch::random_word(&mut cpu.regs)?;
    } else if op == guest_memory_layout::RETIRE_LEAF {
        handle_retirement_call(cpu, id)?;
    } else if op == guest_memory_layout::DOORBELL_LEAF && ring_doorbell(cpu, id)? {
        vmx::advance()?;
    } else if op == nic_driver_calls::LEAF && right_table.wait(|space| space.get(0)) == Some(GrantRight::Device) {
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

// The caller has stopped sibling vCPUs. A fault must follow the same
// cancellation and wait-status protocol as a signal sent by another process.
fn terminate_faulted_child(
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    fork_vm: usize,
    signal: FatalSignal,
    exclusive: Option<cpu_rendezvous::RendezvousPermit<'_>>,
) -> Option<()> {
    // Keep the VM pinned if another process still names it as parent.
    let has_children = (0..guest_memory_layout::FORK_VM_COUNT)
        .any(|n| fork_vm_parent_vm(n) == Some(vm_index(id)));
    if !has_children {
        // The leader drains outstanding RPCs on later turns. Preserve a racing SIGKILL.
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
    Some(())
}

fn handle_unexpected_exit(cpu: &mut vmx::VirtualCpu, id: usize, reason: u64, ring3: bool, exclusive: Option<cpu_rendezvous::RendezvousPermit<'_>>) -> Option<()> {
    let role = DOMAIN_KINDS[vm_index(id)];
    let ram = &RAM[vm_index(id)];
    if DIAGNOSTIC {
        if let Some(fork_vm) = role.fork_vm_index() {
            RAM[1].write(fork_vm_report(fork_vm) + 24, &(1 + reason).to_le_bytes());
        }
    }
    if DIAGNOSTIC
        && matches!(
            role,
            DomainKind::Process(LaunchGrants::APPLICATION) | DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }) | DomainKind::Process(LaunchGrants::FORK_GROUP) | DomainKind::Process(LaunchGrants::EXEC_GROUP)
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
    if reason == 48 && LAUNCH.monitor_serial {
        serial_progress_log::record(
            b"fault-page",
            vm_index(id),
            (vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? >> 12) as u32,
        );
    }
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
    if let Some(fork_vm) = role.fork_vm_index() {
        let info = if reason == 0 { vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? } else { 0 };
        if let Some(signal) = FatalSignal::from_unhandled_exit(ring3, reason, info) {
            if reason == 0 {
                let vector = u32::from(info as u8);
                serial_progress_log::record(b"exception", vm_index(id), (vector << 16) | signal as u32);
            } else {
                serial_progress_log::record(b"fault", vm_index(id), reason as u32);
            }
            return terminate_faulted_child(cpu, id, fork_vm, signal, exclusive);
        }
    }
    serial_progress_log::record(b"fault", vm_index(id), reason as u32);
    // A privilege failure or unsupported exit retires only this guest.
    cpu.alive = false;
    if role == DomainKind::NicDriver {
        pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
    }
    Some(())
}
