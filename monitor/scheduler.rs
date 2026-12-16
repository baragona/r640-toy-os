#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Core scheduler and VM-exit loop: launches VMs, runs vCPUs on each core,
// dispatches exits (syscalls, hypercalls, faults), and handles fork/exec/exit.
use crate::guest_memory_layout::ProcessBinding;
use super::{
    capabilities::{self, BankReservation, CapabilityRight, CapabilityTable, EndpointIndex, VmId},
    core_rendezvous, exec_arguments,
    exit_dispatch::{self, CPUID_EXIT, PAUSE_EXIT, RDTSC_EXIT, TIMER_EXIT},
    fork_state::{ForkLease, ForkState},
    forwarded_linux_syscalls::{self, exit_route, SyscallRoute},
    guest_memory::{self, ExtendedPageTable, GuestRam, PageTable},
    guest_memory_layout::{
        self, is_application_fork_vm, ComponentKind, DIAGNOSTIC, RPC_ENDPOINT_BASE, PEER_RPC_ENDPOINT_HANDLE, HAS_FORK_GROUP,
        FILE_RECOVERY_TEST, FORK_VM_PROGRAMS,
    },
    i350_mmio_grant::I350Device,
    monitor_lock::MonitorLock,
    nic_driver_calls, pci_configuration,
    resource_manager_calls::{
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
// The exec process retains table 3; its own fork uses table 2 on endpoint 3.
static EXEC_GROUP_HAS_CHILD: AtomicBool = AtomicBool::new(false);
// Different parents can allocate the same numeric PID. Force the destination
// VMCS to load its saved user state on the first turn of every new child.
static FORK_FIRST_ENTRY: AtomicBool = AtomicBool::new(false);
static FORK_IMAGE_IS_EXEC: AtomicBool = AtomicBool::new(false);
static FORK_GROUP_EXEC_PID: AtomicU32 = AtomicU32::new(0);
const RESTART_ON_TEMPFAIL: bool =
    matches!(option_env!("LINUX_RESTART_ON_TEMPFAIL"), Some(v) if matches!(v.as_bytes(), b"1"));
const _: () = assert!(!RESTART_ON_TEMPFAIL || HAS_FORK_GROUP);
static RESTART_REQUESTED: AtomicBool = AtomicBool::new(false);
const SSH: bool = matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"dropbearmulti");
const BASE_COMPONENTS: [ComponentKind; 5] = [
    if guest_memory_layout::EXEC_CHILD {
        ComponentKind::Process(ProcessBinding::ExecGroup)
    } else if FILE_RECOVERY_TEST {
        ComponentKind::Process(ProcessBinding::Dedicated(crate::guest_memory_layout::RESERVED_EXEC_ENDPOINT))
    } else {
        ComponentKind::RequestHandler
    },
    ComponentKind::Service,
    if guest_memory_layout::PRIVATE_ETHERNET {
        ComponentKind::Process(ProcessBinding::Peer)
    } else {
        ComponentKind::NicDriver
    },
    if guest_memory_layout::PRIVATE_ETHERNET {
        ComponentKind::Service
    } else if HAS_FORK_GROUP {
        ComponentKind::Process(ProcessBinding::ForkGroup)
    } else if SSH {
        ComponentKind::Process(ProcessBinding::StreamWriter)
    } else if FILE_RECOVERY_TEST {
        ComponentKind::Process(ProcessBinding::Dedicated(crate::guest_memory_layout::AUXILIARY_ENDPOINT))
    } else {
        ComponentKind::AuxiliaryHandler
    },
    ComponentKind::Process(ProcessBinding::Application),
];
const ORIGINAL_VMS: usize = BASE_COMPONENTS.len();
const UPSTREAM_PROCESS: usize = ORIGINAL_VMS + guest_memory_layout::FORK_VM_COUNT;
const COMPANION_PROCESS: usize = UPSTREAM_PROCESS + 2;
const EXTRA_VMS: usize = 2 * guest_memory_layout::ADDITIONAL_PROCESSES;
const VM_COUNT: usize = UPSTREAM_PROCESS + EXTRA_VMS;
const COMPONENTS: [ComponentKind; VM_COUNT] = {
    let mut components = [ComponentKind::Process(ProcessBinding::Application); VM_COUNT];
    let mut i = 0;
    while i < VM_COUNT {
        components[i] = match i {
            _ if i >= UPSTREAM_PROCESS && (i - UPSTREAM_PROCESS) % 2 == 0 => ComponentKind::Process(ProcessBinding::Upstream),
            _ if i >= UPSTREAM_PROCESS => ComponentKind::Service,
            _ if i < ORIGINAL_VMS => BASE_COMPONENTS[i],
            _ => ComponentKind::Process(ProcessBinding::ForkVm(i - ORIGINAL_VMS)),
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
    } else if FILE_RECOVERY_TEST || HAS_FORK_GROUP {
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
    matches!(option_env!("SYSCALL_EXITS"), Some(s) if matches!(s.as_bytes(), b"1"));
const _: () = assert!(
    !PROFILE || matches!(option_env!("MONITOR_SERIAL"), Some(s) if matches!(s.as_bytes(), b"1"))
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
static PEER_THREADS: MonitorLock<thread_group::ThreadGroup> =
    MonitorLock::new(thread_group::ThreadGroup::with_rpc_endpoints(
        0,
        guest_memory_layout::PEER_THREAD_CAPACITY,
        &guest_memory::PEER_ENDPOINTS,
    ));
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
            guest_memory_layout::PROCESS_LAYOUTS[index].threads,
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
fn process_index(vm: usize) -> usize {
    (vm - UPSTREAM_PROCESS) / 2
}
static AUXILIARY_THREADS: MonitorLock<thread_group::ThreadGroup> = MonitorLock::new(
    thread_group::ThreadGroup::with_endpoint(guest_memory_layout::AUXILIARY_ENDPOINT, 1),
);
static FORK_THREADS: MonitorLock<thread_group::ThreadGroup> = MonitorLock::new(
    thread_group::ThreadGroup::child_group(ComponentKind::Process(ProcessBinding::ForkGroup).application_endpoint_index().unwrap()),
);
static EXEC_GROUP_THREADS: MonitorLock<thread_group::ThreadGroup> =
    MonitorLock::new(thread_group::ThreadGroup::with_endpoint(
        guest_memory_layout::exec_thread_endpoint_index(0),
        guest_memory_layout::EXEC_THREADS,
    ));
// A workload exit publishes its status before its final vCPU retires.
static EXIT_CODES: [AtomicU32; COMPONENTS.len()] = [const { AtomicU32::new(u32::MAX) }; COMPONENTS.len()];
static TRANSLATIONS: [core_rendezvous::CoreRendezvous; VM_COUNT] =
    [const { core_rendezvous::CoreRendezvous::new() }; VM_COUNT];
static RAM: [GuestRam; VM_COUNT] = {
    let mut guests = [const { GuestRam::new() }; VM_COUNT];
    if guest_memory_layout::PRIVATE_ETHERNET {
        guests[2] = GuestRam::with_rpc_endpoints(peer_image::FILES, &guest_memory::PEER_ENDPOINTS);
        guests[3] = GuestRam::with_rpc_endpoints(&[], &guest_memory::PEER_ENDPOINTS);
    }
    if guest_memory_layout::PEER_FORK {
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
// VM memory and device ownership are initialized before a core enters this loop.
static REPLY_HINTS: [ReplyHint; VCPUS] = [const { ReplyHint::new() }; VCPUS];
const BELL_BANKS: usize = (VCPUS + 1).div_ceil(run_queue::DOORBELLS_PER_WORD);
static BELLS: VcpuDoorbells<BELL_BANKS> = VcpuDoorbells::new();
// The thread-group lock serializes parking and waking. The timer only
// uses this published hint to decide which groups to visit.
static FUTEX_STATE: [WaitHint; VCPUS] = [const { WaitHint::new() }; VCPUS];
const CHECK_TABLES: bool =
    matches!(option_env!("CHECK_GUEST_TABLES"), Some(v) if matches!(v.as_bytes(), b"1"));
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
static FORK_VM_SIGNAL: [AtomicU64; guest_memory_layout::FORK_VM_COUNT] =
    [const { AtomicU64::new(0) }; guest_memory_layout::FORK_VM_COUNT];

static PROCESS_PARENTS: [ParentBinding; guest_memory_layout::FORK_VM_COUNT] =
    [const { ParentBinding::new() }; guest_memory_layout::FORK_VM_COUNT];

// Root VM plus one, inherited at fork rather than following a parent
// slot that could have been released or recycled since the fork.
static FORK_VM_TREE: [AtomicUsize; guest_memory_layout::FORK_VM_COUNT] =
    [const { AtomicUsize::new(0) }; guest_memory_layout::FORK_VM_COUNT];

fn process_tree(vm: usize) -> usize {
    match COMPONENTS[vm] {
        ComponentKind::Process(ProcessBinding::ForkVm(index)) => FORK_VM_TREE[index].load(Ordering::Acquire),
        _ => vm + 1,
    }
}

fn fork_vm_parent_vm(index: usize) -> Option<usize> {
    PROCESS_PARENTS[index].vm().filter(|&vm| vm < COMPONENTS.len())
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

fn signal_fork_vm(caller: usize, pid: u64, signal: u64) -> i64 {
    let (pid, group) = match thread_group::fork_vm_target(pid) {
        Ok(target) => target,
        Err(errno) => return errno,
    };
    let in_tree = |index: usize| {
        let target = ORIGINAL_VMS + index;
        caller != target
            && same_container(caller, target)
            && thread_group::tree_signal_target(
                process_tree(caller),
                process_tree(target),
                group,
                pid as u32,
                fork_vm_generation(index).unwrap_or(0),
            )
    };
    let deliver = |parent_vm: usize, exec_parent: Option<usize>| {
        thread_group(parent_vm).wait(|parent| {
            let lookup = if let Some(index) = exec_parent {
                // Exit clears the generation under this same lock. The parent's
                // wait table may already belong to a new process in its old slot.
                if !in_tree(index) {
                    return -3;
                }
                Ok(Some(index))
            } else if caller == parent_vm {
                parent.signal_target(pid as i32, signal == 0 && !group)
            } else {
                let ComponentKind::Process(ProcessBinding::ForkVm(source)) = COMPONENTS[caller] else {
                    return -3;
                };
                if fork_vm_parent_vm(source) != Some(parent_vm) || !same_container(caller, parent_vm)
                {
                    return -3;
                }
                let Some(generation) = fork_vm_generation(source) else {
                    return -3;
                };
                parent
                    .sibling_target(source, generation, pid as i32)
                    .map(Some)
            };
            let index = match lookup {
                Ok(None) => return 0,
                Ok(Some(index)) => index,
                Err(errno) => return errno,
            };
            let target = ORIGINAL_VMS + index;
            if caller == target
                || fork_vm_parent_vm(index) != Some(parent_vm)
                || !same_container(caller, target)
            {
                return -1;
            }
            let Some(generation) = fork_vm_generation(index) else {
                return -3;
            };
            if generation & !guest_memory_layout::EXEC_GENERATION != pid as u32 {
                return -3;
            }
            if group {
                let has_children = PROCESS_PARENTS
                    .iter()
                    .any(|p| p.belongs_to(target, pid as u32));
                if let Err(errno) =
                    thread_group::check_fork_vm_group(&RAM[target], pid, has_children)
                {
                    return errno;
                }
            }
            if signal == 0 {
                return 0;
            }
            if signal == 9 {
                FORK_VM_SIGNAL[index].store(pid, Ordering::Release);
            } else {
                let tag = if signal == thread_group::SIGINT {
                    INTERRUPT_REQUEST
                } else {
                    0
                };
                let mut sender = [0; 4];
                if !RAM[caller].read(RAM[caller].process_ids_address(0), &mut sender) {
                    return -3;
                }
                let sender = u64::from(u32::from_le_bytes(sender));
                if sender >= 1 << (64 - SENDER_SHIFT) {
                    return -22;
                }
                let request = pid | SIGNAL_REQUEST | tag | (sender << SENDER_SHIFT);
                // Coalesce duplicates. Never replace SIGKILL or a committed exit.
                if let Err(old) = FORK_VM_SIGNAL[index].compare_exchange(
                    0,
                    request,
                    Ordering::Release,
                    Ordering::Relaxed,
                ) {
                    if old & SIGNAL_REQUEST != 0 && (old ^ request) & INTERRUPT_REQUEST != 0 {
                        return -11;
                    }
                }
            }
            BELLS.ring(QUEUE_BASES[target]);
            0
        })
    };
    // Consult the common parent without nesting thread-group locks.
    let direct = deliver(caller, None);
    if direct != -3 {
        return direct;
    }
    let ComponentKind::Process(ProcessBinding::ForkVm(source)) = COMPONENTS[caller] else {
        return direct;
    };
    let Some(parent) = fork_vm_parent_vm(source) else {
        return direct;
    };
    let sibling = deliver(parent, None);
    if sibling != -3 || group {
        return sibling;
    }
    // A supervisor can stop a subprocess after its immediate parent dies.
    // Only take the target parent's lock, then revalidate the candidate.
    for index in 0..guest_memory_layout::FORK_VM_COUNT {
        let Some(owner) = fork_vm_parent_vm(index) else {
            continue;
        };
        if owner != caller
            && owner != parent
            && matches!(COMPONENTS[owner], ComponentKind::Process(ProcessBinding::ForkVm(_)))
            && in_tree(index)
        {
            return deliver(owner, Some(index));
        }
    }
    -3
}

// Close both partitions before releasing the translation stop or reporting the
// PID to its parent. An older exit waiting for that stop must be discarded.
fn stop_fork_vm_vcpus(fork_vm: usize) {
    let base = QUEUE_BASES[ORIGINAL_VMS + fork_vm];
    for admission in &ADMISSION[base..base + guest_memory_layout::FORK_VM_VCPU_COUNT] {
        admission.set_context_ready(false);
    }
}

// Preserve terminations when Passenger reuses a short-lived helper's VM slot.
fn publish_fork_vm_termination(fork_vm: usize, status: thread_group::ChildTermination) -> Option<()> {
    // Several process VMs can have the same role but distinct wait queues.
    let parent = thread_group(fork_vm_parent_vm(fork_vm)?);
    parent.wait(|group| {
        FORK_VM_SIGNAL[fork_vm].store(0, Ordering::Release);
        let pid = RAM[ORIGINAL_VMS + fork_vm]
            .rpc_endpoints()
            .socket_endpoint(guest_memory_layout::fork_vm_endpoint_index(
                guest_memory_layout::local_fork_vm(fork_vm),
            ))?
            .socket_control()
            .fork_generation
            .swap(0, Ordering::AcqRel)
            & !guest_memory_layout::EXEC_GENERATION;
        if guest_memory_layout::PEER_FORK {
            RAM[ORIGINAL_VMS + fork_vm]
                .rpc_endpoints()
                .fork_vm_commands
                .get(guest_memory_layout::local_fork_vm(fork_vm))?
                .wait(|cmd| *cmd = guest_memory::CommandLine::new());
        }
        if group.fork_vm_pid_at(fork_vm) == Some(pid as i32) {
            group.fork_vm_terminated(fork_vm, status)?;
        }
        FORK_VM_TREE[fork_vm].store(0, Ordering::Release);
        PROCESS_PARENTS[fork_vm].release();
        Some(())
    })
}

fn report_exit(role: ComponentKind, fault: bool, code: u32, rip: u64) {
    if !DIAGNOSTIC {
        return;
    }
    let source = match role {
        ComponentKind::Process(ProcessBinding::Application) => 0,
        ComponentKind::Process(ProcessBinding::ExecGroup) => 1,
        ComponentKind::Process(ProcessBinding::ForkGroup) => 2,
        ComponentKind::Process(ProcessBinding::ForkVm(fork_vm_index)) => 3 + fork_vm_index,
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
    let _closed = TRANSLATIONS
        .get(vm)?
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
    if FUTEX_STATE[id].parked() && !group.futex_waiting(id - QUEUE_BASES[vm_index(id)]) {
        FUTEX_STATE[id].clear();
        BELLS.ring(id);
    }
}

fn thread_group(vm: usize) -> &'static MonitorLock<thread_group::ThreadGroup> {
    match COMPONENTS[vm] {
        ComponentKind::Process(ProcessBinding::Upstream) => &PROCESS_IMAGES[process_index(vm)].threads,
        ComponentKind::Process(ProcessBinding::Peer) => &PEER_THREADS,
        ComponentKind::Process(ProcessBinding::ForkVm(index)) => &FORK_THREAD_GROUPS[index],
        ComponentKind::Process(ProcessBinding::Application) => &THREADS,
        ComponentKind::Process(ProcessBinding::ExecGroup) | ComponentKind::Process(ProcessBinding::Dedicated(crate::guest_memory_layout::RESERVED_EXEC_ENDPOINT)) => &EXEC_GROUP_THREADS,
        ComponentKind::Process(ProcessBinding::ForkGroup) => &FORK_THREADS,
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
    }
    for (id, state) in FUTEX_STATE.iter().enumerate() {
        // A published reply must eventually run its client even when the
        // notification was missed. Never consume the reply on the timer core.
        if BELLS.is_sleeping(id) {
            let vm = vm_index(id);
            if COMPONENTS[vm].is_process()
                && REPLY_HINTS[id].ready(|endpoint| {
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
static THREAD_CURSORS: [AtomicUsize; VCPUS] = [const { AtomicUsize::new(0) }; VCPUS];
// A forked child must begin with the same ELF layout as its parent before
// copying the mutable pages. Only a monitor-validated exec changes this tag.
static FORK_VM_IMAGE: [AtomicU32; guest_memory_layout::FORK_VM_COUNT] =
    [const { AtomicU32::new(0) }; guest_memory_layout::FORK_VM_COUNT];
// The primary's subprocess can replace itself while holding its single vCPU.
static SUBPROCESS_EXEC_GENERATION: AtomicU32 = AtomicU32::new(0);
static SUBPROCESS_EXECUTABLE: AtomicUsize = AtomicUsize::new(usize::MAX);
static PEER_EXEC_PID: AtomicU32 = AtomicU32::new(0);
static PEER_EXECUTABLE: AtomicUsize = AtomicUsize::new(usize::MAX);
static FORK_VM_EXECUTABLE: [AtomicUsize; guest_memory_layout::FORK_VM_COUNT] =
    [const { AtomicUsize::new(usize::MAX) }; guest_memory_layout::FORK_VM_COUNT];
static FORK_VM_EXEC_PID: [AtomicU32; guest_memory_layout::FORK_VM_COUNT] =
    [const { AtomicU32::new(0) }; guest_memory_layout::FORK_VM_COUNT];
static FORK_THREAD_GROUPS: [MonitorLock<thread_group::ThreadGroup>; guest_memory_layout::FORK_VM_COUNT] =
    [const { MonitorLock::new(thread_group::ThreadGroup::child_group(0)) }; guest_memory_layout::FORK_VM_COUNT];

fn publish_fork_vm_helpers(vm: usize, group: &thread_group::ThreadGroup) {
    if guest_memory_layout::FORK_VM_VCPU_COUNT == 2 {
        let partition = QUEUE_BASES[vm] + 1;
        let ready = run_queue::partition_threads(
            group.live_mask(),
            guest_memory_layout::MAX_THREAD_CONTEXTS,
            1,
            2,
        ) != 0;
        ADMISSION[partition].set_context_ready(ready);
        if ready {
            BELLS.ring(partition);
        }
    }
}

fn publish_thread_contexts(group: &thread_group::ThreadGroup) {
    let live = group.live_mask();
    for (thread_index, admission) in ADMISSION[LINUX_ID..FORK_VM_QUEUE_BASE].iter().enumerate() {
        admission.set_context_ready(live & (1 << thread_index) != 0);
    }
    BELLS.tick();
}

fn run_core(
    hw: &vmx::VmxHardware,
    core: usize,
    mut nic: NicAssignment,
    mut run: impl FnMut(usize, &mut Option<usize>, Option<&mut I350Device>) -> Option<bool>,
) -> Option<()> {
    let mut cursor = 0;
    let mut previous = None;
    let sleeper = (core != 0)
        .then(cpu_tables_and_registers::MonitorSupported::detect)
        .flatten();
    let mut last_tick = 0;
    loop {
        let before = BELLS.epoch.load(Ordering::Acquire);
        if core == 0 {
            if let Some((seconds, nanos)) = tsc_ticks::clock(1) {
                let ms = seconds * 1000 + nanos / 1_000_000;
                if ms != last_tick {
                    last_tick = ms;
                    service_timers(ms);
                }
            }
        }
        let placed = |vm: usize| {
            if vm == MANAGER_BANK {
                return core == 0;
            }
            PLACEMENT[vm].load(Ordering::Acquire) as usize & (1 << core) != 0
        };
        let runnable = |vm, id: usize| {
            if vm == MANAGER_BANK {
                return !BELLS.is_sleeping(id);
            }
            ADMISSION[id].retiring() || (ADMISSION[id].runnable() && !BELLS.is_sleeping(id))
        };
        let ready = run_queue::eligible(&QUEUE_BASES, QUEUE_MASKS, placed, runnable);
        if let Some(turn) = RUN_QUEUE.claim(ready, cursor) {
            let banked = turn.id();
            cursor = banked + 1;
            let vm = banked / usize::BITS as usize;
            let id = QUEUE_BASES[vm] + banked % usize::BITS as usize;
            let Some(turn) = turn.recheck(|_| placed(vm) && runnable(vm, id)) else {
                continue;
            };
            if vm == MANAGER_BANK {
                if MANAGER
                    .wait(|manager| manager.step(hw, previous != Some(MANAGER_BANK), &mut nic))
                    .is_some()
                {
                    turn.yield_now();
                } else if option_env!("MONITOR_SERIAL") == Some("1") {
                    serial_progress_log::record(
                        b"manager-stopped",
                        MANAGER_BANK,
                        vmx::read(vmcs_fields::EXIT_REASON).unwrap_or(u64::MAX) as u32,
                    );
                }
                previous = Some(MANAGER_BANK);
                continue;
            }
            match run(id, &mut previous, nic.device.as_mut()) {
                Some(true) => turn.yield_now(),
                retired => {
                    serial_progress_log::record(b"retired", vm, u32::from(retired.is_none()));
                    // The last queue claimant is the only possible hardware
                    // owner. A failed clear must never publish completion.
                    if guest_memory_layout::PRIVATE_ETHERNET {
                        cpu_storage(id)?.wait(|cpu| cpu.detach())?;
                    }
                    ADMISSION[id].retire();
                    if COMPONENTS[vm] == ComponentKind::Service {
                        RAM[vm].rpc_endpoints().close_ethernet();
                    }
                    let role = COMPONENTS[vm_index(id)];
                    if let Some(endpoint) = role.stream_writer_endpoint() {
                        // The vCPU owns the stream writer. Dropping
                        // its final queue claim must publish EOF on every path.
                        RAM[vm]
                            .rpc_endpoints()
                            .socket_endpoint(endpoint)?
                            .own
                            .writer_closed
                            .store(1, Ordering::Release);
                    }
                    REMAINING[vm].fetch_sub(1, Ordering::AcqRel);
                    BELLS.ring(MANAGER_VCPU);
                    if retired.is_none() {
                        // Re-establish the domain after a failed run.
                        previous = None;
                        if role == ComponentKind::NicDriver {
                            pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
                        }
                    }
                }
            }
        } else if let Some(sleeper) = &sleeper {
            if sleeper.wait_for_store(&BELLS.epoch, before) && DIAGNOSTIC {
                IDLE_RETURNS.fetch_add(1, Ordering::Relaxed);
            }
        } else {
            core::hint::spin_loop();
        }
    }
}
static ADMISSION: [vcpu_lifecycle::VcpuAdmission; VCPUS] =
    [const { vcpu_lifecycle::VcpuAdmission::new() }; VCPUS];
// The manager publishes a backing slot before admission. A retiring queue
// cannot be claimed again, and the slot is withdrawn only after VMCLEAR.
static VMCS_INDEX: [AtomicUsize; VCPUS] = [const { AtomicUsize::new(VCPUS) }; VCPUS];
fn cpu_storage(id: usize) -> Option<&'static MonitorLock<vmx::VirtualCpu>> {
    CPUS.get(VMCS_INDEX.get(id)?.load(Ordering::Acquire))
}
static CPUS: [MonitorLock<vmx::VirtualCpu>; VCPUS] = [const { MonitorLock::new(vmx::VirtualCpu::new()) }; VCPUS];
// Bit N permits execution on logical monitor core N. The NIC is served
// by a core-local MMIO handle on the boot core.
fn affinity(id: usize) -> usize {
    PLACEMENT[vm_index(id)].load(Ordering::Acquire) as usize
}
// Each helper runs under its process's queue claim and detaches before
// that claim can move to another physical core.
static EXEC_PTHREADS: [MonitorLock<vmx::VirtualCpu>; guest_memory_layout::EXEC_THREADS - 1] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; guest_memory_layout::EXEC_THREADS - 1];
const DEDICATED_PEER_HELPERS: usize = if guest_memory_layout::PEER_FORK {
    0
} else {
    guest_memory_layout::PEER_THREAD_CAPACITY.saturating_sub(1)
};
static PEER_PTHREADS: [MonitorLock<vmx::VirtualCpu>; DEDICATED_PEER_HELPERS] =
    [const { MonitorLock::new(vmx::VirtualCpu::new()) }; DEDICATED_PEER_HELPERS];
fn serve_core(core: usize, hw: &vmx::VmxHardware, nic: NicAssignment) -> Option<()> {
    // One generation per EPT on this logical processor. The cache stays
    // on the core when a pooled VMCS moves to another processor.
    let mut ept_seen = [guest_memory::EptGeneration::UNSEEN; COMPONENTS.len()];
    run_core(hw, core, nic, |id, previous, device| {
        cpu_storage(id)?.with(|cpu| {
            // A queue claim grants execution time. The storage lock independently
            // protects the VMCS and its registers from concurrent mutable access.
            if ADMISSION[id].retiring() {
                cpu.alive = false;
                return None;
            }
            if !cpu.alive {
                return Some(false);
            }
            let partition = id - QUEUE_BASES[vm_index(id)];
            if let ComponentKind::Process(ProcessBinding::ForkVm(index)) = COMPONENTS[vm_index(id)] {
                let request = FORK_VM_SIGNAL[index].load(Ordering::Acquire);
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
                    let _stop = TRANSLATIONS[vm_index(id)].stop(start_application_processors::kick);
                    // The prior occupant may have exited while we waited for its peers.
                    if !ADMISSION[id].runnable()
                        || FORK_VM_SIGNAL[index].load(Ordering::Acquire) != request
                    {
                        return Some(true);
                    }
                    let requested = if request & INTERRUPT_REQUEST != 0 {
                        FatalSignal::Interrupt
                    } else {
                        FatalSignal::Terminated
                    };
                    let fatal = if request & SIGNAL_DRAIN != 0 {
                        requested
                    } else if request & SIGNAL_REQUEST == 0 {
                        FatalSignal::Killed
                    } else {
                        let sender = (request >> SENDER_SHIFT) as u32;
                        match FORK_THREAD_GROUPS[index].wait(|group| {
                            group.request_signal(&RAM[vm_index(id)], requested, sender)
                        }) {
                            TermAction::Deferred => break 'signal,
                            TermAction::Consumed => {
                                // A concurrently posted SIGKILL must survive this acknowledgement.
                                let _ = FORK_VM_SIGNAL[index].compare_exchange(
                                    request,
                                    0,
                                    Ordering::Relaxed,
                                    Ordering::Relaxed,
                                );
                                break 'signal;
                            }
                            TermAction::Terminate => {
                                let drain = (request & !SIGNAL_REQUEST) | SIGNAL_DRAIN;
                                if FORK_VM_SIGNAL[index]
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
                    let drained = FORK_THREAD_GROUPS[index].wait(|group| {
                        if !group.drain_on_exit() {
                            return false;
                        }
                        for (_, endpoint) in group.live_endpoints() {
                            RAM[vm_index(id)].rpc_endpoints().set_clock(endpoint, false);
                            if let Some(mail) =
                                RAM[vm_index(id)].rpc_endpoints().socket_endpoint(endpoint)
                            {
                                mail.own.waiting_for_reply.store(0, Ordering::Relaxed);
                            }
                        }
                        group.retire_group();
                        true
                    });
                    if drained {
                        cpu.spin_reply = None;
                        RAM[vm_index(id)].release_shared();
                        stop_fork_vm_vcpus(index);
                        drop(_stop);
                        publish_fork_vm_termination(
                            index,
                            thread_group::ChildTermination::Signal(fatal),
                        )?;
                    }
                    return Some(true);
                }
            }
            let migrates = affinity(id).count_ones() > 1;
            cpu.set_quantum(QUANTA[vm_index(id)].load(Ordering::Acquire));
            let peer = COMPONENTS[vm_index(id)] == ComponentKind::Process(ProcessBinding::Peer);
            let is_upstream = COMPONENTS[vm_index(id)] == ComponentKind::Process(ProcessBinding::Upstream);
            let helpers = if is_upstream {
                let count = guest_memory_layout::PROCESS_LAYOUTS[process_index(vm_index(id))].threads;
                Some((thread_group(vm_index(id)), count))
            } else if peer {
                Some((&PEER_THREADS, guest_memory_layout::PEER_THREAD_CAPACITY))
            } else if id == 0 && guest_memory_layout::EXEC_THREADS > 1 {
                Some((&EXEC_GROUP_THREADS, guest_memory_layout::EXEC_THREADS))
            } else if id == 3
                && guest_memory_layout::CORE_THREADS > 1
                && EXEC_GROUP_HAS_CHILD.load(Ordering::Acquire)
            {
                Some((&FORK_THREADS, guest_memory_layout::CORE_THREADS))
            } else if let ComponentKind::Process(ProcessBinding::ForkVm(index)) = COMPONENTS[vm_index(id)] {
                Some((
                    &FORK_THREAD_GROUPS[index],
                    guest_memory_layout::MAX_THREAD_CONTEXTS,
                ))
            } else {
                None
            };
            let helper = helpers.and_then(|(threads, limit)| {
                threads.wait(|group| {
                    let partitions = if matches!(COMPONENTS[vm_index(id)], ComponentKind::Process(ProcessBinding::ForkVm(_))) {
                        guest_memory_layout::FORK_VM_VCPU_COUNT
                    } else {
                        1
                    };
                    let live = run_queue::partition_threads(group.live_mask(), limit, partition, partitions);
                    // The queue claim owns the cursor until yield, even after migration.
                    let turn = &THREAD_CURSORS[id];
                    let mut cursor = turn.load(Ordering::Relaxed);
                    let next =
                        run_queue::next_runnable(live, &mut cursor, |s| group.helper_blocked(s));
                    turn.store(cursor, Ordering::Relaxed);
                    let thread_index = next?;
                    if thread_index == 0 {
                        return None;
                    }
                    let bank = match COMPONENTS[vm_index(id)] {
                        ComponentKind::Process(ProcessBinding::Upstream) => Some(process_index(vm_index(id))),
                        ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) => guest_memory_layout::fork_vm_bank(fork_vm),
                        _ => None,
                    };
                    if let Some(bank) = bank {
                        let layout = guest_memory_layout::PROCESS_LAYOUTS[bank];
                        let helpers = PROCESS_HELPERS
                            .get(layout.helpers..layout.helpers + layout.threads - 1)?;
                        if layout.fork_vms != 0 {
                            let (index, tid) = group.pooled_helper(thread_index)?;
                            Some((thread_index, helpers.get(index)?, Some(tid), threads))
                        } else {
                            Some((thread_index, helpers.get(thread_index - 1)?, None, threads))
                        }
                    } else if matches!(COMPONENTS[vm_index(id)], ComponentKind::Process(ProcessBinding::ForkVm(w)) if is_application_fork_vm(w)) {
                        let (index, tid) = group.pooled_helper(thread_index)?;
                        Some((thread_index, APPLICATION_PTHREADS.get(index)?, Some(tid), threads))
                    } else if peer && !guest_memory_layout::PEER_FORK {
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
            let result = if let Some((thread_index, context, tid, group)) = helper {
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
                            QUANTA[vm].load(Ordering::Relaxed),
                        )?;
                        thread.generation = 0;
                    }
                    thread.set_quantum(QUANTA[vm].load(Ordering::Relaxed));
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
            } else if partition != 0 && matches!(COMPONENTS[vm_index(id)], ComponentKind::Process(ProcessBinding::ForkVm(_))) {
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
            };
            if result.is_some() {
                let vm = vm_index(id);
                let pid = match COMPONENTS[vm] {
                    ComponentKind::Process(ProcessBinding::ExecGroup) => SUBPROCESS_EXEC_GENERATION.swap(0, Ordering::AcqRel),
                    ComponentKind::Process(ProcessBinding::ForkGroup) => FORK_GROUP_EXEC_PID.swap(0, Ordering::AcqRel),
                    ComponentKind::Process(ProcessBinding::Upstream) if partition == 0 => PROCESS_IMAGES[process_index(vm)]
                        .exec_pid
                        .swap(0, Ordering::AcqRel),
                    ComponentKind::Process(ProcessBinding::Peer) if partition == 0 => PEER_EXEC_PID.swap(0, Ordering::AcqRel),
                    ComponentKind::Process(ProcessBinding::ForkVm(index)) if partition == 0 => {
                        FORK_VM_EXEC_PID[index].swap(0, Ordering::AcqRel)
                    }
                    _ => 0,
                };
                if pid != 0 {
                    if COMPONENTS[vm] == ComponentKind::Process(ProcessBinding::ForkGroup) {
                        THREAD_CURSORS[id].store(0, Ordering::Relaxed);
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
                        QUANTA[vm].load(Ordering::Relaxed),
                    )?;
                    cpu.regs.gpr[5] = RAM[vm].shim_context(0) as u64;
                    cpu.generation = pid;
                }
            }
            if COMPONENTS[vm_index(id)] == ComponentKind::Process(ProcessBinding::ExecGroup) && (!cpu.alive || result.is_none()) {
                // The worker may already be reading the pipes or waiting for this PID.
                let status = EXIT_CODES[0].load(Ordering::Acquire);
                let clean_exit = result.is_some() && !cpu.alive && status <= u8::MAX.into();
                if guest_memory_layout::EXEC_THREADS > 1 {
                    for helper in &EXEC_PTHREADS {
                        helper.wait(|thread| thread.alive = false);
                    }
                    THREAD_CURSORS[id].store(0, Ordering::Relaxed);
                }
                if clean_exit {
                    // This role has one vCPU. Its queue claim stays held while its
                    // process RAM and VMCS are restored. The worker cannot submit
                    // a new exec until it observes the exec slot released below.
                    let _stopped = TRANSLATIONS[id].stop(start_application_processors::kick);
                    let (_, pointer) =
                        initialize_image(id, guest_memory::launch_packet_limits::EXEC, true)?;
                    let quantum = QUANTA[id].load(Ordering::Relaxed);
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
                    let endpoint = ComponentKind::Process(ProcessBinding::ExecGroup).application_endpoint_index()?;
                    EXEC_GROUP_THREADS.wait(|g| {
                        *g = thread_group::ThreadGroup::with_rpc_endpoints(
                            endpoint,
                            guest_memory_layout::EXEC_THREADS,
                            RAM[vm_index(id)].rpc_endpoints(),
                        );
                        g.syscall().select_file_table(endpoint)
                    })?;
                    EXIT_CODES[id].store(u32::MAX, Ordering::Relaxed);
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
                        EXEC_GROUP_HAS_CHILD.store(false, Ordering::Release);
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
                    if guest_memory_layout::CONTAINER_PROCESS {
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
            if id == LINUX_ID
                && result.is_some()
                && !cpu.alive
                && RESTART_REQUESTED.swap(false, Ordering::AcqRel)
            {
                let _stopped = TRANSLATIONS[LINUX_ID].stop(start_application_processors::kick);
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
                    QUANTA[id].load(Ordering::Relaxed),
                )?;
                cpu.regs.gpr[5] = RAM[id].shim_context(0) as u64;
                cpu.generation = pid;
                EXIT_CODES[id].store(u32::MAX, Ordering::Relaxed);
                THREADS.wait(|group| publish_thread_contexts(group));
            }
            if migrates {
                cpu.detach()?;
            }
            result?;
            Some(cpu.alive)
        })?
    })
}

static PLACEMENT: [AtomicU32; VM_COUNT] = [const { AtomicU32::new(0) }; VM_COUNT];

// The first VM owns scheduling authority. All backing remains pinned even
// when an entry or VMCLEAR fails and the boot processor stops.
static REMAINING: [AtomicU32; VM_COUNT] = [const { AtomicU32::new(0) }; VM_COUNT];
static QUANTA: [AtomicU32; VM_COUNT] = [const { AtomicU32::new(0) }; VM_COUNT];
const NAMESPACE_BASE: usize = 6;
const DEVICE_HANDLE: usize = RPC_ENDPOINT_BASE + guest_memory_layout::APPLICATION_ENDPOINTS;
const MEMORY_BASE: usize = DEVICE_HANDLE + 1;
const _: () =
    assert!(MEMORY_BASE + guest_memory::MEMORY_BANKS <= guest_memory_layout::FORK_VM_SCHEDULE);
const PEER_ENDPOINTS: usize = guest_memory_layout::PEER_ENDPOINTS;
const MANAGER_HANDLES: usize =
    guest_memory_layout::REPLY_END + guest_memory_layout::COMPANION_SERVICE as usize;
const _: () = assert!(MANAGER_HANDLES <= 1 << 24);
// An assigned process VM keeps its owner across fork, exec and VM-slot reuse.
static CONTAINER_OWNER: [AtomicUsize; VM_COUNT] = [const { AtomicUsize::new(0) }; VM_COUNT];
fn same_container(source: usize, destination: usize) -> bool {
    let owner = CONTAINER_OWNER[source].load(Ordering::Acquire);
    owner != 0 && owner == CONTAINER_OWNER[destination].load(Ordering::Acquire)
}

struct ResourceManagerState {
    vmcs_assignments: vcpu_lifecycle::VmcsAssignments<VCPUS>,
    containers: capabilities::ContainerTable<VM_COUNT>,
    exec_receipt: vcpu_lifecycle::ExecReceipt,
    banks: [Option<BankReservation>; COMPONENTS.len()],
    dma_size: usize,
    created: [bool; VCPUS],
    cpu: vmx::VirtualCpu,
    ept: ExtendedPageTable,
    authority: CapabilityTable<{ MANAGER_HANDLES }>,
}
static MANAGER: MonitorLock<ResourceManagerState> = MonitorLock::new(ResourceManagerState {
    vmcs_assignments: vcpu_lifecycle::VmcsAssignments::new(),
    containers: capabilities::ContainerTable::new(),
    exec_receipt: vcpu_lifecycle::ExecReceipt::new(),
    banks: [None; COMPONENTS.len()],
    dma_size: 0,
    created: [false; VCPUS],
    cpu: vmx::VirtualCpu::new(),
    ept: ExtendedPageTable::new(),
    authority: CapabilityTable::new(),
});
static MANAGER_RAM: GuestRam = GuestRam::new();
impl ResourceManagerState {
    fn configure(&mut self, hw: &vmx::VmxHardware, capacities: [usize; ORIGINAL_VMS]) -> Option<()> {
        self.authority.install(WAIT_HANDLE as usize, CapabilityRight::Wait)?;
        let all_cores = u32::MAX >> (32 - CORES);
        for (vm, vcpus) in capacities.into_iter().enumerate() {
            let cores = if COMPONENTS[vm] == ComponentKind::NicDriver {
                self.authority
                    .install(DEVICE_HANDLE, CapabilityRight::DeviceGrant { vm: VmId(vm) })?;
                1
            } else {
                all_cores
            };
            for index in 0..GRANT_PAGE_COUNT {
                self.authority.install(
                    PAGE_BASE as usize + vm * GRANT_PAGE_COUNT + index,
                    CapabilityRight::Page { vm: VmId(vm), index },
                )?;
            }
            self.authority
                .install(NAMESPACE_BASE + vm, CapabilityRight::Namespace(VmId(vm)))?;
            self.authority
                .install(vm, CapabilityRight::Schedule { vm: VmId(vm), vcpus, cores })?;
        }
        for fork_vm in 0..guest_memory_layout::FORK_VM_COUNT {
            let vm = ORIGINAL_VMS + fork_vm;
            let handle = guest_memory_layout::FORK_VM_SCHEDULE + fork_vm;
            self.authority.install(
                handle,
                CapabilityRight::Schedule {
                    vm: VmId(vm),
                    vcpus: guest_memory_layout::FORK_VM_VCPU_COUNT,
                    cores: all_cores,
                },
            )?;
            self.authority.install(
                handle + guest_memory_layout::FORK_VM_COUNT,
                CapabilityRight::Namespace(VmId(vm)),
            )?;
        }
        for n in 0..EXTRA_VMS {
            let vm = UPSTREAM_PROCESS + n;
            let handle = guest_memory_layout::ADDITIONAL_SCHEDULE + n;
            self.authority.install(
                handle,
                CapabilityRight::Schedule {
                    vm: VmId(vm),
                    vcpus: 1,
                    cores: all_cores,
                },
            )?;
            self.authority
                .install(handle + EXTRA_VMS, CapabilityRight::Namespace(VmId(vm)))?;
        }
        if guest_memory_layout::COMPANION_SERVICE {
            let client = if guest_memory_layout::PAIR_COPY {
                UPSTREAM_PROCESS
            } else {
                COMPANION_PROCESS
            };
            self.authority
                .install(MANAGER_HANDLES - 1, CapabilityRight::Signal(VmId(client)))?;
        }
        for endpoint_offset in 0..guest_memory_layout::ADDITIONAL_ENDPOINTS {
            self.authority.install(
                PEER_RPC_ENDPOINT_HANDLE + PEER_ENDPOINTS + endpoint_offset,
                CapabilityRight::RpcEndpoint(EndpointIndex(guest_memory_layout::UPSTREAM_RPC_ENDPOINT_BASE + endpoint_offset)),
            )?;
        }
        for bank in 0..guest_memory::MEMORY_BANKS {
            self.authority
                .install(MEMORY_BASE + bank, CapabilityRight::MemoryBank(bank))?;
        }
        for endpoint_index in 0..guest_memory_layout::APPLICATION_ENDPOINTS {
            self.authority
                .install(RPC_ENDPOINT_BASE + endpoint_index, CapabilityRight::RpcEndpoint(EndpointIndex(endpoint_index)))?;
        }
        for endpoint_offset in 0..PEER_ENDPOINTS {
            self.authority.install(
                PEER_RPC_ENDPOINT_HANDLE + endpoint_offset,
                CapabilityRight::RpcEndpoint(EndpointIndex(guest_memory_layout::SOCKET_ENDPOINTS + endpoint_offset)),
            )?;
        }
        for id in 0..ORIGINAL_VMS {
            const RETIRE_BASE: usize = 40;
            const SIGNAL_BASE: usize = 11;
            self.authority
                .install(RETIRE_BASE + id, CapabilityRight::Retire(VmId(id)))?;
            self.authority
                .install(SIGNAL_BASE + id, CapabilityRight::Signal(VmId(id)))?;
        }
        self.ept.init(
            &MANAGER_RAM,
            ComponentKind::ResourceManager,
            include_bytes!(concat!(env!("GUEST_DIR"), "/manager.elf")),
        )?;
        if CHECK_TABLES {
            self.ept.check_isolation(&MANAGER_RAM, ComponentKind::ResourceManager);
        }
        self.cpu.init(
            hw,
            self.ept.pointer(),
            None,
            vmx::VmEntry::User(MANAGER_RAM.start(ComponentKind::ResourceManager)),
            64000,
        )
    }
    fn reply_binding(&mut self, op: u32, value: u32) -> Option<u32> {
        if op & !255 == UNBIND_REPLY {
            if value != 0 {
                return None;
            }
            vcpu_lifecycle::unbind_reply(&mut self.authority, op & 255, |right| {
                CAPS.iter()
                    .any(|caps| caps.wait(|space| space.contains(right)))
            })?;
            return Some(0);
        }
        {
            let CapabilityRight::Schedule { vm: VmId(vm), .. } = self.authority.get(u64::from(op & 255))? else {
                return None;
            };
            let CapabilityRight::RpcEndpoint(EndpointIndex(endpoint_index)) = self.authority.get(u64::from(value >> 8))? else {
                return None;
            };
            let local_endpoint = RAM[vm].rpc_endpoints().local_reply_index(endpoint_index)?;
            if !COMPONENTS[vm].accepts_reply(local_endpoint, (value & 255) as usize, &COMPONENTS) {
                return None;
            }
        }
        vcpu_lifecycle::bind_reply(
            &mut self.authority,
            op & 255,
            value,
            &QUEUE_BASES,
            &self.created,
        )?;
        Some(0)
    }
    fn transfer(&self, op: u32, operand: u32) -> Option<u32> {
        let t = capabilities::CapabilityTransfer::resolve(&self.authority, u64::from(op & 255), operand)?;
        let vm = t.vm.0;
        let caps = CAPS.get(vm)?;
        if op & !255 == REVOKE {
            let _closed = t
                .is_page()
                .then(|| TRANSLATIONS[vm].stop(start_application_processors::kick));
            caps.wait(|space| {
                t.revoke(space, |index| {
                    EPTS[vm].wait(|ept| ept.set_grant(&RAM[vm], index, None))
                })
            })?;
        } else {
            if CONTAINER_OWNER[vm]
                .load(Ordering::Relaxed)
                .checked_sub(1)
                .is_some_and(|owner| self.containers.sealed(owner))
            {
                return None;
            }
            caps.wait(|space| t.grant(space))?;
        }
        Some(0)
    }
    // The manager stays on the boot core. Its VMCS remains active on that
    // core and run() selects it again after other vCPUs have used the CPU.
    fn step(&mut self, hw: &vmx::VmxHardware, changed: bool, nic: &mut NicAssignment) -> Option<()> {
        match self.cpu.run(hw, changed)? {
            (TIMER_EXIT, true) => return Some(()),
            (CPUID_EXIT, true) => (),
            (reason, true) if exit_dispatch::interrupt(reason)? => return Some(()),
            _ => return None,
        }
        let op = self.cpu.regs.gpr[0] as u32;
        let value = self.cpu.regs.gpr[2] as u32;
        let mut secondary_result = 0;
        let result = match RuntimeRequest::decode(&self.authority, op, value) {
            Some(RuntimeRequest::Wait) => {
                BELLS.wait(MANAGER_VCPU);
                0
            }
            Some(RuntimeRequest::Page { vm: VmId(vm), .. }) if !self.created[QUEUE_BASES[vm]] => u32::MAX,
            Some(RuntimeRequest::Page {
                vm: VmId(vm),
                index,
                writable,
            }) => change_grant(vm, index, writable).map_or(u32::MAX, |()| 0),
            Some(RuntimeRequest::Create {
                target,
                argument,
                parked,
            }) => {
                let VmId(vm) = target.vm();
                let id = target.resolve(&QUEUE_BASES)?.0;
                let is_leader = target.is_leader();
                let eligible = if is_leader {
                    (!COMPONENTS[vm].is_process()
                        || (self.banks[vm].is_some()
                            && CONTAINER_OWNER[vm].load(Ordering::Relaxed) != 0))
                        && affinity(id) != 0
                        && QUANTA[vm].load(Ordering::Relaxed) != 0
                } else {
                    self.created[QUEUE_BASES[vm]]
                };
                let service_unowned = guest_memory_layout::PRIVATE_ETHERNET
                    && COMPONENTS[vm] == ComponentKind::Service
                    && CONTAINER_OWNER[vm].load(Ordering::Relaxed) == 0;
                let stopped = CONTAINER_OWNER[vm]
                    .load(Ordering::Relaxed)
                    .checked_sub(1)
                    .is_some_and(|owner| self.containers.sealed(owner));
                if stopped || service_unowned || !eligible || *self.created.get(id)? {
                    u32::MAX
                } else {
                    let _closed = TRANSLATIONS[vm].stop(start_application_processors::kick);
                    let pointer = if is_leader {
                        if let Some(reservation) = self.banks[vm] {
                            RAM[vm].assign_bank(reservation.bank)?;
                            RAM[vm].set_heap_budget(reservation.heap);
                        }
                        let (size, pointer) = initialize_image(vm, u64::from(argument), false)?;
                        if COMPONENTS[vm] == ComponentKind::NicDriver {
                            self.dma_size = size;
                        }
                        if vm == LINUX_ID {
                            THREADS.wait(|threads| threads.limit_before_start(1))?;
                        }
                        pointer
                    } else {
                        EPTS[vm].wait(|ept| ept.pointer())
                    };
                    VMCS_INDEX[id].store(self.vmcs_assignments.allocate(id)?, Ordering::Release);
                    init_vcpu(hw, vm, id, pointer, QUANTA[vm].load(Ordering::Relaxed))?;
                    self.cpu.select()?; // VMCS initialization selected the new vCPU.
                    if parked {
                        BELLS.wait(id);
                    }
                    ADMISSION[id]
                        .provision(false, is_leader && !matches!(COMPONENTS[vm], ComponentKind::Process(ProcessBinding::ForkVm(_))))?;
                    self.created[id] = true;
                    if is_leader {
                        serial_progress_log::record(b"created", vm, id as u32);
                    }
                    let count = REMAINING[vm].fetch_add(1, Ordering::AcqRel) + 1;
                    if DIAGNOSTIC && vm < ORIGINAL_VMS {
                        RAM[1].write(
                            guest_memory_layout::TEST_REPORT
                                + guest_memory_layout::REPORT_VCPUS
                                + vm,
                            &[count as u8],
                        );
                    }
                    0
                }
            }
            Some(RuntimeRequest::Activate { target, enabled }) => {
                let VmId(vm) = target.vm();
                let id = target.resolve(&QUEUE_BASES)?.0;
                if vm == 2 && target.is_leader() && enabled {
                    serial_progress_log::record(b"resume", vm, 0);
                }
                let _closed = TRANSLATIONS
                    .get(vm)?
                    .stop(start_application_processors::kick);
                let changed = ADMISSION
                    .get(id)?
                    .activate(enabled);
                if changed.is_none() {
                    u32::MAX
                } else if enabled
                    && vm == LINUX_ID
                    && THREADS.wait(|group| group.admit_thread(target.local_index())).is_none()
                {
                    ADMISSION[id].activate(false)?;
                    u32::MAX
                } else {
                    BELLS.tick();
                    0
                }
            }
            Some(RuntimeRequest::ExitStatus(VmId(vm))) => EXIT_CODES[vm].load(Ordering::Acquire),
            Some(RuntimeRequest::Count(VmId(vm))) => REMAINING.get(vm)?.load(Ordering::Acquire),
            Some(RuntimeRequest::HeapPages { vm: VmId(vm), pages }) => match (
                self.banks[vm].as_mut(),
                guest_memory::HeapBudget::pages(pages),
            ) {
                (Some(reservation), Some(budget)) if !self.created[QUEUE_BASES[vm]] => {
                    reservation.heap = budget;
                    0
                }
                _ => u32::MAX,
            },
            Some(RuntimeRequest::Capacity { vcpus, cores }) => {
                secondary_result = cores;
                u32::try_from(vcpus).ok()?
            }
            // Once a VMCS is attached to a core, changing its affinity requires
            // an explicit detach on that core. Placement is fixed at creation.
            Some(RuntimeRequest::Placement { vm: VmId(vm), mask }) if !self.created[QUEUE_BASES[vm]] => {
                PLACEMENT[vm].store(mask, Ordering::Release);
                0
            }
            Some(RuntimeRequest::Placement { .. }) => u32::MAX,
            Some(RuntimeRequest::Quantum { vm: VmId(vm), ticks }) => {
                QUANTA.get(vm)?.store(ticks, Ordering::Release);
                0
            }
            None if op & !255 == FIND_CONTROL && value == 0 => {
                let (signal, retire) = self.authority.control_handles(u64::from(op & 255));
                secondary_result = retire;
                signal
            }
            None if op & !255 == FIND_NAMESPACE && value == 0 => self
                .authority
                .namespace_for_schedule(u64::from(op & 255))
                .unwrap_or(u32::MAX),
            None if op == FIND_RPC_ENDPOINT => {
                let (handle, reply) = self.authority.endpoint_handles(EndpointIndex(value as usize));
                secondary_result = reply;
                handle
            }
            None if op == CREATE_CONTAINER => match self.authority.get(u64::from(value)) {
                Some(CapabilityRight::Namespace(VmId(vm)))
                    if COMPONENTS[vm].is_process()
                        && !self.created[QUEUE_BASES[vm]]
                        && CONTAINER_OWNER[vm].load(Ordering::Relaxed) == 0 =>
                {
                    self.containers.create(vm).map_or(u32::MAX, |token| {
                        CONTAINER_OWNER[vm].store(vm + 1, Ordering::Release);
                        token
                    })
                }
                _ => u32::MAX,
            },
            None if matches!(op & !CONTAINER_TOKEN, ATTACH_SERVICE_VM | ATTACH_PROCESS_VM) => {
                let token = op & CONTAINER_TOKEN;
                match (
                    self.containers.active(token),
                    self.authority.get(u64::from(value)),
                ) {
                    (Some(owner), Some(CapabilityRight::Namespace(VmId(vm)))) => {
                        let allowed = if op & !CONTAINER_TOKEN == ATTACH_SERVICE_VM {
                            guest_memory_layout::PRIVATE_ETHERNET
                                && COMPONENTS[vm] == ComponentKind::Service
                                && core::ptr::eq(RAM[vm].rpc_endpoints(), RAM[owner].rpc_endpoints())
                        } else {
                            COMPONENTS[vm].is_process() && RAM[vm].same_container_resources(&RAM[owner])
                        };
                        if allowed {
                            capabilities::claim_container_member(
                                &CONTAINER_OWNER[vm],
                                owner,
                                self.containers.sealed(owner),
                                self.created[QUEUE_BASES[vm]],
                            )
                            .map_or(u32::MAX, |_| 0)
                        } else {
                            u32::MAX
                        }
                    }
                    _ => u32::MAX,
                }
            }
            None if op & !CONTAINER_TOKEN == STOP_CONTAINER
                && value == 0
                && guest_memory_layout::PRIVATE_ETHERNET =>
            {
                match self.containers.stop(op & CONTAINER_TOKEN, |owner| {
                    same_container(owner, 0)
                        && MANAGER_EXEC_STATUS.load(Ordering::Acquire) == EXEC_RUNNING
                }) {
                    Some(owner) => {
                        let mut live = 0;
                        for (vm, count) in REMAINING.iter().enumerate() {
                            if !same_container(vm, owner) {
                                continue;
                            }
                            for admission in &ADMISSION[QUEUE_BASES[vm]..QUEUE_BASES[vm + 1]] {
                                admission.request_retirement();
                            }
                            live += count.load(Ordering::Acquire);
                        }
                        if live == 0 {
                            for (vm, caps) in CAPS.iter().enumerate() {
                                if same_container(vm, owner) {
                                    let _closed =
                                        TRANSLATIONS[vm].stop(start_application_processors::kick);
                                    caps.wait(|space| *space = CapabilityTable::new());
                                    if !self.created[QUEUE_BASES[vm]] {
                                        continue;
                                    }
                                    if COMPONENTS[vm].is_process() {
                                        thread_group(vm).wait(|group| group.retire_group());
                                    }
                                    let bank = self.banks[vm].map(|lease| lease.bank);
                                    EPTS[vm].wait(|ept| ept.reclaim(&RAM[vm], bank))?;
                                    for id in QUEUE_BASES[vm]..QUEUE_BASES[vm + 1] {
                                        if !self.created[id] {
                                            continue;
                                        }
                                        FUTEX_STATE[id].clear();
                                        cpu_storage(id)?.wait(|cpu| *cpu = vmx::VirtualCpu::new());
                                        VMCS_INDEX[id].store(VCPUS, Ordering::Release);
                                        self.vmcs_assignments.release(id)?;
                                    }
                                }
                            }
                            self.containers.finish_stop(
                                owner,
                                &CONTAINER_OWNER,
                                &mut self.banks,
                                &mut self.authority,
                                |vm| self.created[QUEUE_BASES[vm]],
                            )?;
                            serial_progress_log::record(b"reclaimed", owner, op & CONTAINER_TOKEN);
                        }
                        BELLS.tick();
                        live
                    }
                    _ => u32::MAX,
                }
            }
            None if op & !CONTAINER_TOKEN == EXEC_CONTAINER => {
                let right = self.containers.active(op & CONTAINER_TOKEN);
                if !self.exec_receipt.available()
                    || MANAGER_EXEC_STATUS.load(Ordering::Acquire) == EXEC_RUNNING
                    || !guest_memory_layout::EXEC_CHILD
                    || !self.created[0]
                    || !matches!(right, Some(owner) if
                        CONTAINER_OWNER[0].load(Ordering::Relaxed) == owner + 1)
                    || EXEC_LEASE.started()
                    || !EXEC_LEASE.claim(ForkState::ExecutingManagedProcess)
                {
                    u32::MAX
                } else {
                    static REQUEST: MonitorLock<exec_arguments::ExecArguments> =
                        MonitorLock::new(exec_arguments::ExecArguments::new());
                    let result = REQUEST.wait(|args| {
                        args.capture_launch(
                            &MANAGER_RAM,
                            value as usize,
                            guest_memory_layout::EXEC_CHILD_PATH.as_bytes(),
                        )?;
                        let pid = thread_group::allocate_process_id().ok_or(11)?;
                        args.install(&RAM[0], (1 << 32) | u64::from(pid))
                            .map(|()| pid)
                    });
                    if let Ok(pid) = result {
                        self.exec_receipt.started(pid);
                        secondary_result = pid;
                        MANAGER_EXEC_STATUS.store(EXEC_RUNNING, Ordering::Relaxed);
                        EXEC_LEASE.start();
                        BELLS.tick();
                        0
                    } else {
                        EXEC_LEASE.cancel();
                        u32::MAX
                    }
                }
            }
            None if op & !CONTAINER_TOKEN == CONTAINER_EXEC_STATUS => {
                match self.containers.active(op & CONTAINER_TOKEN) {
                    Some(owner) if CONTAINER_OWNER[0].load(Ordering::Relaxed) == owner + 1 => self
                        .exec_receipt
                        .status(value, MANAGER_EXEC_STATUS.load(Ordering::Acquire))
                        .unwrap_or(u32::MAX),
                    _ => u32::MAX,
                }
            }
            None if op == FREE_MEMORY_BANK && value == 0 => {
                self.authority.free_bank().unwrap_or(u32::MAX)
            }
            None if matches!(op & !255, ASSIGN_MEMORY | CANCEL_MEMORY) => {
                match self.authority.get(u64::from(op & 255)) {
                    Some(CapabilityRight::Namespace(VmId(vm)))
                        if COMPONENTS[vm].is_process() && !self.created[QUEUE_BASES[vm]] =>
                    {
                        let reservation = &mut self.banks[vm];
                        if op & !255 == ASSIGN_MEMORY {
                            BankReservation::reserve(
                                reservation,
                                &mut self.authority,
                                value as usize,
                            )
                        } else {
                            BankReservation::cancel(
                                reservation,
                                &mut self.authority,
                                value as usize,
                            )
                        }
                        .map_or(u32::MAX, |()| 0)
                    }
                    _ => u32::MAX,
                }
            }
            None if op & !255 == FIND_DEVICE && value == 0 => self
                .authority
                .device_grant(u64::from(op & 255))
                .unwrap_or(u32::MAX),
            None if op & !255 == ASSIGN_DEVICE => {
                let ns = u64::from(op & 255);
                match self.authority.get(ns) {
                    Some(CapabilityRight::Namespace(VmId(vm)))
                        if COMPONENTS[vm] == ComponentKind::NicDriver && REMAINING[vm].load(Ordering::Relaxed) != 0 =>
                    {
                        CAPS[vm]
                            .wait(|dest| {
                                let mut issuer = self.authority;
                                let mut target = *dest;
                                capabilities::assign_device(
                                    &mut issuer,
                                    ns,
                                    value as usize,
                                    VmId(vm),
                                    &mut target,
                                )?;
                                nic.prepare(&RAM[vm], self.dma_size)?;
                                self.authority = issuer;
                                *dest = target;
                                pci_configuration::command(pci_configuration::DeviceAccess::Dma);
                                Some(())
                            })
                            .map_or(u32::MAX, |()| 0)
                    }
                    _ => u32::MAX,
                }
            }
            None if matches!(op & !255, BIND_REPLY | UNBIND_REPLY) => {
                self.reply_binding(op, value).unwrap_or(u32::MAX)
            }
            None if matches!(op & !255, GRANT | REVOKE) => {
                self.transfer(op, value).unwrap_or(u32::MAX)
            }
            None => u32::MAX,
        };
        if DIAGNOSTIC && result != u32::MAX {
            let offset = match op & !255 {
                WAIT => Some(5),
                REMAINING_COUNT => Some(6),
                SET_QUANTUM => Some(7),
                _ => None,
            };
            if let Some(offset) = offset {
                RAM[1].write(
                    guest_memory_layout::TEST_REPORT + guest_memory_layout::REPORT_VCPUS + offset,
                    &[1],
                );
            }
        }
        self.cpu.regs.gpr[..4].copy_from_slice(&[
            u64::from(result),
            u64::from(secondary_result),
            0,
            0,
        ]);
        vmx::advance()
    }
}
fn initialize_image(i: usize, argument: u64, reload: bool) -> Option<(usize, u64)> {
    let role = COMPONENTS[i];
    let kind = match role {
        ComponentKind::Process(ProcessBinding::ExecGroup) => 2,
        ComponentKind::Process(ProcessBinding::ForkGroup) if FORK_IMAGE_IS_EXEC.load(Ordering::Relaxed) => 2,
        ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) => match fork_vm_parent(fork_vm) {
            Some(ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::ExecGroup)) => 2,
            Some(ComponentKind::Process(ProcessBinding::ForkVm(parent))) => FORK_VM_IMAGE[parent].load(Ordering::Relaxed).max(1),
            _ => 1,
        },
        _ => 1,
    };
    let launch = match role {
        ComponentKind::Process(ProcessBinding::Peer) => Some((peer_image::LAUNCH_PACKET, peer_image::EXECUTABLE_PATH)),
        ComponentKind::Process(ProcessBinding::Upstream) => PROCESS_IMAGES.get(process_index(i))?.launch,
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
    } else if role == ComponentKind::Process(ProcessBinding::Upstream) {
        if argument != guest_memory::launch_packet_limits::MAIN {
            return None;
        }
        IMAGES[LINUX_ID]
    } else if matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(w)) if is_application_fork_vm(w)) {
        let fork_vm = i.checked_sub(ORIGINAL_VMS)?;
        let inherited = match fork_vm_parent(fork_vm) {
            Some(ComponentKind::Process(ProcessBinding::ForkVm(parent))) => FORK_VM_EXECUTABLE[parent].load(Ordering::Relaxed),
            Some(ComponentKind::Process(ProcessBinding::ExecGroup)) => SUBPROCESS_EXECUTABLE.load(Ordering::Relaxed),
            Some(ComponentKind::Process(ProcessBinding::Application)) | None => usize::MAX,
            _ => return None,
        };
        FORK_VM_EXECUTABLE[fork_vm].store(inherited, Ordering::Relaxed);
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
                .find(|(name, _)| *name == guest_memory_layout::EXEC_CHILD_PATH)?
                .1
        } else {
            IMAGES[LINUX_ID]
        }
    } else if guest_memory_layout::PEER_FORK && matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_))) {
        let fork_vm = i.checked_sub(ORIGINAL_VMS)?;
        let (programs, initial, leader) = match guest_memory_layout::fork_vm_bank(fork_vm) {
            Some(index) => {
                let image = PROCESS_IMAGES.get(index)?;
                (image.programs, image.launch?.1, &image.executable)
            }
            None => (
                peer_image::EXECUTABLES,
                peer_image::EXECUTABLE_PATH,
                &PEER_EXECUTABLE,
            ),
        };
        let inherited = match fork_vm_parent(fork_vm) {
            Some(ComponentKind::Process(ProcessBinding::ForkVm(parent))) => FORK_VM_EXECUTABLE[parent].load(Ordering::Relaxed),
            Some(ComponentKind::Process(ProcessBinding::Peer) | ComponentKind::Process(ProcessBinding::Upstream)) | None => leader.load(Ordering::Relaxed),
            _ => return None,
        };
        FORK_VM_EXECUTABLE[fork_vm].store(inherited, Ordering::Relaxed);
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
        let path = FORK_VM_PROGRAMS.iter().find(|(_, tag)| *tag == kind)?.0;
        RAM[i]
            .image_files()
            .iter()
            .find(|(name, _)| *name == path)?
            .1
    };
    if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
        FORK_VM_IMAGE[fork_vm].store(kind, Ordering::Relaxed);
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
    if role.is_process() {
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
            role.is_process().then_some(id - QUEUE_BASES[i]),
            if role.is_process()
                && !matches!(role, ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::ForkVm(_)))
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
            .filter(|_| !matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_))) || id == QUEUE_BASES[i])
        {
            let endpoint = RAM[i]
                .rpc_endpoints()
                .socket_endpoint(endpoint_base + (id - QUEUE_BASES[i]))?;
            let table = if let ComponentKind::Process(ProcessBinding::ForkVm(n)) = role {
                guest_memory_layout::fork_vm_table(guest_memory_layout::local_fork_vm(n))
            } else {
                endpoint_base
            };
            endpoint
                .socket_control()
                .file_table
                .store(table as u8, Ordering::Release);
        }
        if role.is_process()
            && !matches!(role, ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::ForkVm(_)))
            && id == QUEUE_BASES[i]
        {
            cpu.regs.gpr[5] = RAM[i].shim_context(0) as u64;
        }
        cpu.generation = if role == ComponentKind::Process(ProcessBinding::Upstream)
            || id == LINUX_ID
            || role.is_process()
                && !matches!(role, ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::ForkVm(_)))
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

struct MonitorCore {
    vmxon: PageTable,
    tss: vmx::HostTss,
}
// Any core can run the deepest syscall and thread-group paths. The BSP
// also keeps Monitor alive while reusing the retired EFI map as its stack.
// Budget for thread-group temporaries as the image's thread limit grows.
pub const CORE_STACK_BYTES: usize = (2 * core::mem::size_of::<MonitorCore>()
    + 2 * core::mem::size_of::<thread_group::ThreadGroup>()
    + 128 * 1024)
    .next_power_of_two();
const _: () = assert!(CORE_STACK_BYTES <= core::mem::size_of::<MemoryMap>());
pub fn run() -> ! {
    let mut monitor = MonitorCore {
        vmxon: PageTable::empty(),
        tss: vmx::HostTss::new(),
    };
    serial_progress_log::record(b"start", 0, 0);
    monitor.start();
    serial_progress_log::record(b"stopped", 0, 0);
    pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
    // Hardware can still hold addresses into this frame after a failed start.
    cpu_tables_and_registers::halt(&monitor)
}
impl MonitorCore {
    fn start(&mut self) -> Option<()> {
        if PROFILE {
            for (id, page) in EXIT_PAGES.iter().enumerate() {
                page.bind(vm_index(id));
            }
            serial_progress_log::record(
                b"syscall-pages-v3",
                EXIT_PAGES.as_ptr() as usize,
                VCPUS as u32,
            );
        }
        pci_configuration::command(pci_configuration::DeviceAccess::Disabled);
        let bar = if guest_memory_layout::PRIVATE_ETHERNET && !pci_configuration::nic_present() {
            None
        } else {
            pci_configuration::isolate_port()?;
            Some(pci_configuration::aperture()?)
        };
        let hw = vmx::VmxHardware::enable(
            &mut self.vmxon,
            &mut self.tss,
            &cpu_tables_and_registers::GDT,
        )?;
        // These images still reserve disjoint legacy socket endpoint bank. Limit
        // the initial CPU grants to the backing each image actually owns.
        let limit = guest_memory_layout::application_endpoint_capacity(&COMPONENTS);
        MANAGER.wait(|manager| manager.configure(&hw, [1, 1, 1, 1, limit]))?;
        static STACKS: start_application_processors::ProcessorStacks<CORE_STACK_BYTES> =
            start_application_processors::ProcessorStacks::new();
        STACKS.launch_all()?;
        serve_core(0, &hw, NicAssignment { bar, device: None })
    }
}

static RUN_START: AtomicU64 = AtomicU64::new(0);
fn elapsed_ms() -> Option<u64> {
    let (s, n) = tsc_ticks::clock(1)?;
    Some(s * 1000 + n / 1_000_000)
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
    if role == ComponentKind::Process(ProcessBinding::ExecGroup) && !started {
        return Some(());
    }
    if role == ComponentKind::Process(ProcessBinding::ForkGroup)
        && EXEC_LEASE.state() == ForkState::ExecutingChild
        && !EXEC_GROUP_HAS_CHILD.load(Ordering::Acquire)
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
    let translations = &TRANSLATIONS[vm_index(id)];
    let Some(permit) = translations.enter(core) else {
        return Some(());
    };
    // A core can claim a turn just before the manager suspends this slot.
    // Recheck under the same gate that serializes suspension with guest entry.
    if !ADMISSION[id].runnable() {
        return Some(());
    }
    if role.is_process() {
        let mut mapping = false;
        if !threads.wait(|g| {
            // A pooled VMCS belongs to the selected thread incarnation. The
            // slot may have been recycled while the scheduler took its lock.
            if expected_tid.is_some_and(|tid| g.pooled_helper(thread_index).map(|(_, id)| id) != Some(tid))
            {
                return Some(false);
            }
            if thread_index != 0 && g.vfork_active() {
                return Some(false);
            }
            if role == ComponentKind::Process(ProcessBinding::ForkGroup) && FORK_FIRST_ENTRY.swap(false, Ordering::AcqRel) {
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
                mapping = true;
                return Some(false);
            }
            if !ready
                && (matches!(
                    role,
                    ComponentKind::Process(ProcessBinding::Upstream) | ComponentKind::Process(ProcessBinding::Peer) | ComponentKind::Process(ProcessBinding::ForkVm(_))
                ) || role == ComponentKind::Process(ProcessBinding::ExecGroup) && guest_memory_layout::EXEC_THREADS > 1
                    || role == ComponentKind::Process(ProcessBinding::ForkGroup)
                        && guest_memory_layout::CORE_THREADS > 1
                        && EXEC_GROUP_HAS_CHILD.load(Ordering::Relaxed))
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
                    REPLY_HINTS[id].publish(endpoint);
                    BELLS.park_socket(id);
                    if rpc_endpoint.arm_for_reply() {
                        if DIAGNOSTIC {
                            PARKS.fetch_add(1, Ordering::Relaxed);
                        }
                    } else {
                        BELLS.wake_socket(id);
                    }
                } else if g.futex_waiting(thread_index) {
                    FUTEX_STATE[id].publish(g.wait_deadline(thread_index));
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
            Some(ready)
        })? {
            if mapping {
                drop(permit);
                let _stopped = translations.stop(start_application_processors::kick);
                threads.wait(|g| {
                    if g.select_live(thread_index, cpu.generation) {
                        g.syscall().finish_mapping(ram);
                    }
                });
            }
            return Some(());
        }
        if DIAGNOSTIC
            && role == ComponentKind::Process(ProcessBinding::Application)
            && id == LINUX_ID
            && RUN_START.load(Ordering::Relaxed) == 0
        {
            RUN_START.store(elapsed_ms()?.saturating_add(1), Ordering::Relaxed);
        }
    } else {
        cpu.select()?;
    }
    let current = ram.ept_generation();
    if current.needs_refresh(ept_seen) {
        vmx::invalidate_current_ept()?;
        if DIAGNOSTIC {
            INVALIDATIONS.fetch_add(1, Ordering::Relaxed);
        }
        *ept_seen = current;
    }
    let guest_start = role.is_process().then(tsc_ticks::read);
    let (reason, ring3) = cpu.run(hw, changed_vm)?;
    let elapsed = guest_start.map(|start| tsc_ticks::read().saturating_sub(start));
    let forwarded = role.is_process()
        && !ring3
        && reason == CPUID_EXIT
        && vmx::read(vmcs_fields::GUEST_RIP)? == guest_memory::SHIM_ENTRY as u64 + 144;
    if forwarded {
        vmx::forward_syscall(cpu.regs.gpr[2], cpu.regs.gpr[10])?;
    }
    let ring3 = ring3 || forwarded;
    let syscall_route = forwarded.then(|| exit_route(cpu.regs.gpr[0], cpu.regs.gpr[4]));
    let guest_ticks = elapsed
        .and_then(|ticks| threads.wait(|group| group.charge_guest(thread_index, cpu.generation, ticks)));
    *previous = Some(current_vm);
    const CONTROL_REGISTER_EXIT: u64 = 28;
    if PROFILE && reason == CONTROL_REGISTER_EXIT {
        EXIT_PAGES[id].control_register(vmx::read(vmcs_fields::EXIT_QUALIFICATION)?);
    }
    if option_env!("MONITOR_SERIAL") == Some("1") && role == ComponentKind::Process(ProcessBinding::Peer) {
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
    // Host interrupts and preemption may interrupt the initial guest IRET frame.
    let in_shim = !ring3 && role.is_process() && {
        let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
        (guest_memory::SHIM_ENTRY..guest_memory::SHIM_ENTRY + guest_memory::PAGE).contains(&rip)
    };
    if PROFILE && in_shim && reason == CPUID_EXIT {
        EXIT_PAGES[id].helper(cpu.regs.gpr[0]);
    }
    if in_shim
        && reason == CPUID_EXIT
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
        return vmx::advance();
    }
    if in_shim && reason == CPUID_EXIT {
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
            return vmx::advance();
        }
    }
    if CHECK_TABLES && ring3 && role.is_process() {
        assert_eq!(
            vmx::read(vmcs_fields::GUEST_CR3)?,
            guest_memory::guest_page_tables::PROCESS_ROOT as u64
        );
    }
    if in_shim && reason == 0 && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == USER_PAGE_FAULT
    {
        if let Some(fix) = shim_local_syscalls::copy_fixup(
            vmx::read(vmcs_fields::GUEST_RIP)? as usize,
            vmx::read(vmcs_fields::EXIT_QUALIFICATION)? as usize,
            cpu.regs.gpr[5] as usize,
            cpu.regs.gpr[4] as usize,
        ) {
            return vmx::resume_syscall(fix as u64);
        }
    }
    if in_shim && reason == TIMER_EXIT {
        return Some(());
    }
    drop(permit);
    // Worker exits can retire all threads or publish a replacement process.
    // Check the exiting incarnation after the rendezvous, before using its RAM.
    let concurrent_fork_vm =
        matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_))) && guest_memory_layout::FORK_VM_VCPU_COUNT > 1;
    let stop_fork_vm = concurrent_fork_vm && (forwarded || reason == 0 || reason == 48);
    let stop_for_syscall = syscall_route.is_some_and(|r| r != SyscallRoute::Concurrent);
    // VMX reports the faulting linear address in EXIT_QUALIFICATION for #PF.
    const USER_PAGE_FAULT: u64 = 0x8000_0b0e;
    let page_fault = role.is_process()
        && ring3
        && reason == 0
        && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == USER_PAGE_FAULT;
    let mut peers = 0;
    let _exclusive = (role.is_process()
        && (stop_fork_vm || stop_for_syscall || page_fault || reason == 48))
        .then(|| {
            translations.stop(|mask| {
                peers = mask;
                start_application_processors::kick(mask);
            })
        });
    if stop_fork_vm
        && (!ADMISSION[id].runnable()
            || !threads.wait(|group| group.select_live(thread_index, cpu.generation)))
    {
        return Some(());
    }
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
    if forwarded && syscall_route != Some(SyscallRoute::Shim) {
        let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
        if threads.wait(|_| ram.is_syscall(rip)) {
            return handle_syscall_exit(cpu, id, thread_index, rip, started, _exclusive);
        }
    }
    if page_fault {
        let addr = vmx::read(vmcs_fields::EXIT_QUALIFICATION)? as usize;
        let error = vmx::read(vmcs_fields::EXIT_INTERRUPTION_ERROR)? as u32;
        if threads.wait(|_| ram.sparse_page_fault(addr, error)) {
            check_tables(vm_index(id));
            return Some(());
        }
    }
    if ring3 && role.is_process() && reason == 48 && {
        let address = vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? as usize;
        let access = vmx::read(vmcs_fields::EXIT_QUALIFICATION)?;
        threads.wait(|_| {
            let handled = (access & 7 == 4 && ram.sparse_fetch(address))
                || match role {
                    ComponentKind::Process(ProcessBinding::Application) => ram.code_fault(address, access),
                    ComponentKind::Process(ProcessBinding::ForkVm(_)) => ram.seal_callback(address, access),
                    _ => false,
                };
            if handled {
                check_tables(vm_index(id));
            }
            handled
        })
    } {
        return Some(());
    }
    // A migrating vCPU must continue the same virtual clock.
    if ring3
        && matches!(
            role,
            ComponentKind::Process(ProcessBinding::Application)
                | ComponentKind::Process(ProcessBinding::ForkVm(_))
                | ComponentKind::Process(ProcessBinding::ForkGroup)
                | ComponentKind::Process(ProcessBinding::ExecGroup)
                | ComponentKind::Process(ProcessBinding::Peer)
                | ComponentKind::Process(ProcessBinding::Upstream)
        )
        && reason == RDTSC_EXIT
        && !ram.image_files().is_empty()
    {
        static LAST: [AtomicU64; COMPONENTS.len()] = [const { AtomicU64::new(0) }; COMPONENTS.len()];
        return exit_dispatch::rdtsc(&mut cpu.regs, &LAST[vm_index(id)]);
    }
    let caps = &CAPS[vm_index(id)];
    if ring3 && reason == CPUID_EXIT {
        let op = cpu.regs.gpr[0] as u32;
        if matches!(op & !255, MAP_READ | MAP_WRITE | UNMAP) {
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
            let _closed = TRANSLATIONS[vm].stop(start_application_processors::kick);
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
    }
    if ring3
        && reason == CPUID_EXIT
        && role == ComponentKind::Service
        && cpu.regs.gpr[0] as u32 == guest_memory_layout::RANDOM_WORD_LEAF
    {
        return exit_dispatch::random_word(&mut cpu.regs);
    }
    if ring3 && reason == CPUID_EXIT && cpu.regs.gpr[0] as u32 == guest_memory_layout::RETIRE_LEAF {
        let accepted = caps
            .wait(|space| {
                let CapabilityRight::Retire(VmId(target)) = space.get(cpu.regs.gpr[2])? else {
                    return None;
                };
                ADMISSION
                    .get(*QUEUE_BASES.get(target)?)?
                    .request_retirement()
            })
            .is_some();
        if accepted {
            BELLS.tick();
        }
        cpu.regs.gpr[0] = if accepted { 0 } else { u64::MAX };
        return vmx::advance();
    }
    if ring3 && reason == CPUID_EXIT && cpu.regs.gpr[0] as u32 == guest_memory_layout::DOORBELL_LEAF
    {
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
        if handled {
            return vmx::advance();
        }
    }
    if ring3
        && (reason == 12
            || (reason == 0 && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == 0x8000_0b0d))
    {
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
        if parked {
            return Some(());
        }
    }
    if ring3 && reason == CPUID_EXIT && role.is_process() {
        return exit_dispatch::linux_cpuid(&mut cpu.regs);
    }
    if ring3
        && reason == CPUID_EXIT
        && cpu.regs.gpr[0] as u32 == nic_driver_calls::LEAF
        && caps.wait(|space| space.get(0)) == Some(CapabilityRight::Device)
    {
        if let Some(result) = device.and_then(|d| d.call(cpu.regs.gpr[2] as u32)) {
            cpu.regs.gpr[0] = u64::from(result as u32);
            cpu.regs.gpr[1] = 0;
            cpu.regs.gpr[2] = 0;
            cpu.regs.gpr[3] = result >> 32;
            return vmx::advance();
        }
    }
    if (ring3 || in_shim) && exit_dispatch::interrupt(reason)? {
        return Some(());
    }
    if ring3 && reason == PAUSE_EXIT {
        return vmx::advance();
    }
    if reason != TIMER_EXIT || !ring3 {
        if DIAGNOSTIC {
            if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
                RAM[1].write(fork_vm_report(fork_vm) + 24, &(1 + reason).to_le_bytes());
            }
        }
        if DIAGNOSTIC
            && matches!(
                role,
                ComponentKind::Process(ProcessBinding::Application) | ComponentKind::Process(ProcessBinding::ForkVm(_)) | ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::ExecGroup)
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
        if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
            if ring3 && reason == 0 {
                let info = vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?;
                if let Some(signal) = thread_group::FatalSignal::from_exception(info) {
                    // The translation stop excludes peer execution. Reuse only a
                    // lone leader with no outstanding IPC and no child workers.
                    // Otherwise retain its occupied thread slots until reset.
                    let reusable = threads.wait(|group| {
                        let reusable = thread_index == 0
                            && group.live_mask() == 1
                            && group.syscall().waiting_endpoint_index().is_none()
                            && !(0..guest_memory_layout::FORK_VM_COUNT)
                                .any(|n| fork_vm_parent(n) == Some(role));
                        if reusable {
                            cpu.spin_reply = None;
                            group.retire_group();
                            ram.release_shared();
                        }
                        reusable
                    });
                    stop_fork_vm_vcpus(fork_vm);
                    drop(_exclusive);
                    publish_fork_vm_termination(
                        fork_vm,
                        thread_group::ChildTermination::Signal(signal),
                    )?;
                    cpu.alive = reusable;
                    return Some(());
                }
            }
        }
        if reason == 48 && option_env!("MONITOR_SERIAL") == Some("1") {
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
    }
    Some(())
}
pub fn ap(index: usize) -> ! {
    let gdt = &cpu_tables_and_registers::AP_GDTS[index - 1];
    cpu_tables_and_registers::load_gdt(gdt);
    let mut vmxon = PageTable::empty();
    let mut tss = vmx::HostTss::new();
    if let Some(hw) = vmx::VmxHardware::enable(&mut vmxon, &mut tss, gdt) {
        start_application_processors::ready(index);
        let _ = serve_core(index, &hw, NicAssignment::default());
    }
    cpu_tables_and_registers::halt(&(&vmxon, &tss))
}

fn handle_syscall_exit(
    cpu: &mut vmx::VirtualCpu,
    id: usize,
    thread_index: usize,
    rip: usize,
    started: bool,
    exclusive: Option<core_rendezvous::RendezvousPermit<'_>>,
) -> Option<()> {
    let current_vm = vm_index(id);
    let role = COMPONENTS[current_vm];
    let is_auxiliary_process = role.is_process() && role != ComponentKind::Process(ProcessBinding::Application);
    let ram = &RAM[current_vm];
    let threads = thread_group(current_vm);
    if PROFILE {
        EXIT_PAGES[id].syscall(cpu.regs.gpr[0]);
    }
    let next = rip.checked_add(2)? as u64;
    cpu.regs.gpr[2] = next; // RCX and R11 are clobbered by Linux SYSCALL.
    cpu.regs.gpr[10] = vmx::read(vmcs_fields::GUEST_RFLAGS)?;
    vmx::resume_syscall(next)?;
    let nr = cpu.regs.gpr[0];
    if option_env!("MONITOR_SERIAL") == Some("1") && role == ComponentKind::Process(ProcessBinding::Peer) {
        static CALLS: AtomicU64 = AtomicU64::new(0);
        let sample = CALLS.fetch_add(1, Ordering::Relaxed) + 1;
        if sample <= 64 || sample.is_power_of_two() {
            serial_progress_log::record(b"syscall", current_vm, nr as u32);
        }
    }
    let arg = cpu.regs.gpr[5];
    if nr == 62
        && guest_memory_layout::FORK_VM_COUNT != 0
        && matches!(
            cpu.regs.gpr[4],
            0 | 9 | thread_group::SIGINT | thread_group::SIGTERM
        )
        && matches!(
            role,
            ComponentKind::Process(ProcessBinding::Application)
                | ComponentKind::Process(ProcessBinding::ExecGroup)
                | ComponentKind::Process(ProcessBinding::ForkGroup)
                | ComponentKind::Process(ProcessBinding::ForkVm(_))
                | ComponentKind::Process(ProcessBinding::Peer)
                | ComponentKind::Process(ProcessBinding::Upstream)
        )
    {
        cpu.regs.gpr[0] = signal_fork_vm(vm_index(id), arg, cpu.regs.gpr[4]) as u64;
        return Some(());
    }
    let diagnostic_args = [arg, cpu.regs.gpr[4], cpu.regs.gpr[3]];
    // A sibling may have retired the group while this exit waited for
    // the lock. Its syscall argument is not another process exit code.
    let mut stale = false;
    let alive = threads.wait(|group| {
        if !group.select_live(thread_index, cpu.generation) {
            stale = true;
            return Some(false);
        }
        let bank = match role {
            ComponentKind::Process(ProcessBinding::Upstream) => Some(process_index(vm_index(id))),
            ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) => guest_memory_layout::fork_vm_bank(fork_vm),
            _ => None,
        };
        let image = bank.and_then(|index| PROCESS_IMAGES.get(index));
        let image_exec = match role {
            // A manager-launched health check retains its fixed command.
            ComponentKind::Process(ProcessBinding::ExecGroup)
                if guest_memory_layout::CONTAINER_PROCESS
                    && !HAS_FORK_GROUP
                    && guest_memory_layout::EXEC_THREADS == 1
                    && !guest_memory_layout::EXEC_AFTER_LISTEN
                    && group.syscall().file_table() == guest_memory_layout::SUBPROCESS_TABLE =>
            {
                Some((
                    &SUBPROCESS_EXECUTABLE,
                    &SUBPROCESS_EXEC_GENERATION,
                    guest_memory_layout::exec_thread_endpoint_index(0),
                ))
            }
            ComponentKind::Process(ProcessBinding::Peer) => Some((&PEER_EXECUTABLE, &PEER_EXEC_PID, 0)),
            ComponentKind::Process(ProcessBinding::Upstream) if guest_memory_layout::PROCESS_LAYOUTS[bank?].fork_vms != 0 => {
                let image = image?;
                Some((&image.executable, &image.exec_pid, 0))
            }
            ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) if guest_memory_layout::PEER_FORK => Some((
                &FORK_VM_EXECUTABLE[fork_vm],
                &FORK_VM_EXEC_PID[fork_vm],
                guest_memory_layout::fork_vm_endpoint_index(guest_memory_layout::local_fork_vm(fork_vm)),
            )),
            _ => None,
        };
        let (grants, initial) = match image {
            Some(image) => (
                image.programs,
                image.launch.map_or(&[][..], |entry| entry.1),
            ),
            None if role == ComponentKind::Process(ProcessBinding::ExecGroup) => (
                guest_memory::workload::EXECUTABLES,
                guest_memory_layout::EXEC_CHILD_PATH.as_bytes(),
            ),
            None if matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(w)) if is_application_fork_vm(w)) => (
                guest_memory::workload::EXECUTABLES,
                guest_memory::workload::EXECUTABLE_PATH,
            ),
            None => (peer_image::EXECUTABLES, peer_image::EXECUTABLE_PATH),
        };
        if let (Some((executable, _, _)), 89) = (image_exec, nr) {
            let path = grants
                .get(executable.load(Ordering::Relaxed))
                .copied()
                .or_else(|| core::str::from_utf8(initial).ok())?;
            if let Some(result) = exec_arguments::read_exe_link(
                ram,
                arg as usize,
                cpu.regs.gpr[4] as usize,
                cpu.regs.gpr[3] as usize,
                path,
            ) {
                cpu.regs.gpr[0] = result as u64;
                return Some(true);
            }
        }
        if let (Some((executable, exec_pid, endpoint_index)), 59) = (image_exec, nr) {
            let fork_vm = matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_))) && guest_memory_layout::FORK_VM_VCPU_COUNT == 1;
            if thread_index != 0 || (!fork_vm && group.live_mask() != 1) {
                cpu.regs.gpr[0] = (-11i64) as u64;
                return Some(true);
            }
            static CAPTURE: MonitorLock<exec_arguments::ExecArguments> =
                MonitorLock::new(exec_arguments::ExecArguments::new());
            return CAPTURE.wait(|args| {
                let current = grants
                    .get(executable.load(Ordering::Relaxed))
                    .map(|s| s.as_bytes())
                    .unwrap_or(initial);
                let mut directory = [0; 255];
                let cwd = if fork_vm {
                    ram.rpc_endpoints()
                        .socket_endpoint(endpoint_index)?
                        .peer
                        .exec_cwd(&mut directory)
                } else {
                    &[]
                };
                let vectors = [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize];
                let script = group.syscall().take_script(|path, header| {
                    args.capture_script(ram, grants, path, header, vectors)
                });
                let target = script.unwrap_or_else(|| {
                    args.capture_program(ram, grants, current, cwd, arg as usize, vectors)
                });
                let index = match target {
                    Ok(index) => index,
                    // Only an idle single-threaded worker can retry without
                    // a sibling changing the address space during lookup.
                    Err(2) if script.is_none() && fork_vm && group.live_mask() == 1 => {
                        match group
                            .syscall()
                            .request_script(ram, arg as usize, rip as u64)
                        {
                            Ok(()) => cpu.spin_reply = group.syscall().waiting_endpoint_index(),
                            Err(errno) => cpu.regs.gpr[0] = (-i64::from(errno)) as u64,
                        }
                        return Some(true);
                    }
                    Err(errno) => {
                        cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                        return Some(true);
                    }
                };
                let (index, image) = match args.executable(grants, ram.image_files(), index) {
                    Ok(target) => target,
                    Err(errno) => {
                        cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                        return Some(true);
                    }
                };
                let mut ids = [0; 8];
                ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
                let ids = u64::from_le_bytes(ids);
                // Only a single-vCPU worker is guaranteed quiescent here.
                // Keep siblings intact until the image and arguments validate.
                if fork_vm && !group.retire_exec_siblings() {
                    cpu.regs.gpr[0] = (-11i64) as u64;
                    return Some(true);
                }
                initialize_elf(
                    vm_index(id),
                    guest_memory::launch_packet_limits::EXEC,
                    true,
                    image,
                )?;
                args.install(ram, ids).ok()?;
                group.reset_exec_signal_stack();
                let generation = &ram
                    .rpc_endpoints()
                    .socket_endpoint(endpoint_index)?
                    .socket_control()
                    .fork_generation;
                if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
                    ram.rpc_endpoints()
                        .fork_vm_commands
                        .get(guest_memory_layout::local_fork_vm(fork_vm))?
                        .wait(|cmd| args.publish(ids as u32, cmd));
                    // Publish the resolved interpreter, independent of argv[0].
                    let program = u32::try_from(index).ok()?.checked_add(1)?;
                    ram.rpc_endpoints()
                        .socket_endpoint(endpoint_index)?
                        .socket_control()
                        .fork_vm_program
                        .store(program, Ordering::Release);
                    generation.store(
                        ids as u32 | guest_memory_layout::EXEC_GENERATION,
                        Ordering::Release,
                    );
                } else {
                    generation.fetch_add(1, Ordering::Release);
                }
                executable.store(index, Ordering::Relaxed);
                // Keep the live thread slot across exec. A vfork child has
                // its own Linux PID but uses the reserved slot's generation.
                exec_pid.store(cpu.generation, Ordering::Release);
                Some(true)
            });
        }
        if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
            if nr == 89 {
                let kind = FORK_VM_IMAGE[fork_vm].load(Ordering::Relaxed);
                if let Some(&(path, _)) = FORK_VM_PROGRAMS.iter().find(|(_, tag)| *tag == kind) {
                    if let Some(result) = exec_arguments::read_exe_link(
                        ram,
                        arg as usize,
                        cpu.regs.gpr[4] as usize,
                        cpu.regs.gpr[3] as usize,
                        path,
                    ) {
                        cpu.regs.gpr[0] = result as u64;
                        return Some(true);
                    }
                }
            }
            if nr == 59 {
                // Only named executables from the immutable package may replace a worker.
                static CAPTURE: MonitorLock<exec_arguments::ExecArguments> =
                    MonitorLock::new(exec_arguments::ExecArguments::new());
                return CAPTURE.wait(|args| {
                    // Passenger may re-exec its own helper before replacing it with Python.
                    for (path, image_kind) in FORK_VM_PROGRAMS {
                        let Some((_, image)) =
                            ram.image_files().iter().find(|(name, _)| *name == path)
                        else {
                            continue;
                        };
                        match args.capture(
                            ram,
                            path.as_bytes(),
                            arg as usize,
                            [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize],
                        ) {
                            Err(2) => continue,
                            Err(errno) => {
                                cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                                return Some(true);
                            }
                            Ok(()) => {}
                        }
                        let mut ids = [0; 8];
                        ram.read(ram.process_ids_address(0), &mut ids).then_some(())?;
                        let ids = u64::from_le_bytes(ids);
                        // Validate the path and arguments before ending any siblings.
                        if !group.retire_exec_siblings() {
                            cpu.regs.gpr[0] = (-11i64) as u64;
                            return Some(true);
                        }
                        publish_fork_vm_helpers(vm_index(id), group);
                        initialize_elf(
                            vm_index(id),
                            guest_memory::launch_packet_limits::EXEC,
                            true,
                            image,
                        )?;
                        args.install(ram, ids).ok()?;
                        group.reset_exec_signal_stack();
                        ram.rpc_endpoints()
                            .socket_endpoint(guest_memory_layout::fork_vm_endpoint_index(
                                guest_memory_layout::local_fork_vm(fork_vm),
                            ))?
                            .socket_control()
                            .fork_generation
                            .store(
                                ids as u32 | guest_memory_layout::EXEC_GENERATION,
                                Ordering::Release,
                            );
                        if DIAGNOSTIC {
                            RAM[1].write(fork_vm_report(fork_vm) + 4, &image_kind.to_le_bytes());
                        }
                        FORK_VM_IMAGE[fork_vm].store(image_kind, Ordering::Relaxed);
                        FORK_VM_EXEC_PID[fork_vm].store(ids as u32, Ordering::Release);
                        return Some(true);
                    }
                    cpu.regs.gpr[0] = (-2i64) as u64;
                    Some(true)
                });
            }
        }
        // A private worker snapshots only the caller's thread context.
        // Other threads stay in the parent during the exec handoff.
        let fork_vm_vfork = nr == 58
            && guest_memory_layout::PEER_FORK
            && (matches!(role, ComponentKind::Process(ProcessBinding::ExecGroup) | ComponentKind::Process(ProcessBinding::ForkVm(_)))
                || role == ComponentKind::Process(ProcessBinding::Application) && guest_memory_layout::APPLICATION_CHILDREN != 0)
            && !group.vfork_active();
        if handle_vfork_exec(group, cpu, id, thread_index, (nr, arg), started, fork_vm_vfork)? {
            return Some(true);
        }
        let clone_process = nr == 56 && matches!(arg, 17 | 0x0120_0011) && cpu.regs.gpr[4] == 0;
        if guest_memory_layout::FORK_VM_COUNT != 0
            && (nr == 57 || clone_process || fork_vm_vfork)
            && (guest_memory_layout::PEER_FORK
                && matches!(role, ComponentKind::Process(ProcessBinding::Peer) | ComponentKind::Process(ProcessBinding::Upstream))
                || role == ComponentKind::Process(ProcessBinding::Application)
                    && (guest_memory_layout::APPLICATION_CHILDREN != 0
                        || nr == 57
                        || EXEC_LEASE.state() == ForkState::ExecutingChild)
                || role == ComponentKind::Process(ProcessBinding::ExecGroup)
                    && (guest_memory_layout::APPLICATION_CHILDREN != 0
                        || nr == 57
                        || EXEC_GROUP_HAS_CHILD.load(Ordering::Acquire))
                || role == ComponentKind::Process(ProcessBinding::ForkGroup) && EXEC_GROUP_HAS_CHILD.load(Ordering::Acquire)
                || matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_))))
        {
            let mut result = (-11i64) as u64;
            // Exec changes the generation flag but preserves the process.
            let parent_pid = match role {
                ComponentKind::Process(ProcessBinding::ForkVm(index)) => {
                    fork_vm_generation(index)? & !guest_memory_layout::EXEC_GENERATION
                }
                _ => 0,
            };
            for (fork_vm, destination) in FORK_THREAD_GROUPS.iter().enumerate() {
                if !same_container(vm_index(id), ORIGINAL_VMS + fork_vm) {
                    continue;
                }
                let owner = &PROCESS_PARENTS[fork_vm];
                if !owner.claim(vm_index(id), parent_pid) {
                    continue;
                }
                let vm = ORIGINAL_VMS + fork_vm;
                let _closed = TRANSLATIONS[vm].stop(start_application_processors::kick);
                result = destination
                    .wait(|child| {
                        if child.live_mask() != 0 {
                            return Some((-11i64) as u64);
                        }
                        initialize_image(vm, guest_memory::launch_packet_limits::MAIN, true)?;
                        group.fork_into(
                            ram,
                            child,
                            &RAM[vm],
                            &cpu.regs,
                            (nr == 56 && arg == 0x0120_0011).then_some(cpu.regs.gpr[9] as usize),
                            thread_group::ForkTarget::ForkVm(fork_vm),
                        )
                    })
                    .unwrap_or((-12i64) as u64);
                if result as i64 > 0 {
                    FORK_VM_TREE[fork_vm].store(process_tree(vm_index(id)), Ordering::Release);
                    if fork_vm_vfork {
                        group.wait_for_fork_vm_exec()?;
                    }
                    if DIAGNOSTIC {
                        let image_kind = FORK_VM_IMAGE[fork_vm].load(Ordering::Relaxed);
                        RAM[1].write(
                            fork_vm_report(fork_vm),
                            &[0; guest_memory_layout::FORK_VM_REPORT_SIZE],
                        );
                        RAM[1].write(fork_vm_report(fork_vm), &(result as u32).to_le_bytes());
                        RAM[1].write(fork_vm_report(fork_vm) + 4, &image_kind.to_le_bytes());
                    }
                    let queue = QUEUE_BASES[vm];
                    ADMISSION[queue].set_context_ready(true);
                    BELLS.ring(queue);
                    break;
                }
                owner.release();
            }
            cpu.regs.gpr[0] = result;
            return Some(true);
        }
        if HAS_FORK_GROUP
            && matches!(role, ComponentKind::Process(ProcessBinding::Application) | ComponentKind::Process(ProcessBinding::ExecGroup))
            && nr == 56
            && arg == 0x0120_0011
            && cpu.regs.gpr[4] == 0
        {
            cpu.regs.gpr[0] = fork_child(group, id, &cpu.regs)?;

            return Some(true);
        }
        if nr == forwarded_linux_syscalls::GETCPU {
            cpu.regs.gpr[0] = forwarded_linux_syscalls::getcpu(
                ram,
                arg as usize,
                cpu.regs.gpr[4] as usize,
                (id - QUEUE_BASES[vm_index(id)]) as u32,
            );
            return Some(true);
        }
        if nr == forwarded_linux_syscalls::SCHED_GETAFFINITY {
            cpu.regs.gpr[0] = group.get_affinity(
                ram,
                arg as i32,
                cpu.regs.gpr[4] as usize,
                cpu.regs.gpr[3] as usize,
                if matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_))) {
                    (1 << guest_memory_layout::FORK_VM_VCPU_COUNT) - 1
                } else if matches!(
                    role,
                    ComponentKind::Process(ProcessBinding::ExecGroup) | ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::Peer) | ComponentKind::Process(ProcessBinding::Upstream)
                ) {
                    1
                } else {
                    affinity(id)
                },
            );
            return Some(true);
        }
        if let Some(ret) = group.call(ram, &mut cpu.regs) {
            if PROFILE && nr == 202 {
                EXIT_PAGES[id].futex_result(cpu.regs.gpr[4], cpu.regs.gpr[9] != 0, ret);
            }
            cpu.regs.gpr[0] = ret;
            // WAIT returns zero when queued. Only a positive WAKE
            // result changed another slot. Exit may clear a child TID.
            // A successful tgkill may replace even an indefinite
            // wait with EINTR. Recheck before releasing the group.
            if nr == 60 || (nr == 234 && ret == 0) || (nr == 202 && (ret as i64) > 0) {
                if is_auxiliary_process {
                    wake_finished_futex(group, id);
                } else if nr == 202 {
                    let mut wake_mask = group.last_futex_wake();
                    while wake_mask != 0 {
                        let peer = LINUX_ID + wake_mask.trailing_zeros() as usize;
                        if peer < FORK_VM_QUEUE_BASE {
                            wake_finished_futex(group, peer);
                        }
                        wake_mask &= wake_mask - 1;
                    }
                } else {
                    for peer in LINUX_ID..FORK_VM_QUEUE_BASE {
                        wake_finished_futex(group, peer);
                    }
                }
            }
            if matches!(nr, 56 | 60 | 435) {
                if matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_))) {
                    publish_fork_vm_helpers(vm_index(id), group);
                } else if !is_auxiliary_process {
                    publish_thread_contexts(group);
                }
            }
            return Some(true);
        }
        let alive = group.forward_syscall(ram, &mut cpu.regs)?;
        cpu.spin_reply = group.syscall().waiting_endpoint_index();
        if !alive {
            if RESTART_ON_TEMPFAIL
                && id == LINUX_ID
                && nr == 231
                && arg == 75
                && group.live_mask() == 1
                && EXEC_LEASE.state() == ForkState::Idle
                && FORK_THREADS.wait(|fork_vm| fork_vm.live_mask() == 0)
            {
                RESTART_REQUESTED.store(true, Ordering::Release);
            }
            for (peer, endpoint) in group.live_endpoints() {
                let vcpu = if is_auxiliary_process { id } else { LINUX_ID + peer };
                ram.rpc_endpoints()
                    .socket_endpoint(endpoint)?
                    .own
                    .waiting_for_reply
                    .store(0, Ordering::Relaxed);
                ram.rpc_endpoints().set_clock(endpoint, false);
                FUTEX_STATE[vcpu].clear();
            }
            EXIT_CODES[vm_index(id)].store(u32::from(arg as u8), Ordering::Release);
            ram.release_shared();
            group.retire_group();
            if !is_auxiliary_process {
                publish_thread_contexts(group);
            }
        }
        Some(alive)
    })?;
    if stale {
        return Some(());
    }
    if DIAGNOSTIC && role == ComponentKind::Process(ProcessBinding::ForkGroup) {
        let start =
            guest_memory_layout::TEST_REPORT + guest_memory_layout::REPORT_CORE_CALLS + thread_index * 16;
        let result = cpu.regs.gpr[0] as i64;
        let errno = if (-4095..0).contains(&result) {
            (-result) as u64
        } else {
            0
        };
        let detail = match nr {
            202 => (arg as u32 as u64) | ((diagnostic_args[1] & 0xffff) << 32),
            56 | 61 | 0 | 1 | 3 | 7 | 23 | 232 | 271 | 281 => arg & 0xffff_ffff,
            _ => 0,
        };
        let site = (rip as u32 as u64) | ((nr & 0xffff) << 32) | (errno << 48);
        RAM[1].write(start, &site.to_le_bytes());
        RAM[1].write(start + 8, &detail.to_le_bytes());
    }
    if !alive {
        serial_progress_log::record(b"exit", vm_index(id), arg as u32);
        report_exit(role, false, u32::from(arg as u8), 0);
    }
    if DIAGNOSTIC {
        if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
            static SEQUENCE: [AtomicU64; guest_memory_layout::FORK_VM_COUNT] =
                [const { AtomicU64::new(0) }; guest_memory_layout::FORK_VM_COUNT];
            let seq = SEQUENCE[fork_vm].fetch_add(1, Ordering::Relaxed);
            let result = cpu.regs.gpr[0] as i64;
            // Record only the syscall number and an immediate errno,
            // never guest arguments or result pointers.
            let errno = if (-4095..0).contains(&result) {
                (-result) as u64
            } else {
                0
            };
            let record = ((seq + 1) << 32) | (errno << 16) | (nr & 0xffff);
            let offset = guest_memory_layout::REPORT_FORK_VM_CALLS
                + fork_vm * guest_memory_layout::FORK_VM_CALL_BYTES
                + (seq as usize % (guest_memory_layout::FORK_VM_CALL_BYTES / 8)) * 8;
            RAM[1].write(
                guest_memory_layout::TEST_REPORT + offset,
                &record.to_le_bytes(),
            );
            RAM[1].write(fork_vm_report(fork_vm) + 8, &nr.to_le_bytes());
            RAM[1].write(fork_vm_report(fork_vm) + 16, &cpu.regs.gpr[0].to_le_bytes());
        }
    }
    if DIAGNOSTIC
        && matches!(role, ComponentKind::Process(ProcessBinding::ExecGroup) | ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::ForkVm(_)))
        && matches!(nr, 33 | 56 | 58 | 59 | 60 | 61 | 80 | 231 | 247 | 293 | 435)
    {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        let sequence = SEQUENCE.fetch_add(1, Ordering::Relaxed);
        let start = guest_memory_layout::TEST_REPORT
            + guest_memory_layout::REPORT_PROCESS
            + (sequence as usize % 16) * 16;
        let process = match role {
            ComponentKind::Process(ProcessBinding::ExecGroup) => 1,
            ComponentKind::Process(ProcessBinding::ForkVm(index)) => 2 + index as u64,
            _ => 0,
        };
        let label = ((sequence + 1) << 32) | (process << 16) | (nr & 0xffff);
        RAM[1].write(start, &label.to_le_bytes());
        RAM[1].write(start + 8, &cpu.regs.gpr[0].to_le_bytes());
    }
    if matches!(nr, 9 | 10 | 11 | 12 | 28) {
        check_tables(vm_index(id));
    }
    if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
        if !alive {
            stop_fork_vm_vcpus(fork_vm);
            drop(exclusive);
            publish_fork_vm_termination(fork_vm, thread_group::ChildTermination::Exit(arg as u8))?;
            return Some(());
        }
    }
    if !alive && role == ComponentKind::Process(ProcessBinding::Application) && guest_memory_layout::FORK_VM_COUNT != 0 {
        let page = ram.rpc_endpoints().socket_endpoint(0)?.socket_control();
        let pid = page.service_generation.load(Ordering::Acquire).max(1);
        page.exited_generation.store(pid, Ordering::Release);
    }
    if !alive && role == ComponentKind::Process(ProcessBinding::ForkGroup) {
        if EXEC_GROUP_HAS_CHILD.load(Ordering::Acquire) {
            EXEC_GROUP_THREADS.wait(|parent| {
                ram.rpc_endpoints()
                    .socket_endpoint(3)?
                    .socket_control()
                    .vfork_generation
                    .store(0, Ordering::Release);
                parent.child_exited(arg as u8);
                EXEC_GROUP_HAS_CHILD.store(false, Ordering::Release);
                Some(())
            })?;
        } else {
            THREADS.wait(|parent| parent.child_exited(arg as u8));
        }
        return Some(());
    }
    if !alive {
        cpu.alive = false;
    }
    if DIAGNOSTIC {
        let report = guest_memory_layout::TEST_REPORT;
        let result = cpu.regs.gpr[0];
        if let ComponentKind::Process(ProcessBinding::ForkVm(fork_vm)) = role {
            if (nr == 9 && (result as i64) < 0) || (nr == 12 && arg != 0 && result != arg) {
                let start = report
                    + guest_memory_layout::REPORT_ALLOCATION_FAILURES
                    + fork_vm * guest_memory_layout::ALLOCATION_FAILURE_BYTES;
                let values = [
                    nr,
                    diagnostic_args[0],
                    diagnostic_args[1],
                    diagnostic_args[2],
                    result,
                ];
                for (i, value) in values
                    .into_iter()
                    .chain(ram.allocation_stats()[1..].iter().map(|v| *v as u64))
                    .enumerate()
                {
                    RAM[1].write(start + i * 8, &value.to_le_bytes());
                }
            }
        }
        if nr == 9 && cpu.regs.gpr[0] as i64 == -12 {
            for (i, value) in ram.allocation_stats().into_iter().enumerate() {
                RAM[1].write(report + 328 + i * 8, &value.to_le_bytes());
            }
        }
        if let Some(index) = [9, 10, 56, 158].iter().position(|&x| x == nr) {
            for (i, value) in diagnostic_args
                .into_iter()
                .chain([cpu.regs.gpr[0]])
                .enumerate()
            {
                RAM[1].write(report + 200 + index * 32 + i * 8, &value.to_le_bytes());
            }
        }
        let trace = report
            + 96
            + (if is_auxiliary_process {
                guest_memory_layout::BASE_THREAD_CAPACITY - 1
            } else {
                thread_index
            }) * 16;
        RAM[1].write(trace, &nr.to_le_bytes());
        RAM[1].write(trace + 8, &cpu.regs.gpr[0].to_le_bytes());
        if cpu.regs.gpr[0] == (-38i64) as u64 {
            static UNSUPPORTED_SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let seq = UNSUPPORTED_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let record = ((seq + 1) << 32) | u64::from(nr as u32);
            RAM[1].write(
                report + guest_memory_layout::REPORT_UNSUPPORTED + (seq as usize % 16) * 8,
                &record.to_le_bytes(),
            );
            let mut seen = [0];
            RAM[1].read(report, &mut seen);
            if seen == [0] {
                RAM[1].write(report + 1, &(nr as u32).to_le_bytes());
                RAM[1].write(report + 5, &(-38i32).to_le_bytes());
                RAM[1].write(report, &[1]);
            }
        }
        if !alive {
            if role == ComponentKind::Process(ProcessBinding::Application) {
                let ms = elapsed_ms()?
                    .saturating_add(1)
                    .saturating_sub(RUN_START.load(Ordering::Relaxed));
                RAM[1].write(
                    report + guest_memory_layout::REPORT_RUNTIME,
                    &ms.to_le_bytes(),
                );
            }
            RAM[1].write(report + 10, &(arg as u32).to_le_bytes());
            RAM[1].write(report + 9, &[1]);
        }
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
    let from_exec_group = role == ComponentKind::Process(ProcessBinding::ExecGroup);
    let owner = EXEC_LEASE.state();
    let ret = if !same_container(vm_index(id), 3)
        || (from_exec_group && owner != ForkState::ExecutingChild)
        || (!from_exec_group && owner == ForkState::ExecutingChild)
        || EXEC_GROUP_HAS_CHILD.load(Ordering::Acquire)
    {
        (-11i64) as u64
    } else {
        let _stopped = TRANSLATIONS[3].stop(start_application_processors::kick);
        FORK_THREADS.wait(|child| {
            if child.live_mask() != 0 {
                return Some((-11i64) as u64);
            }
            if FORK_IMAGE_IS_EXEC.load(Ordering::Relaxed) != from_exec_group {
                FORK_IMAGE_IS_EXEC.store(from_exec_group, Ordering::Relaxed);
                initialize_image(3, guest_memory::launch_packet_limits::MAIN, true)?;
            }
            let ret = group.fork_into(
                ram,
                child,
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
                FORK_FIRST_ENTRY.store(true, Ordering::Release);
                if from_exec_group {
                    EXEC_GROUP_HAS_CHILD.store(true, Ordering::Release);
                }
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
    let is_application_exec = guest_memory_layout::CONTAINER_PROCESS
        && !guest_memory_layout::EXEC_AFTER_LISTEN
        && role == ComponentKind::Process(ProcessBinding::Application)
        && thread_index == 0;
    if is_application_exec || HAS_FORK_GROUP && matches!(role, ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::Application)) {
        if nr == 59
            && guest_memory_layout::EXEC_CHILD
            && role == ComponentKind::Process(ProcessBinding::ForkGroup)
            && !group.vfork_active()
        {
            if EXEC_GROUP_HAS_CHILD.load(Ordering::Acquire) {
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
            guest_memory_layout::EXEC_CHILD_PATH.as_bytes(),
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
        guest_memory_layout::EXEC_CHILD_PATH.as_bytes(),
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
            guest_memory_layout::EXEC_CHILD_PATH.as_bytes(),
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
