#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
use super::{channel, vmcs_fields, interrupt, memory, nic_mmio, nic_driver_calls, platform, vmx, vtd};
use super::capability::{BankReservation, Right, Space};
use channel::{Role, PREFORK, SQL_RECOVERY_TEST};
use core::sync::atomic::Ordering::Relaxed;
use memory::{Ept, Ram, Table};
use super::exec_arguments;
#[allow(dead_code)]
mod peer_image { include!(concat!(env!("GUEST_DIR"), "/peer-process.rs")); }
#[allow(dead_code)]
mod loopback_image { include!(concat!(env!("GUEST_DIR"), "/loopback-process.rs")); }
#[allow(dead_code)]
mod second_image { include!(concat!(env!("GUEST_DIR"), "/second-process.rs")); }
// Both prefork groups can launch a subprocess, but only one descriptor table and
// one exec image are reserved. Hold ownership from vfork through child exit.
// A forked worker can also replace its image in the dormant exec VM. It keeps
// the worker's PID and descriptor table while the original vCPU is suspended.
const FORK_EXEC_OWNER: usize = usize::MAX - 1;
const MANAGER_EXEC_OWNER: usize = usize::MAX - 2;
const NO_VFORK_PARENT: usize = usize::MAX;
static VFORK_PARENT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(NO_VFORK_PARENT);
static MANAGER_EXEC_STATUS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(u32::MAX);
static EXEC_STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
// After a fork child execs in VM 0 its former VM 3 has no live thread.
// The exec process retains table 3; its own fork uses table 2 on mailbox 3.
static NESTED_CHILD: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
// Different parents can allocate the same numeric PID. Force the destination
// VMCS to load its saved user state on the first turn of every new child.
static FORK_FIRST_ENTRY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static FORK_IMAGE_IS_EXEC: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
static NESTED_EXEC_PID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
const RESTART_ON_TEMPFAIL: bool = matches!(option_env!("LINUX_RESTART_ON_TEMPFAIL"), Some(v) if matches!(v.as_bytes(), b"1"));
const _: () = assert!(!RESTART_ON_TEMPFAIL || PREFORK);
static RESTART_REQUESTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
const SSH: bool = matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"dropbearmulti");
const ORIGINAL_ROLES: [Role; 5] = [
    if channel::EXEC_CHILD { Role::ExecChild } else if SQL_RECOVERY_TEST { Role::SqlRecovery } else { Role::App },
    Role::Kernel,
    if channel::PRIVATE_ETHERNET { Role::PeerProcess } else { Role::Nic },
    if channel::PRIVATE_ETHERNET { Role::Kernel } else if PREFORK { Role::ForkChild } else if SSH { Role::Shell } else if SQL_RECOVERY_TEST { Role::SqlWriter } else { Role::Web },
    Role::Linux,
];
const ORIGINAL_VMS: usize = ORIGINAL_ROLES.len();
const SECOND_PROCESS: usize = ORIGINAL_VMS + channel::WORKER_VMS;
const FOURTH_PROCESS: usize = SECOND_PROCESS + 2;
const EXTRA_VMS: usize = 2 * channel::ADDITIONAL_PROCESSES;
const VM_COUNT: usize = SECOND_PROCESS + EXTRA_VMS;
const ROLES: [Role; VM_COUNT] = {
    let mut roles = [Role::Linux; VM_COUNT];
    let mut i = 0;
    while i < VM_COUNT {
        roles[i] = match i {
            _ if i >= SECOND_PROCESS && (i - SECOND_PROCESS) % 2 == 0 => Role::SecondProcess,
            _ if i >= SECOND_PROCESS => Role::Kernel,
            _ if i < ORIGINAL_VMS => ORIGINAL_ROLES[i],
            _ => Role::Worker(i - ORIGINAL_VMS),
        };
        i += 1;
    }
    roles
};
const IMAGES: [&[u8]; 5] = [
    if SQL_RECOVERY_TEST { include_bytes!(env!("LINUX_HTTPD")) } else { include_bytes!(concat!(env!("GUEST_DIR"), "/app.elf")) },
    include_bytes!(concat!(env!("GUEST_DIR"), "/kernel.elf")),
    include_bytes!(concat!(env!("GUEST_DIR"), "/driver.elf")),
    if SSH {
        include_bytes!(env!("SHELL_ELF"))
    } else if SQL_RECOVERY_TEST || PREFORK { include_bytes!(env!("LINUX_HTTPD")) } else {
        include_bytes!(concat!(env!("GUEST_DIR"), "/auxiliary.elf"))
    },
    include_bytes!(env!("LINUX_HTTPD")),
];
const LINUX_ID: usize = 4;
const WORKER_QUEUE_BASE: usize = LINUX_ID + channel::PRIMARY_THREADS;
const VCPUS: usize = WORKER_QUEUE_BASE + EXTRA_VMS + channel::WORKER_VMS * channel::WORKER_VCPUS;
const PROFILE: bool = matches!(option_env!("SYSCALL_EXITS"), Some(s) if matches!(s.as_bytes(), b"1"));
const _: () = assert!(!PROFILE || matches!(option_env!("MONITOR_SERIAL"), Some(s) if matches!(s.as_bytes(), b"1")));
static EXIT_PAGES: [super::syscall_exits::Page; VCPUS * PROFILE as usize] =
    [const { super::syscall_exits::Page::new() }; VCPUS * PROFILE as usize];

fn vm_index(id: usize) -> usize {
    if id >= WORKER_QUEUE_BASE { ORIGINAL_VMS + (id - WORKER_QUEUE_BASE) / channel::WORKER_VCPUS } else { id.min(LINUX_ID) }
}
static THREADS: super::lock::Lock<super::threads::Threads> = super::lock::Lock::new(
    super::threads::Threads::new(),
);
static PEER_THREADS: super::lock::Lock<super::threads::Threads> = super::lock::Lock::new(
    super::threads::Threads::with_mailboxes(0, channel::PEER_THREAD_SLOTS, &memory::PEER_MAILBOXES),
);
const HELPER_COUNT: usize = match channel::PROCESS_SLOTS.last() {
    Some(last) => last.helpers + last.threads - 1,
    None => 0,
};
static PROCESS_HELPERS: [super::lock::Lock<vmx::Cpu>; HELPER_COUNT] =
    [const { super::lock::Lock::new(vmx::Cpu::new()) }; HELPER_COUNT];
struct ProcessImage {
    files: memory::ImageFiles,
    programs: &'static [&'static str],
    executable: core::sync::atomic::AtomicUsize,
    exec_pid: core::sync::atomic::AtomicU32,
    launch: Option<(&'static [u8], &'static [u8])>,
    kernel: &'static [u8],
    threads: super::lock::Lock<super::threads::Threads>,
}
impl ProcessImage {
    const fn new(index: usize, files: memory::ImageFiles, programs: &'static [&'static str], launch: Option<(&'static [u8], &'static [u8])>, kernel: &'static [u8]) -> Self {
        let threads = super::threads::Threads::with_mailboxes(
            0, channel::PROCESS_SLOTS[index].threads, memory::PROCESS_BANKS[index]);
        Self { files, programs, executable: core::sync::atomic::AtomicUsize::new(usize::MAX),
            exec_pid: core::sync::atomic::AtomicU32::new(0), launch, kernel, threads: super::lock::Lock::new(threads) }
    }
}
static PROCESS_IMAGES: [ProcessImage; channel::ADDITIONAL_PROCESSES] =
    include!(concat!(env!("GUEST_DIR"), "/process-images.rs"));
fn process_index(vm: usize) -> usize { (vm - SECOND_PROCESS) / 2 }
static SHELL_THREADS: super::lock::Lock<super::threads::Threads> = super::lock::Lock::new(
    super::threads::Threads::with_endpoint(Role::Shell.primary_socket_slot().unwrap(), 1),
);
static FORK_THREADS: super::lock::Lock<super::threads::Threads> = super::lock::Lock::new(
    super::threads::Threads::child_group(Role::ForkChild.primary_socket_slot().unwrap()),
);
static RECOVERY_THREADS: super::lock::Lock<super::threads::Threads> = super::lock::Lock::new(
    super::threads::Threads::with_endpoint(channel::exec_thread_mailbox(0), channel::EXEC_THREADS),
);
// A workload exit publishes its status before its final vCPU retires.
static EXIT_CODES: [core::sync::atomic::AtomicU32; ROLES.len()] =
    [const { core::sync::atomic::AtomicU32::new(u32::MAX) }; ROLES.len()];
static TRANSLATIONS: [super::rendezvous::Rendezvous; VM_COUNT] = [const { super::rendezvous::Rendezvous::new() }; VM_COUNT];
static RAM: [Ram; VM_COUNT] = {
    let mut guests = [const { Ram::new() }; VM_COUNT];
    if channel::PRIVATE_ETHERNET {
        guests[2] = Ram::with_mailboxes(peer_image::FILES, &memory::PEER_MAILBOXES);
        guests[3] = Ram::with_mailboxes(&[], &memory::PEER_MAILBOXES);
    }
    if channel::PEER_FORK {
        let mut vm = ORIGINAL_VMS;
        while vm < SECOND_PROCESS {
            let worker = vm - ORIGINAL_VMS;
            guests[vm] = match channel::worker_bank(worker) {
                None if channel::primary_worker(worker) => Ram::new(),
                Some(bank) => Ram::with_mailboxes(PROCESS_IMAGES[bank].files, memory::PROCESS_BANKS[bank]),
                None => Ram::with_mailboxes(peer_image::FILES, &memory::PEER_MAILBOXES),
            };
            vm += 1;
        }
    }
    let mut index = 0;
    while index < PROCESS_IMAGES.len() {
        let vm = SECOND_PROCESS + 2 * index;
        let bank = memory::PROCESS_BANKS[index];
        guests[vm] = Ram::with_mailboxes(PROCESS_IMAGES[index].files, bank);
        guests[vm + 1] = Ram::with_mailboxes(&[], bank);
        index += 1;
    }
    guests
};
pub(crate) fn reserve_guest_memory(mut allocate: impl FnMut(usize) -> Option<&'static mut [core::sync::atomic::AtomicU8]>) -> Option<()> {
    memory::reserve_worker_banks(&mut allocate)?;
    for (role, ram) in ROLES.iter().zip(&RAM) {
        if *role != Role::Kernel { continue; }
        let (_, quota) = ram.mailboxes().storage_budget();
        if let Some(mib) = quota.filter(|s| !s.is_empty()) {
            ram.reserve_storage(mib, &mut allocate)?;
            ram.publish_file_data()?;
        }
    }
    Some(())
}
// VM memory and device ownership are initialized before a core enters this loop.
use super::runqueue::{Doorbells, ReplyHint};
static REPLY_HINTS: [ReplyHint; VCPUS] = [const { ReplyHint::new() }; VCPUS];
const BELL_BANKS: usize = (VCPUS + 1).div_ceil(super::runqueue::BELL_BANK_SLOTS);
static BELLS: Doorbells<BELL_BANKS> = Doorbells::new();
// The thread-group lock serializes parking and waking. The timer only
// uses this published hint to decide which groups to visit.
const FUTEX_IDLE: u8 = 0;
const FUTEX_WAITING: u8 = 1;
const FUTEX_TIMED: u8 = 2;
static FUTEX_STATE: [core::sync::atomic::AtomicU8; VCPUS] =
    [const { core::sync::atomic::AtomicU8::new(FUTEX_IDLE) }; VCPUS];
use super::channel::DIAGNOSTIC;
use core::sync::atomic::AtomicU64;
const CHECK_TABLES: bool = matches!(option_env!("CHECK_GUEST_TABLES"), Some(v) if matches!(v.as_bytes(), b"1"));
const _: () = assert!(!CHECK_TABLES || DIAGNOSTIC);
static EPTS: [super::lock::Lock<Ept>; VM_COUNT] = [const { super::lock::Lock::new(Ept::new()) }; VM_COUNT];
fn worker_report(worker: usize) -> usize {
    channel::TEST_REPORT + channel::REPORT_WORKERS + worker * channel::WORKER_REPORT_SIZE
}
// Keep the PID in the low word to revalidate the incarnation after a stop.
// An untagged PID means SIGKILL. A default SIGINT or SIGTERM becomes irreversible
// before draining IPC, even if a second vCPU was about to change its mask.
const SIGNAL_REQUEST: u64 = 1 << 32;
const SIGNAL_DRAIN: u64 = 1 << 33;
const INTERRUPT_REQUEST: u64 = 1 << 34;
static WORKER_SIGNAL: [AtomicU64; channel::WORKER_VMS] =
    [const { AtomicU64::new(0) }; channel::WORKER_VMS];

// A VM slot is initialized under an exclusive claim. The VM number stored here
// identifies the caller; its child PID is validated again when publishing exit.
static PROCESS_PARENTS: [core::sync::atomic::AtomicUsize; channel::WORKER_VMS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; channel::WORKER_VMS];

// Root VM plus one, inherited at fork rather than following a parent
// slot that could have been released or recycled since the fork.
static WORKER_TREE: [core::sync::atomic::AtomicUsize; channel::WORKER_VMS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; channel::WORKER_VMS];

fn process_tree(vm: usize) -> usize {
    match ROLES[vm] {
        Role::Worker(index) => WORKER_TREE[index].load(core::sync::atomic::Ordering::Acquire),
        _ => vm + 1,
    }
}

fn worker_parent_vm(index: usize) -> Option<usize> {
    let encoded = PROCESS_PARENTS[index].load(core::sync::atomic::Ordering::Acquire);
    encoded.checked_sub(1).filter(|&vm| vm < ROLES.len())
}

fn worker_parent(index: usize) -> Option<Role> {
    worker_parent_vm(index).map(|vm| ROLES[vm])
}

fn signal_worker(caller: usize, pid: u64, signal: u64) -> i64 {
    use core::sync::atomic::Ordering::{Acquire, Release};
    let (pid, group) = match super::threads::worker_target(pid) {
        Ok(target) => target, Err(errno) => return errno,
    };
    let generation_of = |index: usize| {
        let slot = channel::worker_mailbox(channel::local_worker(index));
        let mail = RAM[ORIGINAL_VMS + index].mailboxes().socket_endpoint(slot)?;
        Some(mail.socket_control().fork_generation.load(Acquire))
    };
    let in_tree = |index: usize| {
        let target = ORIGINAL_VMS + index;
        caller != target && same_container(caller, target)
            && super::threads::tree_signal_target(process_tree(caller), process_tree(target),
                group, pid as u32, generation_of(index).unwrap_or(0))
    };
    let deliver = |parent_vm: usize, nested: Option<usize>| thread_group(parent_vm).wait(|parent| {
        let lookup = if let Some(index) = nested {
            // Exit clears the generation under this same lock. The parent's
            // wait table may already belong to a new process in its old slot.
            if !in_tree(index) { return -3; }
            Ok(Some(index))
        } else if caller == parent_vm {
            parent.signal_target(pid as i32, signal == 0 && !group)
        } else {
            let Role::Worker(source) = ROLES[caller] else { return -3; };
            if worker_parent_vm(source) != Some(parent_vm) || !same_container(caller, parent_vm) { return -3; }
            let slot = channel::worker_mailbox(channel::local_worker(source));
            let Some(mail) = RAM[caller].mailboxes().socket_endpoint(slot) else { return -3; };
            let generation = mail.socket_control().fork_generation.load(Acquire);
            parent.sibling_target(source, generation, pid as i32).map(Some)
        };
        let index = match lookup {
            Ok(None) => return 0,
            Ok(Some(index)) => index,
            Err(errno) => return errno,
        };
        let target = ORIGINAL_VMS + index;
        if caller == target || worker_parent_vm(index) != Some(parent_vm)
            || !same_container(caller, target) { return -1; }
        let Some(generation) = generation_of(index) else { return -3; };
        if generation & !channel::EXEC_GENERATION != pid as u32 { return -3; }
        if group {
            let has_children = (0..channel::WORKER_VMS).any(|i| worker_parent_vm(i) == Some(target));
            if let Err(errno) = super::threads::check_worker_group(&RAM[target], pid, has_children) {
                return errno;
            }
        }
        if signal == 0 { return 0; }
        if signal == 9 {
            WORKER_SIGNAL[index].store(pid, Release);
        } else {
            let tag = if signal == super::threads::SIGINT { INTERRUPT_REQUEST } else { 0 };
            let request = pid | SIGNAL_REQUEST | tag;
            // Coalesce duplicates. Never replace SIGKILL or a committed exit.
            if let Err(old) = WORKER_SIGNAL[index].compare_exchange(0, request, Release, Relaxed) {
                if old & SIGNAL_REQUEST != 0 && old != request { return -11; }
            }
        }
        BELLS.ring(QUEUE_BASES[target]);
        0
    });
    // Consult the common parent without nesting thread-group locks.
    let direct = deliver(caller, None);
    if direct != -3 { return direct; }
    let Role::Worker(source) = ROLES[caller] else { return direct; };
    let Some(parent) = worker_parent_vm(source) else { return direct; };
    let sibling = deliver(parent, None);
    if sibling != -3 || group { return sibling; }
    // A supervisor can stop a subprocess after its immediate parent dies.
    // Only take the target parent's lock, then revalidate the candidate.
    for index in 0..channel::WORKER_VMS {
        let Some(owner) = worker_parent_vm(index) else { continue; };
        if owner != caller && owner != parent && matches!(ROLES[owner], Role::Worker(_)) && in_tree(index) {
            return deliver(owner, Some(index));
        }
    }
    -3
}

// Close both lanes before releasing the translation stop or reporting the
// PID to its parent. An older exit waiting for that stop must be discarded.
fn stop_worker_lanes(worker: usize) {
    let base = QUEUE_BASES[ORIGINAL_VMS + worker];
    for admission in &ADMISSION[base..base + channel::WORKER_VCPUS] {
        admission.set_context_ready(false);
    }
}

// Preserve terminations when Passenger reuses a short-lived helper's VM slot.
fn publish_worker_termination(worker: usize, status: super::threads::Termination) -> Option<()> {
    // Several process VMs can have the same role but distinct wait queues.
    let parent = thread_group(worker_parent_vm(worker)?);
    parent.wait(|group| {
        WORKER_SIGNAL[worker].store(0, core::sync::atomic::Ordering::Release);
        let pid = RAM[ORIGINAL_VMS + worker].mailboxes().socket_endpoint(channel::worker_mailbox(channel::local_worker(worker)))?.socket_control().fork_generation
            .swap(0, core::sync::atomic::Ordering::AcqRel) & !channel::EXEC_GENERATION;
        if channel::PEER_FORK {
            RAM[ORIGINAL_VMS + worker].mailboxes().worker_commands.get(channel::local_worker(worker))?
                .wait(|cmd| *cmd = exec_arguments::CommandLine::new());
        }
        if group.worker_pid_at(worker) == Some(pid as i32) { group.worker_terminated(worker, status)?; }
        WORKER_TREE[worker].store(0, core::sync::atomic::Ordering::Release);
        PROCESS_PARENTS[worker].store(0, core::sync::atomic::Ordering::Release);
        Some(())
    })
}

fn report_exit(role: Role, fault: bool, code: u32, rip: u64) {
    if !DIAGNOSTIC { return; }
    let source = match role {
        Role::Linux => 0, Role::ExecChild => 1, Role::ForkChild => 2,
        Role::Worker(slot) => 3 + slot, _ => return,
    };
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let seq = SEQUENCE.fetch_add(1, Relaxed);
    let offset = channel::TEST_REPORT + channel::REPORT_EXITS + (seq as usize % 8) * 16;
    let label = ((seq + 1) << 48) | ((source as u64) << 40) | (u64::from(fault) << 32) | u64::from(code);
    RAM[1].write(offset + 8, &rip.to_le_bytes());
    RAM[1].write(offset, &label.to_le_bytes());
}
fn check_tables(index: usize) {
    if CHECK_TABLES {
        EPTS[index].wait(|ept| ept.check_isolation(&RAM[index], ROLES[index]));
        TABLE_CHECKS.fetch_add(1, Relaxed);
    }
}
fn change_grant(vm: usize, index: usize, writable: Option<bool>) -> Option<()> {
    let _closed = TRANSLATIONS.get(vm)?.stop(crate::smp::kick);
    EPTS.get(vm)?.wait(|ept| ept.set_grant(&RAM[vm], index, writable))?;
    check_tables(vm);
    Some(())
}
static TABLE_CHECKS: AtomicU64 = AtomicU64::new(0);
static PARKS: AtomicU64 = AtomicU64::new(0);
static REPLY_BELLS: AtomicU64 = AtomicU64::new(0);
static IDLE_RETURNS: AtomicU64 = AtomicU64::new(0);
static INVALIDATIONS: AtomicU64 = AtomicU64::new(0);

fn wake_finished_futex(group: &super::threads::Threads, id: usize) {
    if FUTEX_STATE[id].load(Relaxed) != FUTEX_IDLE && !group.futex_waiting(id - QUEUE_BASES[vm_index(id)]) {
        FUTEX_STATE[id].store(FUTEX_IDLE, Relaxed);
        BELLS.ring(id);
    }
}

fn thread_group(vm: usize) -> &'static super::lock::Lock<super::threads::Threads> {
    match ROLES[vm] {
        Role::SecondProcess => &PROCESS_IMAGES[process_index(vm)].threads,
        Role::PeerProcess => &PEER_THREADS,
        Role::Worker(index) => &WORKER_THREADS[index],
        Role::Linux => &THREADS,
        Role::ExecChild | Role::SqlRecovery => &RECOVERY_THREADS,
        Role::ForkChild => &FORK_THREADS,
        _ => &SHELL_THREADS,
    }
}

fn service_timers(ms: u64) {
    memory::publish_clock(ms);
    if DIAGNOSTIC {
        for (i, count) in [&memory::JIT_PUBLISH, &memory::JIT_REOPEN, &TABLE_CHECKS].into_iter().enumerate() {
            RAM[1].write(channel::TEST_REPORT + channel::REPORT_JIT + 8 * i, &count.load(Relaxed).to_le_bytes());
        }
        for (i, count) in [&PARKS, &REPLY_BELLS, &IDLE_RETURNS, &INVALIDATIONS].into_iter().enumerate() {
            RAM[1].write(channel::TEST_REPORT + channel::REPORT_SCHEDULER + 8 * i, &count.load(Relaxed).to_le_bytes());
        }
    }
    for (ram, role) in RAM.iter().zip(ROLES) {
        if role == Role::Kernel { ram.mailboxes().advance_clocks(ms); }
    }
    for (id, state) in FUTEX_STATE.iter().enumerate() {
        // A published reply must eventually run its client even when the
        // notification was missed. Never consume the reply on the timer core.
        if BELLS.is_sleeping(id) {
            let vm = vm_index(id);
            if ROLES[vm].linux_abi() && REPLY_HINTS[id].ready(|endpoint| {
                RAM[vm].mailboxes().socket_endpoint(endpoint).is_some_and(|m| m.unread())
            }) {
                thread_group(vm).with(|group| {
                    if group.has_socket_reply(id - QUEUE_BASES[vm]) {
                        BELLS.wake_socket(id);
                    }
                });
            }
        }
        if state.load(core::sync::atomic::Ordering::Acquire) != FUTEX_TIMED { continue; }
        let group = thread_group(vm_index(id));
        group.with(|group| wake_finished_futex(group, id));
    }
    // Also release idle pool cores to reconsider affinity and queue transfers.
    BELLS.tick();
}

const CAP_SLOTS: usize = channel::SOCKET_BELL_BASE as usize + channel::SOCKET_ENDPOINTS;
static CAPS: [super::lock::Lock<Space<CAP_SLOTS>>; VM_COUNT] =
    [const { super::lock::Lock::new(Space::new()) }; VM_COUNT];

// A queue bank is a VM namespace. The current images retain their original
// external vCPU numbers for the guest ABI and hardware diagnostics.
const QUEUE_SLOTS: [usize; VM_COUNT + 1] = {
    let mut slots = [1; VM_COUNT + 1];
    let mut vm = ORIGINAL_VMS;
    while vm < VM_COUNT { slots[vm] = (1 << channel::WORKER_VCPUS) - 1; vm += 1; }
    slots[LINUX_ID] = (1 << channel::PRIMARY_THREADS) - 1;
    slots
};
static RUN_QUEUE: super::runqueue::RunQueue<{ VM_COUNT + 1 }> = super::runqueue::RunQueue::new(QUEUE_SLOTS);
const MANAGER_BANK: usize = VM_COUNT;
const MANAGER_VCPU: usize = VCPUS;
const QUEUE_BASES: [usize; VM_COUNT + 1] = {
    let mut bases = [0; VM_COUNT + 1];
    let mut i = 0;
    while i <= VM_COUNT {
        bases[i] = if i <= LINUX_ID { i } else { WORKER_QUEUE_BASE + (i - ORIGINAL_VMS) * channel::WORKER_VCPUS };
        i += 1;
    }
    bases
};
const POOL_SIZE: usize = channel::THREAD_POOL_MASK.count_ones() as usize;
static PRIMARY_PTHREADS: [super::lock::Lock<vmx::Cpu>; channel::PRIMARY_HELPERS] =
    [const { super::lock::Lock::new(vmx::Cpu::new()) }; channel::PRIMARY_HELPERS];
static POOLED_PTHREADS: [super::lock::Lock<vmx::Cpu>; POOL_SIZE] =
    [const { super::lock::Lock::new(vmx::Cpu::new()) }; POOL_SIZE];
static WORKER_TURNS: [core::sync::atomic::AtomicUsize; VCPUS] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; VCPUS];
// A forked child must begin with the same ELF layout as its parent before
// copying the mutable pages. Only a monitor-validated exec changes this tag.
static WORKER_IMAGE: [core::sync::atomic::AtomicU32; channel::WORKER_VMS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; channel::WORKER_VMS];
use channel::WORKER_PROGRAMS;
// The primary's subprocess can replace itself while holding its single vCPU.
static SUBPROCESS_EXEC_GENERATION: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static SUBPROCESS_EXECUTABLE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);
static PEER_EXEC_PID: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static PEER_EXECUTABLE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(usize::MAX);
static WORKER_EXECUTABLE: [core::sync::atomic::AtomicUsize; channel::WORKER_VMS] =
    [const { core::sync::atomic::AtomicUsize::new(usize::MAX) }; channel::WORKER_VMS];
static WORKER_EXEC_PID: [core::sync::atomic::AtomicU32; channel::WORKER_VMS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; channel::WORKER_VMS];
static WORKER_THREADS: [super::lock::Lock<super::threads::Threads>; channel::WORKER_VMS] =
    [const { super::lock::Lock::new(super::threads::Threads::child_group(0)) }; channel::WORKER_VMS];

fn publish_worker_helpers(vm: usize, group: &super::threads::Threads) {
    if channel::WORKER_VCPUS == 2 {
        let lane = QUEUE_BASES[vm] + 1;
        let ready = super::runqueue::thread_for_turn(group.live_mask(), 1, 2, 0).is_some();
        ADMISSION[lane].set_context_ready(ready);
        if ready { BELLS.ring(lane); }
    }
}

fn publish_thread_contexts(group: &super::threads::Threads) {
    let live = group.live_mask();
    for (slot, admission) in ADMISSION[LINUX_ID..WORKER_QUEUE_BASE].iter().enumerate() {
        admission.set_context_ready(live & (1 << slot) != 0);
    }
    BELLS.tick();
}

fn run_core(
    hw: &vmx::Hardware,
    core: usize,
    mut nic: NicSlot,
    mut run: impl FnMut(usize, &mut Option<usize>, Option<&mut nic_mmio::Device>) -> Option<bool>,
) -> Option<()> {
    let mut cursor = 0;
    let mut previous = None;
    let sleeper = (core != 0).then(crate::cpu::MonitorSupported::detect).flatten();
    let mut last_tick = 0;
    loop {
        let before = BELLS.epoch.load(core::sync::atomic::Ordering::Acquire);
        if core == 0 {
            if let Some((seconds, nanos)) = crate::ticks::clock(1) {
                let ms = seconds * 1000 + nanos / 1_000_000;
                if ms != last_tick { last_tick = ms; service_timers(ms); }
            }
        }
        let placed = |vm: usize| {
            if vm == MANAGER_BANK { return core == 0; }
            PLACEMENT[vm].load(core::sync::atomic::Ordering::Acquire) as usize & (1 << core) != 0
        };
        let runnable = |vm, id: usize| {
            if vm == MANAGER_BANK { return !BELLS.is_sleeping(id); }
            ADMISSION[id].retiring() || (ADMISSION[id].runnable() && !BELLS.is_sleeping(id))
        };
        let ready = super::runqueue::eligible(&QUEUE_BASES, QUEUE_SLOTS, placed, runnable);
        if let Some(turn) = RUN_QUEUE.claim(ready, cursor) {
            let banked = turn.id();
            cursor = banked + 1;
            let vm = banked / usize::BITS as usize;
            let id = QUEUE_BASES[vm] + banked % usize::BITS as usize;
            let Some(turn) = turn.recheck(|_| placed(vm) && runnable(vm, id)) else { continue; };
            if vm == MANAGER_BANK {
                if MANAGER.wait(|manager| manager.step(hw, previous != Some(MANAGER_BANK), &mut nic)).is_some() {
                    turn.yield_now();
                } else if option_env!("MONITOR_SERIAL") == Some("1") {
                    super::serial_status::record(b"manager-stopped", MANAGER_BANK, vmx::read(vmcs_fields::EXIT_REASON).unwrap_or(u64::MAX) as u32);
                }
                previous = Some(MANAGER_BANK);
                continue;
            }
            match run(id, &mut previous, nic.device.as_mut()) {
                Some(true) => turn.yield_now(),
                retired => {
                    super::serial_status::record(b"retired", vm, u32::from(retired.is_none()));
                    // The last queue claimant is the only possible hardware
                    // owner. A failed clear must never publish completion.
                    if channel::PRIVATE_ETHERNET {
                        cpu_storage(id)?.wait(|cpu| cpu.detach())?;
                    }
                    ADMISSION[id].retire();
                    if ROLES[vm] == Role::Kernel { RAM[vm].mailboxes().close_ethernet(); }
                    let role = ROLES[vm_index(id)];
                    if role == Role::Shell {
                        // The single shell vCPU owns the stream writer. Dropping
                        // its final queue claim must publish EOF on every path.
                        RAM[vm].mailboxes().socket_endpoint(channel::THREAD_SLOTS - 1)?
                            .own.writer_closed.store(1, core::sync::atomic::Ordering::Release);
                    }
                    REMAINING[vm].fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
                    BELLS.ring(MANAGER_VCPU);
                    if retired.is_none() {
                        // Re-establish the domain after a failed run.
                        previous = None;
                        if role == Role::Nic {
                            platform::command(platform::DeviceAccess::Disabled);
                        }
                    }
                }
            }
        } else if let Some(sleeper) = &sleeper {
            if sleeper.wait_for_store(&BELLS.epoch, before) && DIAGNOSTIC {
                IDLE_RETURNS.fetch_add(1, Relaxed);
            }
        } else {
            core::hint::spin_loop();
        }
    }
}
static ADMISSION: [super::allocation::Admission; VCPUS] =
    [const { super::allocation::Admission::new() }; VCPUS];
// The manager publishes a backing slot before admission. A retiring queue
// cannot be claimed again, and the slot is withdrawn only after VMCLEAR.
static CPU_SLOT: [core::sync::atomic::AtomicUsize; VCPUS] =
    [const { core::sync::atomic::AtomicUsize::new(VCPUS) }; VCPUS];
fn cpu_storage(id: usize) -> Option<&'static super::lock::Lock<vmx::Cpu>> {
    CPUS.get(CPU_SLOT.get(id)?.load(core::sync::atomic::Ordering::Acquire))
}
static CPUS: [super::lock::Lock<vmx::Cpu>; VCPUS] =
    [const { super::lock::Lock::new(vmx::Cpu::new()) }; VCPUS];
// Bit N permits execution on logical monitor core N. The NIC is served
// by a core-local MMIO handle on the boot core.
fn affinity(id: usize) -> usize {
    PLACEMENT[vm_index(id)].load(core::sync::atomic::Ordering::Acquire) as usize
}
// Each helper runs under its process's queue claim and detaches before
// that claim can move to another physical core.
static EXEC_PTHREADS: [super::lock::Lock<vmx::Cpu>; channel::EXEC_THREADS - 1] = [const { super::lock::Lock::new(vmx::Cpu::new()) }; channel::EXEC_THREADS - 1];
const DEDICATED_PEER_HELPERS: usize = if channel::PEER_FORK { 0 } else { channel::PEER_THREAD_SLOTS.saturating_sub(1) };
static PEER_PTHREADS: [super::lock::Lock<vmx::Cpu>; DEDICATED_PEER_HELPERS] =
    [const { super::lock::Lock::new(vmx::Cpu::new()) }; DEDICATED_PEER_HELPERS];
static CORE_PTHREAD_TURN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static EXEC_PTHREAD_TURN: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
fn serve_core(core: usize, hw: &vmx::Hardware, nic: NicSlot) -> Option<()> {
    // One generation per EPT on this logical processor. The cache stays
    // on the core when a pooled VMCS moves to another processor.
    let mut ept_seen = [u64::MAX; ROLES.len()];
    run_core(hw, core, nic, |id, previous, device| {
        cpu_storage(id)?.with(|cpu| {
            // A queue claim grants execution time. The storage lock independently
            // protects the VMCS and its registers from concurrent mutable access.
            if ADMISSION[id].retiring() { cpu.alive = false; return None; }
            if !cpu.alive {
                return Some(false);
            }
            let lane = id - QUEUE_BASES[vm_index(id)];
            if let Role::Worker(index) = ROLES[vm_index(id)] {
                let request = WORKER_SIGNAL[index].load(core::sync::atomic::Ordering::Acquire);
                'signal: {
                    if request == 0 { break 'signal; }
                    if lane != 0 {
                        if request & SIGNAL_REQUEST != 0 { break 'signal; }
                        return Some(true);
                    }
                    let _stop = TRANSLATIONS[vm_index(id)].stop(crate::smp::kick);
                    // The prior occupant may have exited while we waited for its peers.
                    if !ADMISSION[id].runnable() || WORKER_SIGNAL[index].load(core::sync::atomic::Ordering::Acquire) != request {
                        return Some(true);
                    }
                    use super::threads::{FatalSignal, TermAction};
                    let requested = if request & INTERRUPT_REQUEST != 0 {
                        FatalSignal::Interrupt
                    } else { FatalSignal::Terminated };
                    let fatal = if request & SIGNAL_DRAIN != 0 {
                        requested
                    } else if request & SIGNAL_REQUEST == 0 {
                        FatalSignal::Killed
                    } else {
                        match WORKER_THREADS[index].wait(|group| group.request_signal(&RAM[vm_index(id)], requested)) {
                            TermAction::Deferred => break 'signal,
                            TermAction::Consumed => {
                                // A concurrently posted SIGKILL must survive this acknowledgement.
                                let _ = WORKER_SIGNAL[index].compare_exchange(request, 0, Relaxed, Relaxed);
                                break 'signal;
                            }
                            TermAction::Terminate => {
                                let drain = (request & !SIGNAL_REQUEST) | SIGNAL_DRAIN;
                                if WORKER_SIGNAL[index].compare_exchange(request, drain, Relaxed, Relaxed).is_err() {
                                    return Some(true);
                                }
                                requested
                            }
                        }
                    };
                    let drained = WORKER_THREADS[index].wait(|group| {
                        if !group.drain_on_exit() { return false; }
                        for (_, endpoint) in group.live_endpoints() {
                            RAM[vm_index(id)].mailboxes().set_clock(endpoint, false);
                            if let Some(mail) = RAM[vm_index(id)].mailboxes().socket_endpoint(endpoint) {
                                mail.own.waiting_for_reply.store(0, Relaxed);
                            }
                        }
                        group.retire_group();
                        true
                    });
                    if drained {
                        cpu.spin_reply = None;
                        RAM[vm_index(id)].release_shared();
                        stop_worker_lanes(index);
                        drop(_stop);
                        publish_worker_termination(index, super::threads::Termination::Signal(fatal))?;
                    }
                    return Some(true);
                }
            }
            let migrates = affinity(id).count_ones() > 1;
            cpu.set_quantum(QUANTA[vm_index(id)].load(core::sync::atomic::Ordering::Acquire));
            let peer = ROLES[vm_index(id)] == Role::PeerProcess;
            let second = ROLES[vm_index(id)] == Role::SecondProcess;
            let helpers = if second {
                let count = channel::PROCESS_SLOTS[process_index(vm_index(id))].threads;
                Some((&WORKER_TURNS[id], thread_group(vm_index(id)), count))
            } else if peer {
                Some((&WORKER_TURNS[id], &PEER_THREADS, channel::PEER_THREAD_SLOTS))
            } else if id == 0 && channel::EXEC_THREADS > 1 {
                Some((&EXEC_PTHREAD_TURN, &RECOVERY_THREADS, channel::EXEC_THREADS))
            } else if id == 3 && channel::CORE_THREADS > 1 && NESTED_CHILD.load(core::sync::atomic::Ordering::Acquire) {
                Some((&CORE_PTHREAD_TURN, &FORK_THREADS, channel::CORE_THREADS))
            } else if let Role::Worker(index) = ROLES[vm_index(id)] {
                Some((&WORKER_TURNS[id], &WORKER_THREADS[index], channel::MAX_THREAD_CONTEXTS))
            } else { None };
            let helper = helpers.and_then(|(turn, threads, limit)| {
                threads.wait(|group| {
                    let live = group.live_mask() & ((1usize << limit) - 1);
                    let worker = matches!(ROLES[vm_index(id)], Role::Worker(_));
                    let lanes = if worker { channel::WORKER_VCPUS } else { 1 };
                    let slot = if worker && lanes == 1 {
                        // The worker queue claim owns this cursor until yield.
                        let mut cursor = turn.load(Relaxed);
                        let next = super::runqueue::next_runnable(live, &mut cursor, |s| group.helper_blocked(s));
                        turn.store(cursor, Relaxed);
                        next?
                    } else {
                        let slot = super::runqueue::thread_for_turn(live, lane, lanes, turn.fetch_add(1, Relaxed))?;
                        if slot != 0 && group.helper_blocked(slot) { return None; }
                        slot
                    };
                    if slot == 0 { return None; }
                    let bank = match ROLES[vm_index(id)] {
                        Role::SecondProcess => Some(process_index(vm_index(id))),
                        Role::Worker(worker) => channel::worker_bank(worker),
                        _ => None,
                    };
                    if let Some(bank) = bank {
                        let layout = channel::PROCESS_SLOTS[bank];
                        let helpers = PROCESS_HELPERS.get(layout.helpers..layout.helpers + layout.threads - 1)?;
                        if layout.workers != 0 {
                            let (index, tid) = group.pooled_helper(slot)?;
                            Some((slot, helpers.get(index)?, Some(tid), threads))
                        } else { Some((slot, helpers.get(slot - 1)?, None, threads)) }
                    } else if matches!(ROLES[vm_index(id)], Role::Worker(w) if channel::primary_worker(w)) {
                        let (index, tid) = group.pooled_helper(slot)?;
                        Some((slot, PRIMARY_PTHREADS.get(index)?, Some(tid), threads))
                    } else if peer && !channel::PEER_FORK {
                        Some((slot, PEER_PTHREADS.get(slot - 1)?, None, threads))
                    } else if POOL_SIZE != 0 {
                        let (index, tid) = group.pooled_helper(slot)?;
                        Some((slot, &POOLED_PTHREADS[index], Some(tid), threads))
                    } else {
                        (group.live_mask() & (1 << slot) != 0).then_some((slot, &EXEC_PTHREADS[slot - 1], None, threads))
                    }
                })
            });
            let result = if let Some((slot, context, tid, group)) = helper {
                let vm = vm_index(id);
                context.wait(|thread| {
                    // A different VM may already own this backing VMCS by the
                    // time our queue claim gets its lock. Preserve its state.
                    if let Some(tid) = tid {
                        if !group.wait(|g| g.pooled_helper(slot).is_some_and(|(_, id)| id == tid)) {
                            return Some(());
                        }
                    }
                    if !thread.alive || tid.is_some_and(|tid| thread.generation != tid) {
                        let pointer = EPTS[vm].wait(|table| table.pointer());
                        thread.init(hw, pointer, Some(slot), vmx::Entry::User(RAM[vm].start(ROLES[vm])), QUANTA[vm].load(Relaxed))?;
                        thread.generation = 0;
                    }
                    thread.set_quantum(QUANTA[vm].load(Relaxed));
                    let result = step(hw, thread, id, (slot, tid), device, previous, core, &mut ept_seen[vm]);
                    thread.detach()?;
                    if !thread.alive { cpu.alive = false; }
                    result
                })
            } else if lane != 0 && matches!(ROLES[vm_index(id)], Role::Worker(_)) {
                Some(())
            } else {
                step(hw, cpu, id, (lane, None), device, previous, core, &mut ept_seen[vm_index(id)])
            };
            if result.is_some() {
                let vm = vm_index(id);
                let pid = match ROLES[vm] {
                    Role::ExecChild => SUBPROCESS_EXEC_GENERATION.swap(0, core::sync::atomic::Ordering::AcqRel),
                    Role::ForkChild => NESTED_EXEC_PID.swap(0, core::sync::atomic::Ordering::AcqRel),
                    Role::SecondProcess if lane == 0 => PROCESS_IMAGES[process_index(vm)].exec_pid.swap(0, core::sync::atomic::Ordering::AcqRel),
                    Role::PeerProcess if lane == 0 => PEER_EXEC_PID.swap(0, core::sync::atomic::Ordering::AcqRel),
                    Role::Worker(index) if lane == 0 => WORKER_EXEC_PID[index].swap(0, core::sync::atomic::Ordering::AcqRel),
                    _ => 0,
                };
                if pid != 0 {
                    if ROLES[vm] == Role::ForkChild {
                        CORE_PTHREAD_TURN.store(0, Relaxed);
                    }
                    let pointer = EPTS[vm].wait(|table| table.pointer());
                    cpu.init(hw, pointer, Some(0), vmx::Entry::Supervisor((
                        memory::SHIM_ENTRY as u64, memory::SHIM_STACK_TOP as u64)), QUANTA[vm].load(Relaxed))?;
                    cpu.regs.gpr[5] = RAM[vm].shim_context(0) as u64;
                    cpu.generation = pid;
                }
            }
            if ROLES[vm_index(id)] == Role::ExecChild && (!cpu.alive || result.is_none()) {
                // The worker may already be reading the pipes or waiting for this PID.
                let status = EXIT_CODES[0].load(core::sync::atomic::Ordering::Acquire);
                let clean_exit = result.is_some() && !cpu.alive && status <= u8::MAX.into();
                if channel::EXEC_THREADS > 1 {
                    for helper in &EXEC_PTHREADS { helper.wait(|thread| thread.alive = false); }
                    EXEC_PTHREAD_TURN.store(0, Relaxed);
                }
                if clean_exit {
                    // This role has one vCPU. Its queue claim stays held while its
                    // process RAM and VMCS are restored. The worker cannot submit
                    // a new exec until it observes EXEC_STARTED cleared below.
                    let _stopped = TRANSLATIONS[id].stop(crate::smp::kick);
                    let (_, pointer) = initialize_image(id, memory::boot::EXEC, true)?;
                    let quantum = QUANTA[id].load(Relaxed);
                    cpu.init(hw, pointer, Some(0),
                        vmx::Entry::Supervisor((memory::SHIM_ENTRY as u64, memory::SHIM_STACK_TOP as u64)), quantum)?;
                    cpu.regs.gpr[5] = RAM[id].shim_context(0) as u64;
                    cpu.generation = 1;
                    SUBPROCESS_EXECUTABLE.store(usize::MAX, Relaxed);
                    let endpoint = Role::ExecChild.primary_socket_slot()?;
                    RECOVERY_THREADS.wait(|g| {
                        *g = super::threads::Threads::with_mailboxes(endpoint, channel::EXEC_THREADS, RAM[vm_index(id)].mailboxes());
                        g.syscall().select_file_table(endpoint)
                    })?;
                    EXIT_CODES[id].store(u32::MAX, Relaxed);
                }
                let owner = VFORK_PARENT.load(core::sync::atomic::Ordering::Acquire);
                let child_status = if status == u32::MAX { 128 } else { status as u8 };
                if owner == FORK_EXEC_OWNER {
                    cpu_storage(3)?.wait(|_| {
                        FORK_THREADS.wait(|worker| worker.retire_group());
                        NESTED_CHILD.store(false, core::sync::atomic::Ordering::Release);
                        RAM[3].mailboxes().socket_endpoint(3)?.socket_control().vfork_generation.store(0, core::sync::atomic::Ordering::Release);
                        RAM[LINUX_ID].mailboxes().socket_endpoint(0)?.socket_control().fork_generation.store(0, core::sync::atomic::Ordering::Release);
                        Some(())
                    })?;
                    THREADS.wait(|parent| parent.child_exited(child_status));
                } else if owner != MANAGER_EXEC_OWNER {
                    let parent = match owner {
                        LINUX_ID => &THREADS,
                        3 => &FORK_THREADS,
                        _ => return None,
                    };
                    parent.wait(|g| g.finish_exec(child_status))?;
                }
                if clean_exit {
                    EXEC_STARTED.store(false, core::sync::atomic::Ordering::Release);
                }
                // A faulted exec image stays unavailable. Release the fork
                // lease so later children can still fork, run and exit.
                if clean_exit || owner == FORK_EXEC_OWNER || owner == MANAGER_EXEC_OWNER {
                    VFORK_PARENT.store(NO_VFORK_PARENT, core::sync::atomic::Ordering::Release);
                }
                if owner == MANAGER_EXEC_OWNER {
                    if channel::CONTAINER_PROCESS {
                        let endpoint = channel::exec_thread_mailbox(0);
                        RAM[0].mailboxes().socket_endpoint(endpoint)?.socket_control().exited_generation
                            .fetch_add(1, core::sync::atomic::Ordering::Release);
                    }
                    MANAGER_EXEC_STATUS.store(if clean_exit { status } else { super::resource_manager_calls::EXEC_FAULTED },
                        core::sync::atomic::Ordering::Release);
                    super::serial_status::record(b"health", 0, MANAGER_EXEC_STATUS.load(Relaxed));
                    BELLS.ring(MANAGER_VCPU);
                }
            }
            if id == LINUX_ID && result.is_some() && !cpu.alive &&
                RESTART_REQUESTED.swap(false, core::sync::atomic::Ordering::AcqRel) {
                let _stopped = TRANSLATIONS[LINUX_ID].stop(crate::smp::kick);
                let pid = THREADS.wait(|group| group.relaunch())?;
                let (_, pointer) = initialize_image(id, memory::boot::MAIN, true)?;
                RAM[id].write(memory::BOOT_INFO + core::mem::offset_of!(memory::boot::Boot, exec_pid),
                    &u64::from(pid).to_le_bytes()).then_some(())?;
                let primary = RAM[id].mailboxes().socket_endpoint(0)?;
                for table in 0..channel::THREAD_SLOTS {
                    let packages = primary.peer.packages.table(table)?;
                    packages.close_all();
                    let request = RAM[id].mailboxes().socket_endpoint(table)?.socket_control();
                    request.fork_generation.store(0, Relaxed);
                    request.vfork_generation.store(0, Relaxed);
                }
                primary.socket_control().service_generation.store(pid, core::sync::atomic::Ordering::Release);
                cpu.init(hw, pointer, Some(0), vmx::Entry::Supervisor(
                    (memory::SHIM_ENTRY as u64, memory::SHIM_STACK_TOP as u64)), QUANTA[id].load(Relaxed))?;
                cpu.regs.gpr[5] = RAM[id].shim_context(0) as u64;
                cpu.generation = pid;
                EXIT_CODES[id].store(u32::MAX, Relaxed);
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


static PLACEMENT: [core::sync::atomic::AtomicU32; VM_COUNT] =
    [const { core::sync::atomic::AtomicU32::new(0) }; VM_COUNT];

// The first VM owns scheduling authority. All backing remains pinned even
// when an entry or VMCLEAR fails and the boot processor stops.
static REMAINING: [core::sync::atomic::AtomicU32; VM_COUNT] =
    [const { core::sync::atomic::AtomicU32::new(0) }; VM_COUNT];
static QUANTA: [core::sync::atomic::AtomicU32; VM_COUNT] =
    [const { core::sync::atomic::AtomicU32::new(0) }; VM_COUNT];
const NAMESPACE_BASE: usize = 6;
use super::channel::MAILBOX_BASE;
const DEVICE_SLOT: usize = MAILBOX_BASE + channel::PRIMARY_ENDPOINTS;
const MEMORY_BASE: usize = DEVICE_SLOT + 1;
const _: () = assert!(MEMORY_BASE + memory::MEMORY_BANKS <= channel::WORKER_SCHEDULE);
const PEER_ENDPOINTS: usize = channel::PEER_ENDPOINTS;
use super::channel::PEER_MAILBOX_HANDLE;
const MANAGER_HANDLES: usize = channel::REPLY_END + channel::FOURTH_SERVICE as usize;
const _: () = assert!(MANAGER_HANDLES <= 1 << 24);
// An assigned process VM keeps its owner across fork, exec and VM-slot reuse.
static CONTAINER_OWNER: [core::sync::atomic::AtomicUsize; VM_COUNT] =
    [const { core::sync::atomic::AtomicUsize::new(0) }; VM_COUNT];
fn same_container(source: usize, destination: usize) -> bool {
    use core::sync::atomic::Ordering::Acquire;
    let owner = CONTAINER_OWNER[source].load(Acquire);
    owner != 0 && owner == CONTAINER_OWNER[destination].load(Acquire)
}

struct Manager { slots: super::allocation::VcpuSlots<VCPUS>, containers: super::capability::Containers<VM_COUNT>, exec_receipt: super::allocation::ExecReceipt, banks: [Option<BankReservation>; ROLES.len()], dma_size: usize, created: [bool; VCPUS], cpu: vmx::Cpu, ept: Ept, authority: Space<{ MANAGER_HANDLES }> }
static MANAGER: super::lock::Lock<Manager> =
    super::lock::Lock::new(Manager { slots: super::allocation::VcpuSlots::new(), containers: super::capability::Containers::new(), exec_receipt: super::allocation::ExecReceipt::new(), banks: [None; ROLES.len()], dma_size: 0, created: [false; VCPUS], cpu: vmx::Cpu::new(), ept: Ept::new(), authority: Space::new() });
static MANAGER_RAM: Ram = Ram::new();
impl Manager {
    fn configure(&mut self, hw: &vmx::Hardware, capacities: [usize; ORIGINAL_VMS]) -> Option<()> {
        use super::resource_manager_calls::*;
        self.authority.install(WAIT_SLOT as usize, Right::Wait)?;
        for (vm, vcpus) in capacities.into_iter().enumerate() {
            let cores = if ROLES[vm] == Role::Nic {
                self.authority.install(DEVICE_SLOT, Right::DeviceGrant { vm })?;
                1
            }
                else { u32::MAX >> (32 - super::CORES) };
            for index in 0..PAGE_SLOTS {
                self.authority.install(PAGE_BASE as usize + vm * PAGE_SLOTS + index, Right::Page { vm, index })?;
            }
            self.authority.install(NAMESPACE_BASE + vm, Right::Namespace(vm))?;
            self.authority.install(vm, Right::Schedule { vm, vcpus, cores })?;
        }
        for worker in 0..channel::WORKER_VMS {
            let vm = ORIGINAL_VMS + worker;
            let handle = channel::WORKER_SCHEDULE + worker;
            self.authority.install(handle, Right::Schedule { vm, vcpus: channel::WORKER_VCPUS, cores: (1 << super::CORES) - 1 })?;
            self.authority.install(handle + channel::WORKER_VMS, Right::Namespace(vm))?;
        }
        for n in 0..EXTRA_VMS {
            let vm = SECOND_PROCESS + n;
            let handle = channel::ADDITIONAL_SCHEDULE + n;
            self.authority.install(handle, Right::Schedule { vm, vcpus: 1, cores: (1 << super::CORES) - 1 })?;
            self.authority.install(handle + EXTRA_VMS, Right::Namespace(vm))?;
        }
        if channel::FOURTH_SERVICE {
            let client = if channel::PAIR_COPY { SECOND_PROCESS } else { FOURTH_PROCESS };
            self.authority.install(MANAGER_HANDLES - 1, Right::Signal(client))?;
        }
        for slot in 0..channel::ADDITIONAL_ENDPOINTS {
            self.authority.install(PEER_MAILBOX_HANDLE + PEER_ENDPOINTS + slot,
                Right::Mailbox(channel::SECOND_MAILBOX_BASE + slot))?;
        }
        for bank in 0..memory::MEMORY_BANKS { self.authority.install(MEMORY_BASE + bank, Right::MemoryBank(bank))?; }
        for mailbox in 0..channel::PRIMARY_ENDPOINTS {
            self.authority.install(MAILBOX_BASE + mailbox, Right::Mailbox(mailbox))?;
        }
        for slot in 0..PEER_ENDPOINTS {
            self.authority.install(PEER_MAILBOX_HANDLE + slot, Right::Mailbox(channel::SOCKET_ENDPOINTS + slot))?;
        }
        for id in 0..ORIGINAL_VMS {
            const RETIRE_BASE: usize = 40;
            const SIGNAL_BASE: usize = 11;
            self.authority.install(RETIRE_BASE + id, Right::Retire(id))?;
            self.authority.install(SIGNAL_BASE + id, Right::Signal(id))?;
        }
        self.ept.init(&MANAGER_RAM, Role::Manager, include_bytes!(concat!(env!("GUEST_DIR"), "/manager.elf")))?;
        if CHECK_TABLES { self.ept.check_isolation(&MANAGER_RAM, Role::Manager); }
        self.cpu.init(hw, self.ept.pointer(), None, vmx::Entry::User(MANAGER_RAM.start(Role::Manager)), 64000)
    }
    fn reply_binding(&mut self, op: u32, value: u32) -> Option<u32> {
        if op & !255 == super::resource_manager_calls::UNBIND_REPLY {
            if value != 0 { return None; }
            super::allocation::unbind_reply(&mut self.authority, op & 255, |right|
                CAPS.iter().any(|caps| caps.wait(|space| space.contains(right))))?;
            return Some(0);
        }
        {
            let Right::Schedule { vm, .. } = self.authority.get(u64::from(op & 255))? else { return None };
            let Right::Mailbox(mailbox) = self.authority.get(u64::from(value >> 8))? else { return None };
            let slot = RAM[vm].mailboxes().reply_slot(mailbox)?;
            if !ROLES[vm].accepts_reply(slot, (value & 255) as usize, &ROLES) { return None; }
        }
        super::allocation::bind_reply(&mut self.authority, op & 255, value, &QUEUE_BASES, &self.created)?;
        Some(0)
    }
    fn transfer(&self, op: u32, operand: u32) -> Option<u32> {
        let t = super::capability::Transfer::resolve(&self.authority, u64::from(op & 255), operand)?;
        let caps = CAPS.get(t.vm)?;
        if op & !255 == super::resource_manager_calls::REVOKE {
            let _closed = t.is_page().then(|| TRANSLATIONS[t.vm].stop(crate::smp::kick));
            caps.wait(|space| t.revoke(space, |index|
                EPTS[t.vm].wait(|ept| ept.set_grant(&RAM[t.vm], index, None))))?;
        } else {
            if CONTAINER_OWNER[t.vm].load(Relaxed).checked_sub(1).is_some_and(|owner| self.containers.sealed(owner)) {
                return None;
            }
            caps.wait(|space| t.grant(space))?;
        }
        Some(0)
    }
    // The manager stays on the boot core. Its VMCS remains active on that
    // core and run() selects it again after other vCPUs have used the CPU.
    fn step(&mut self, hw: &vmx::Hardware, changed: bool, nic: &mut NicSlot) -> Option<()> {
        use super::resource_manager_calls::*;
        match self.cpu.run(hw, changed)? {
            (52, true) => return Some(()),
            (10, true) => (),
            (reason, true) if matches!(reason, interrupt::EXCEPTION_OR_NMI | interrupt::EXTERNAL) => {
                return match interrupt::decode(reason, vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?) {
                    Some(interrupt::Interrupt::Nmi) => Some(()),
                    Some(interrupt::Interrupt::External(vector)) => crate::smp::finish_interrupt(vector),
                    _ => None,
                };
            }
            _ => return None,
        }
        let op = self.cpu.regs.gpr[0] as u32;
        let value = self.cpu.regs.gpr[2] as u32;
        use super::allocation::RuntimeRequest;
        let mut secondary_result = 0;
        let result = match RuntimeRequest::decode(&self.authority, op, value) {
            Some(RuntimeRequest::Wait) => { BELLS.wait(MANAGER_VCPU); 0 }
            Some(RuntimeRequest::Page { vm, .. }) if !self.created[QUEUE_BASES[vm]] => u32::MAX,
            Some(RuntimeRequest::Page { vm, index, writable }) =>
                change_grant(vm, index, writable).map_or(u32::MAX, |()| 0),
            Some(RuntimeRequest::Create { vm, slot, argument, parked }) => {
                let id = QUEUE_BASES.get(vm)?.checked_add(slot)?;
                // The grant bounds the slot within its VM. Retired queue ids stay sealed.
                let primary = slot == 0;
                let eligible = if primary {
                    (!ROLES[vm].linux_abi() || (self.banks[vm].is_some() && CONTAINER_OWNER[vm].load(Relaxed) != 0)) && affinity(id) != 0 && QUANTA[vm].load(Relaxed) != 0
                } else { self.created[QUEUE_BASES[vm]] };
                let service_unowned = channel::PRIVATE_ETHERNET && ROLES[vm] == Role::Kernel
                    && CONTAINER_OWNER[vm].load(Relaxed) == 0;
                let stopped = CONTAINER_OWNER[vm].load(Relaxed).checked_sub(1).is_some_and(|owner| self.containers.sealed(owner));
                if stopped || service_unowned || !eligible || *self.created.get(id)? {
                    u32::MAX
                } else {
                    let _closed = TRANSLATIONS[vm].stop(crate::smp::kick);
                    let pointer = if primary {
                        if let Some(reservation) = self.banks[vm] {
                            RAM[vm].assign_bank(reservation.bank)?;
                            RAM[vm].set_heap_budget(reservation.heap);
                        }
                        let (size, pointer) = initialize_image(vm, u64::from(argument), false)?;
                        if ROLES[vm] == Role::Nic { self.dma_size = size; }
                        if vm == LINUX_ID { THREADS.wait(|threads| threads.limit_before_start(1))?; }
                        pointer
                    } else { EPTS[vm].wait(|ept| ept.pointer()) };
                    CPU_SLOT[id].store(self.slots.allocate(id)?, core::sync::atomic::Ordering::Release);
                    init_vcpu(hw, vm, id, pointer, QUANTA[vm].load(Relaxed))?;
                    self.cpu.select()?; // VMCS initialization selected the new vCPU.
                    if parked { BELLS.wait(id); }
                    ADMISSION[id].provision(false, primary && !matches!(ROLES[vm], Role::Worker(_)))?;
                    self.created[id] = true;
                    if primary { super::serial_status::record(b"created", vm, id as u32); }
                    let count = REMAINING[vm].fetch_add(1, core::sync::atomic::Ordering::AcqRel) + 1;
                    if DIAGNOSTIC && vm < ORIGINAL_VMS { RAM[1].write(channel::TEST_REPORT + channel::REPORT_VCPUS + vm, &[count as u8]); }
                    0
                }
            }
            Some(RuntimeRequest::Activate { vm, slot, enabled }) => {
                if vm == 2 && slot == 0 && enabled { super::serial_status::record(b"resume", vm, 0); }
                let _closed = TRANSLATIONS.get(vm)?.stop(crate::smp::kick);
                let changed = ADMISSION.get(QUEUE_BASES[vm].checked_add(slot)?)?.activate(enabled);
                if changed.is_none() { u32::MAX }
                else if enabled && vm == LINUX_ID && THREADS.wait(|group| group.admit_slot(slot)).is_none() {
                    ADMISSION[QUEUE_BASES[vm] + slot].activate(false)?;
                    u32::MAX
                } else { BELLS.tick(); 0 }
            }
            Some(RuntimeRequest::ExitStatus(vm)) => EXIT_CODES[vm].load(core::sync::atomic::Ordering::Acquire),
            Some(RuntimeRequest::Count(vm)) =>
                REMAINING.get(vm)?.load(core::sync::atomic::Ordering::Acquire),
            Some(RuntimeRequest::HeapPages { vm, pages }) => match (self.banks[vm].as_mut(), memory::HeapBudget::pages(pages)) {
                (Some(reservation), Some(budget)) if !self.created[QUEUE_BASES[vm]] => { reservation.heap = budget; 0 }
                _ => u32::MAX,
            },
            Some(RuntimeRequest::Capacity { vcpus, cores }) => {
                secondary_result = cores;
                u32::try_from(vcpus).ok()?
            }
            // Once a VMCS is attached to a core, changing its affinity requires
            // an explicit detach on that core. Placement is fixed at creation.
            Some(RuntimeRequest::Placement { vm, mask }) if !self.created[QUEUE_BASES[vm]] => {
                PLACEMENT[vm].store(mask, core::sync::atomic::Ordering::Release);
                0
            }
            Some(RuntimeRequest::Placement { .. }) => u32::MAX,
            Some(RuntimeRequest::Quantum { vm, ticks }) => {
                QUANTA.get(vm)?.store(ticks, core::sync::atomic::Ordering::Release);
                0
            }
            None if op & !255 == FIND_CONTROL && value == 0 => {
                let (signal, retire) = self.authority.control_handles(u64::from(op & 255));
                secondary_result = retire;
                signal
            }
            None if op & !255 == FIND_NAMESPACE && value == 0 =>
                self.authority.namespace_for_schedule(u64::from(op & 255)).unwrap_or(u32::MAX),
            None if op == FIND_MAILBOX => {
                let (handle, reply) = self.authority.mailbox_handles(value as usize);
                secondary_result = reply;
                handle
            }
            None if op == CREATE_CONTAINER => {
                match self.authority.get(u64::from(value)) {
                    Some(Right::Namespace(vm)) if ROLES[vm].linux_abi() && !self.created[QUEUE_BASES[vm]]
                        && CONTAINER_OWNER[vm].load(Relaxed) == 0 => {
                        self.containers.create(vm).map_or(u32::MAX, |token| {
                            CONTAINER_OWNER[vm].store(vm + 1, core::sync::atomic::Ordering::Release);
                            token
                        })
                    }
                    _ => u32::MAX,
                }
            }
            None if matches!(op & !CONTAINER_TOKEN, ATTACH_SERVICE_VM | ATTACH_PROCESS_VM) => {
                let token = op & CONTAINER_TOKEN;
                match (self.containers.active(token), self.authority.get(u64::from(value))) {
                    (Some(owner), Some(Right::Namespace(vm))) => {
                        let allowed = if op & !CONTAINER_TOKEN == ATTACH_SERVICE_VM {
                            channel::PRIVATE_ETHERNET && ROLES[vm] == Role::Kernel
                                && core::ptr::eq(RAM[vm].mailboxes(), RAM[owner].mailboxes())
                        } else {
                            ROLES[vm].linux_abi() && RAM[vm].same_container_resources(&RAM[owner])
                        };
                        if allowed {
                            super::capability::claim_container_member(&CONTAINER_OWNER[vm], owner,
                                self.containers.sealed(owner), self.created[QUEUE_BASES[vm]]).map_or(u32::MAX, |_| 0)
                        } else { u32::MAX }
                    }
                    _ => u32::MAX,
                }
            }
            None if op & !CONTAINER_TOKEN == STOP_CONTAINER && value == 0 && channel::PRIVATE_ETHERNET => {
                match self.containers.stop(op & CONTAINER_TOKEN, |owner| same_container(owner, 0)
                    && MANAGER_EXEC_STATUS.load(core::sync::atomic::Ordering::Acquire) == EXEC_RUNNING) {
                    Some(owner) => {
                        let mut live = 0;
                        for (vm, count) in REMAINING.iter().enumerate() {
                            if !same_container(vm, owner) { continue; }
                            for slot in &ADMISSION[QUEUE_BASES[vm]..QUEUE_BASES[vm + 1]] {
                                slot.request_retirement();
                            }
                            live += count.load(core::sync::atomic::Ordering::Acquire);
                        }
                        if live == 0 {
                            for (vm, caps) in CAPS.iter().enumerate() {
                                if same_container(vm, owner) {
                                    let _closed = TRANSLATIONS[vm].stop(crate::smp::kick);
                                    caps.wait(|space| *space = Space::new());
                                    if !self.created[QUEUE_BASES[vm]] { continue; }
                                    if ROLES[vm].linux_abi() {
                                        thread_group(vm).wait(|group| group.retire_group());
                                    }
                                    let bank = self.banks[vm].map(|lease| lease.bank);
                                    EPTS[vm].wait(|ept| ept.reclaim(&RAM[vm], bank))?;
                                    for id in QUEUE_BASES[vm]..QUEUE_BASES[vm + 1] {
                                        if !self.created[id] { continue; }
                                        FUTEX_STATE[id].store(FUTEX_IDLE, Relaxed);
                                        cpu_storage(id)?.wait(|cpu| *cpu = vmx::Cpu::new());
                                        CPU_SLOT[id].store(VCPUS, core::sync::atomic::Ordering::Release);
                                        self.slots.release(id)?;
                                    }
                                }
                            }
                            self.containers.finish_stop(owner, &CONTAINER_OWNER, &mut self.banks,
                                &mut self.authority, |vm| self.created[QUEUE_BASES[vm]])?;
                            super::serial_status::record(b"reclaimed", owner, op & CONTAINER_TOKEN);
                        }
                        BELLS.tick();
                        live
                    }
                    _ => u32::MAX,
                }
            }
            None if op & !CONTAINER_TOKEN == EXEC_CONTAINER => {
                let right = self.containers.active(op & CONTAINER_TOKEN);
                if !self.exec_receipt.available() || MANAGER_EXEC_STATUS.load(core::sync::atomic::Ordering::Acquire) == EXEC_RUNNING
                    || !channel::EXEC_CHILD || !self.created[0]
                    || !matches!(right, Some(owner) if
                        CONTAINER_OWNER[0].load(Relaxed) == owner + 1)
                    || EXEC_STARTED.load(core::sync::atomic::Ordering::Acquire)
                    || VFORK_PARENT.compare_exchange(NO_VFORK_PARENT, MANAGER_EXEC_OWNER,
                        core::sync::atomic::Ordering::AcqRel, Relaxed).is_err() {
                    u32::MAX
                } else {
                    static REQUEST: super::lock::Lock<exec_arguments::Arguments> =
                        super::lock::Lock::new(exec_arguments::Arguments::new());
                    let result = REQUEST.wait(|args| {
                        args.capture_launch(&MANAGER_RAM, value as usize, channel::EXEC_CHILD_PATH.as_bytes())?;
                        let pid = super::threads::allocate_process_id().ok_or(11)?;
                        args.install(&RAM[0], (1 << 32) | u64::from(pid)).map(|()| pid)
                    });
                    if let Ok(pid) = result {
                        self.exec_receipt.started(pid);
                        secondary_result = pid;
                        MANAGER_EXEC_STATUS.store(EXEC_RUNNING, Relaxed);
                        EXEC_STARTED.store(true, core::sync::atomic::Ordering::Release);
                        BELLS.tick();
                        0
                    } else {
                        VFORK_PARENT.store(NO_VFORK_PARENT, core::sync::atomic::Ordering::Release);
                        u32::MAX
                    }
                }
            }
            None if op & !CONTAINER_TOKEN == CONTAINER_EXEC_STATUS => {
                match self.containers.active(op & CONTAINER_TOKEN) {
                    Some(owner) if CONTAINER_OWNER[0].load(Relaxed) == owner + 1 =>
                        self.exec_receipt.status(value, MANAGER_EXEC_STATUS.load(core::sync::atomic::Ordering::Acquire)).unwrap_or(u32::MAX),
                    _ => u32::MAX,
                }
            }
            None if op == FREE_MEMORY_BANK && value == 0 => self.authority.free_bank().unwrap_or(u32::MAX),
            None if matches!(op & !255, ASSIGN_MEMORY | CANCEL_MEMORY) => {
                match self.authority.get(u64::from(op & 255)) {
                    Some(Right::Namespace(vm)) if ROLES[vm].linux_abi() && !self.created[QUEUE_BASES[vm]] => {
                        let reservation = &mut self.banks[vm];
                        if op & !255 == ASSIGN_MEMORY {
                            BankReservation::reserve(reservation, &mut self.authority, value as usize)
                        } else {
                            BankReservation::cancel(reservation, &mut self.authority, value as usize)
                        }.map_or(u32::MAX, |()| 0)
                    }
                    _ => u32::MAX,
                }
            }
            None if op & !255 == FIND_DEVICE && value == 0 =>
                self.authority.device_grant(u64::from(op & 255)).unwrap_or(u32::MAX),
            None if op & !255 == ASSIGN_DEVICE => {
                let ns = u64::from(op & 255);
                match self.authority.get(ns) {
                    Some(Right::Namespace(vm)) if ROLES[vm] == Role::Nic && REMAINING[vm].load(Relaxed) != 0 =>
                        CAPS[vm].wait(|dest| {
                            let mut issuer = self.authority;
                            let mut target = *dest;
                            super::capability::assign_device(&mut issuer, ns, value as usize, vm, &mut target)?;
                            nic.prepare(&RAM[vm], self.dma_size)?;
                            self.authority = issuer;
                            *dest = target;
                            platform::command(platform::DeviceAccess::Dma);
                            Some(())
                        }).map_or(u32::MAX, |()| 0),
                    _ => u32::MAX,
                }
            }
            None if matches!(op & !255, BIND_REPLY | UNBIND_REPLY) => self.reply_binding(op, value).unwrap_or(u32::MAX),
            None if matches!(op & !255, GRANT | REVOKE) => self.transfer(op, value).unwrap_or(u32::MAX),
            None => u32::MAX,
        };
        if DIAGNOSTIC && result != u32::MAX {
            let offset = match op & !255 { WAIT => Some(5), REMAINING_COUNT => Some(6), SET_QUANTUM => Some(7), _ => None };
            if let Some(offset) = offset {
                RAM[1].write(channel::TEST_REPORT + channel::REPORT_VCPUS + offset, &[1]);
            }
        }
        self.cpu.regs.gpr[..4].copy_from_slice(&[u64::from(result), u64::from(secondary_result), 0, 0]);
        vmx::advance()
    }

}
fn initialize_image(i: usize, argument: u64, reload: bool) -> Option<(usize, u64)> {
    let role = ROLES[i];
    let kind = match role {
        Role::ExecChild => 2,
        Role::ForkChild if FORK_IMAGE_IS_EXEC.load(Relaxed) => 2,
        Role::Worker(worker) => match worker_parent(worker) {
            Some(Role::ForkChild | Role::ExecChild) => 2,
            Some(Role::Worker(parent)) => WORKER_IMAGE[parent].load(Relaxed).max(1),
            _ => 1,
        },
        _ => 1,
    };
    let launch = match role {
        Role::PeerProcess => Some((peer_image::LAUNCH_PACKET, peer_image::EXECUTABLE_PATH)),
        Role::SecondProcess => PROCESS_IMAGES.get(process_index(i))?.launch,
        _ => None,
    };
    let image = if let Some((_, path)) = launch {
        if argument != memory::boot::EXEC { return None; }
        RAM[i].image_files().iter().find(|(name, _)| name.as_bytes() == path)?.1
    } else if i >= SECOND_PROCESS && role == Role::Kernel {
        PROCESS_IMAGES.get(process_index(i))?.kernel
    } else if role == Role::SecondProcess {
        if argument != memory::boot::MAIN { return None; }
        IMAGES[LINUX_ID]
    } else if matches!(role, Role::Worker(w) if channel::primary_worker(w)) {
        let worker = i.checked_sub(ORIGINAL_VMS)?;
        let inherited = match worker_parent(worker) {
            Some(Role::Worker(parent)) => WORKER_EXECUTABLE[parent].load(Relaxed),
            Some(Role::ExecChild) => SUBPROCESS_EXECUTABLE.load(Relaxed),
            Some(Role::Linux) | None => usize::MAX,
            _ => return None,
        };
        WORKER_EXECUTABLE[worker].store(inherited, Relaxed);
        if let Some(path) = memory::workload::EXECUTABLES.get(inherited) {
            RAM[i].image_files().iter().find(|(name, _)| name == path)?.1
        } else if kind == 2 {
            RAM[i].image_files().iter().find(|(name, _)| *name == channel::EXEC_CHILD_PATH)?.1
        } else { IMAGES[LINUX_ID] }
    } else if channel::PEER_FORK && matches!(role, Role::Worker(_)) {
        let worker = i.checked_sub(ORIGINAL_VMS)?;
        let (programs, initial, leader) = match channel::worker_bank(worker) {
            Some(index) => {
                let image = PROCESS_IMAGES.get(index)?;
                (image.programs, image.launch?.1, &image.executable)
            }
            None => (peer_image::EXECUTABLES, peer_image::EXECUTABLE_PATH, &PEER_EXECUTABLE),
        };
        let inherited = match worker_parent(worker) {
            Some(Role::Worker(parent)) => WORKER_EXECUTABLE[parent].load(Relaxed),
            Some(Role::PeerProcess | Role::SecondProcess) | None => leader.load(Relaxed),
            _ => return None,
        };
        WORKER_EXECUTABLE[worker].store(inherited, Relaxed);
        let path = programs.get(inherited).map(|s| s.as_bytes()).unwrap_or(initial);
        RAM[i].image_files().iter().find(|(name, _)| name.as_bytes() == path)?.1
    } else if kind == 1 { IMAGES[i.min(LINUX_ID)] } else {
        let path = WORKER_PROGRAMS.iter().find(|(_, tag)| *tag == kind)?.0;
        RAM[i].image_files().iter().find(|(name, _)| *name == path)?.1
    };
    if let Role::Worker(worker) = role { WORKER_IMAGE[worker].store(kind, Relaxed); }
    let loaded = initialize_elf(i, argument, reload, image)?;
    if let Some((packet, path)) = launch {
        static LAUNCH: super::lock::Lock<exec_arguments::Arguments> = super::lock::Lock::new(exec_arguments::Arguments::new());
        LAUNCH.wait(|args| {
            args.capture_image_launch(packet, path)?;
            args.install(&RAM[i], 1)
        }).ok()?;
    }
    Some(loaded)
}

fn initialize_elf(i: usize, argument: u64, reload: bool, image: &[u8]) -> Option<(usize, u64)> {
    let role = ROLES[i];
    let initialize = |ept: &mut Ept| {
        let size = if reload { ept.reload_process(&RAM[i], role, image)? } else { ept.init(&RAM[i], role, image)? };
        Some((size, ept.pointer()))
    };
    let (size, pointer) = EPTS[i].wait(initialize)?;
    check_tables(i);
    if role.linux_abi() {
        RAM[i].write(memory::BOOT_INFO + core::mem::offset_of!(memory::boot::Boot, variant),
            &argument.to_le_bytes()).then_some(())?;
        for word in 0..2 {
            RAM[i].write(
                memory::BOOT_INFO + core::mem::offset_of!(memory::boot::Boot, entropy) + 8 * word,
                &crate::cpu::random_word()?.to_ne_bytes(),
            ).then_some(())?;
        }
    }
    Some((size, pointer))
}

fn init_vcpu(hw: &vmx::Hardware, i: usize, id: usize, pointer: u64, quantum: u32) -> Option<()> {
    let role = ROLES[i];
    cpu_storage(id)?.with(|cpu| {
        cpu.init(
            hw,
            pointer,
            role.linux_abi().then_some(id - QUEUE_BASES[i]),
            if role.linux_abi() && !matches!(role, Role::ForkChild | Role::Worker(_)) && id == QUEUE_BASES[i] {
                vmx::Entry::Supervisor((memory::SHIM_ENTRY as u64, memory::SHIM_STACK_TOP as u64))
            } else { vmx::Entry::User(RAM[i].start(role)) },
            quantum,
        )?;
        if let Some(primary) = role.primary_socket_slot().filter(|_| !matches!(role, Role::Worker(_)) || id == QUEUE_BASES[i]) {
            let endpoint = RAM[i].mailboxes().socket_endpoint(primary + (id - QUEUE_BASES[i]))?;
            let table = if let Role::Worker(n) = role { channel::worker_table(channel::local_worker(n)) } else { primary };
            endpoint.socket_control().file_table.store(table as u8, core::sync::atomic::Ordering::Release);
        }
        if role.linux_abi() && !matches!(role, Role::ForkChild | Role::Worker(_)) && id == QUEUE_BASES[i] {
            cpu.regs.gpr[5] = RAM[i].shim_context(0) as u64;
        }
        cpu.generation = if role == Role::SecondProcess || id == LINUX_ID || role.linux_abi() && !matches!(role, Role::ForkChild | Role::Worker(_)) && id < LINUX_ID {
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
static NIC_DOMAIN: super::lock::Lock<vtd::Domain> = super::lock::Lock::new(vtd::Domain::new());
#[derive(Default)]
struct NicSlot { bar: Option<crate::mmio::Mmio>, device: Option<nic_mmio::Device> }
impl NicSlot {
    fn prepare(&mut self, ram: &Ram, dma_size: usize) -> Option<()> {
        let bar = self.bar.take()?; // Hardware setup is one-shot even on failure.
        let pages = ram.dma_pages(memory::DMA, dma_size)?;
        let remapper = platform::remapping_registers()?;
        // Descriptor rings, eight RX pages, then eight TX pages.
        let mut access = [vtd::Access::Read; 17];
        access[0] = vtd::Access::ReadWrite;
        let rx = if vtd::supports_write_only(&remapper)? { vtd::Access::Write } else { vtd::Access::ReadWrite };
        access[1..9].fill(rx);
        NIC_DOMAIN.wait(|domain| domain.install(remapper, platform::nic_bdf(), memory::DMA, pages, &access))?;
        platform::command(platform::DeviceAccess::Registers);
        self.device = nic_mmio::Device::open(bar);
        if self.device.is_none() { platform::command(platform::DeviceAccess::Disabled); }
        self.device.as_ref().map(|_| ())
    }
}

struct Monitor {
    vmxon: Table,
    tss: vmx::HostTss,
}
// Any core can run the deepest syscall and thread-group paths. The BSP
// also keeps Monitor alive while reusing the retired EFI map as its stack.
// Budget for thread-group temporaries as the image's thread limit grows.
pub const CORE_STACK_BYTES: usize = (2 * core::mem::size_of::<Monitor>()
    + 2 * core::mem::size_of::<super::threads::Threads>()
    + 128 * 1024).next_power_of_two();
const _: () = assert!(CORE_STACK_BYTES <= core::mem::size_of::<crate::MemoryMap>());
pub fn run() -> ! {
    let mut monitor = Monitor {
        vmxon: Table::empty(),
        tss: vmx::HostTss::new(),
    };
    super::serial_status::record(b"start", 0, 0);
    monitor.start();
    super::serial_status::record(b"stopped", 0, 0);
    platform::command(platform::DeviceAccess::Disabled);
    // Hardware can still hold addresses into this frame after a failed start.
    crate::cpu::halt(&monitor)
}
impl Monitor {
    fn start(&mut self) -> Option<()> {
        if PROFILE {
            for (id, page) in EXIT_PAGES.iter().enumerate() { page.bind(vm_index(id)); }
            super::serial_status::record(b"syscall-pages-v3", EXIT_PAGES.as_ptr() as usize, VCPUS as u32);
        }
        platform::command(platform::DeviceAccess::Disabled);
        let bar = if channel::PRIVATE_ETHERNET && !platform::nic_present() {
            None
        } else {
            platform::isolate_port()?;
            Some(platform::aperture()?)
        };
        let hw = vmx::Hardware::enable(&mut self.vmxon, &mut self.tss, &crate::cpu::GDT)?;
        // These images still reserve disjoint legacy socket mailboxes. Limit
        // the initial CPU grants to the backing each image actually owns.
        let limit = channel::primary_socket_capacity(&ROLES);
        MANAGER.wait(|manager| manager.configure(&hw, [1, 1, 1, 1, limit]))?;
        if crate::smp::enabled() {
            for index in 1..super::CORES {
                crate::smp::launch(index)?;
            }
        }
        serve_core(0, &hw, NicSlot { bar, device: None })
    }
}

static RUN_START: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
fn elapsed_ms() -> Option<u64> { let (s,n) = crate::ticks::clock(1)?; Some(s*1000+n/1_000_000) }

fn step(
    hw: &vmx::Hardware,
    cpu: &mut vmx::Cpu,
    id: usize,
    context: (usize, Option<u32>),
    device: Option<&mut nic_mmio::Device>,
    previous: &mut Option<usize>,
    core: usize,
    ept_seen: &mut u64,
) -> Option<()> {
    let role = ROLES[vm_index(id)];
    let (slot, expected_tid) = context;
    let ram = &RAM[vm_index(id)];
    let shell = role.linux_abi() && role != Role::Linux;
    let threads = thread_group(vm_index(id));
    let started = channel::EXEC_CHILD && EXEC_STARTED.load(core::sync::atomic::Ordering::Acquire);
    if role == Role::ExecChild && !started { return Some(()); }
    if role == Role::ForkChild && VFORK_PARENT.load(core::sync::atomic::Ordering::Acquire) == FORK_EXEC_OWNER && !NESTED_CHILD.load(core::sync::atomic::Ordering::Acquire) {
        return Some(());
    }
    // Two containers may schedule distinct VMs with the same service role.
    let current_vm = vm_index(id);
    let changed_vm = *previous != Some(current_vm);
    // Spin at most once per submitted syscall. This queue claim owns the
    // vCPU, but holds neither the thread-group lock nor a translation permit.
    if let Some(endpoint) = cpu.spin_reply.take() {
        if affinity(1) & !(1 << core) != 0 {
            let mailbox = ram.mailboxes().socket_endpoint(endpoint)?;
            let start = crate::ticks::read();
            let budget = crate::ticks::ticks_for_us(40);
            while !mailbox.unread() && crate::ticks::read().wrapping_sub(start) < budget {
                core::hint::spin_loop();
            }
        }
    }
    let translations = &TRANSLATIONS[vm_index(id)];
    let Some(permit) = translations.enter(core) else { return Some(()); };
    // A core can claim a turn just before the manager suspends this slot.
    // Recheck under the same gate that serializes suspension with guest entry.
    if !ADMISSION[id].runnable() { return Some(()); }
    cpu.select()?;
    if role.linux_abi() {
        let mut mapping = false;
        if !threads.wait(|g| {
            // A pooled VMCS belongs to the selected thread incarnation. The
            // slot may have been recycled while the scheduler took its lock.
            if expected_tid.is_some_and(|tid| g.pooled_helper(slot).map(|(_, id)| id) != Some(tid)) {
                return Some(false);
            }
            if slot != 0 && g.vfork_active() { return Some(false); }
            if role == Role::ForkChild && FORK_FIRST_ENTRY.swap(false, core::sync::atomic::Ordering::AcqRel) {
                cpu.generation = 0;
            }
            // Under the group lock only prepare can consume a pending timeout.
            // An earlier wake or signal already removed or replaced the wait.
            let timed = PROFILE && g.pending_futex_timeout(slot);
            let ready = g.prepare(slot, &mut cpu.generation, ram, &mut cpu.regs)?;
            if timed && !g.pending_futex_timeout(slot) {
                EXIT_PAGES[id].futex_timeout();
            }
            if ready {
                if let Some(rip) = g.syscall().script_retry() { vmx::resume_syscall(rip)?; }
            }
            if !ready && g.syscall().mapping_ready() {
                mapping = true;
                return Some(false);
            }
            if !ready && (matches!(role, Role::SecondProcess | Role::PeerProcess | Role::Worker(_)) || role == Role::ExecChild && channel::EXEC_THREADS > 1 || role == Role::ForkChild && channel::CORE_THREADS > 1 && NESTED_CHILD.load(Relaxed)) {
                // Several threads share this vCPU. Parking its queue claim
                // for one pending call would also park unrelated threads.
                if g.syscall().needs_clock() {
                    ram.mailboxes().set_clock(g.syscall().endpoint_slot(), true);
                }
            } else if !ready {
                if let Some(endpoint) = g.syscall().waiting_slot() {
                    if g.syscall().needs_clock() { ram.mailboxes().set_clock(endpoint, true); }
                    let mailbox = ram.mailboxes().socket_endpoint(endpoint)?;
                    REPLY_HINTS[id].publish(endpoint);
                    BELLS.park_socket(id);
                    if mailbox.arm_for_reply() {
                        if DIAGNOSTIC { PARKS.fetch_add(1, Relaxed); }
                    } else {
                        mailbox.own.waiting_for_reply.store(0, Relaxed);
                        BELLS.wake_socket(id);
                    }
                } else if g.futex_waiting(slot) {
                    let state = if g.timed_futex(slot) { FUTEX_TIMED } else { FUTEX_WAITING };
                    FUTEX_STATE[id].store(state, core::sync::atomic::Ordering::Release);
                    BELLS.wait(id);
                }
            } else {
                let endpoint = g.syscall().endpoint_slot();
                let mailbox = ram.mailboxes().socket_endpoint(endpoint)?;
                if mailbox.own.waiting_for_reply.load(Relaxed) != 0 {
                    mailbox.own.waiting_for_reply.store(0, Relaxed);
                }
                ram.mailboxes().set_clock(endpoint, false);
            }
            Some(ready)
        })? {
            if mapping {
                drop(permit);
                let _stopped = translations.stop(crate::smp::kick);
                threads.wait(|g| {
                    if g.select_live(slot, cpu.generation) {
                        g.syscall().finish_mapping(ram);
                    }
                });
            }
            return Some(());
        }
        if DIAGNOSTIC && role == Role::Linux && id == LINUX_ID && RUN_START.load(Relaxed) == 0 {
            RUN_START.store(elapsed_ms()?.saturating_add(1), Relaxed);
        }
    }
    let current = ram.ept_generation();
    if current != *ept_seen || current == u64::MAX {
        vmx::invalidate_current_ept()?;
        if DIAGNOSTIC { INVALIDATIONS.fetch_add(1, Relaxed); }
        *ept_seen = current;
    }
    let guest_start = role.linux_abi().then(crate::ticks::read);
    let (reason, ring3) = cpu.run(hw, changed_vm)?;
    let guest_ticks = guest_start.and_then(|start| {
        let elapsed = crate::ticks::read().saturating_sub(start);
        threads.wait(|group| group.charge_guest(slot, cpu.generation, elapsed))
    });
    *previous = Some(current_vm);
    const CONTROL_REGISTER_EXIT: u64 = 28;
    if PROFILE && reason == CONTROL_REGISTER_EXIT {
        EXIT_PAGES[id].control_register(vmx::read(vmcs_fields::EXIT_QUALIFICATION)?);
    }
    if option_env!("MONITOR_SERIAL") == Some("1") && role == Role::PeerProcess {
        static EXITS: AtomicU64 = AtomicU64::new(0);
        let sample = EXITS.fetch_add(1, Relaxed) + 1;
        if sample <= 4 || sample.is_power_of_two() {
            super::serial_status::record(b"vmexit", current_vm, reason as u32);
        }
    }
    if DIAGNOSTIC {
        // CPU lock covers this vCPU’s mask. Record an actual VM run, after exit.
        let addr = channel::TEST_REPORT + 160 + id * 4;
        let mut bytes = [0; 4];
        RAM[1].read(addr, &mut bytes);
        let seen = u32::from_le_bytes(bytes);
        if seen & (1 << core) == 0 {
            if id < WORKER_QUEUE_BASE { RAM[1].write(addr, &(seen | (1 << core)).to_le_bytes()); }
        }
    }
    // Host interrupts and preemption may interrupt the initial guest IRET frame.
    let in_shim = !ring3 && role.linux_abi() && {
        let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
        (memory::SHIM_ENTRY..memory::SHIM_ENTRY + memory::PAGE).contains(&rip)
    };
    if PROFILE && in_shim && reason == CPUID_EXIT {
        EXIT_PAGES[id].helper(cpu.regs.gpr[0]);
    }
    if in_shim && reason == CPUID_EXIT && cpu.regs.gpr[0] == u64::from(super::shim_syscalls::CLOCK_SAMPLE) {
        let (seconds, nanos) = match cpu.regs.gpr[2] {
            source @ 0..=1 => memory::published_clock(source),
            3 => guest_ticks.and_then(|ticks| {
                let ms = ticks.checked_div(crate::ticks::ticks_for_us(1000))?;
                Some((ms / 1000, ms % 1000 * 1_000_000))
            }),
            _ => None,
        }.unwrap_or((u64::MAX, 0));
        cpu.regs.gpr[1] = nanos;
        cpu.regs.gpr[0] = u64::from(seconds as u32);
        cpu.regs.gpr[3] = seconds >> 32;
        return vmx::advance();
    }
    if in_shim && reason == CPUID_EXIT && cpu.regs.gpr[0] == u64::from(super::shim_syscalls::COPY_OUT) {
        let (dst, source, len) = (cpu.regs.gpr[5] as usize, cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize);
        let copied = threads.wait(|_| ram.copy_shim_output(slot, dst, source, len));
        cpu.regs.gpr[0] = u64::from(!copied);
        return vmx::advance();
    }
    if in_shim && reason == CPUID_EXIT && cpu.regs.gpr[0] == u64::from(super::shim_syscalls::EXCHANGE_RECORD) {
        let (input, output, offset) = (cpu.regs.gpr[5] as usize, cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize);
        let copied = threads.wait(|_| {
            let mut new = super::shim_syscalls::SignalAction::default();
            let mut old = new;
            let len = new.len();
            if offset % len != 0 || offset / len >= super::shim_syscalls::SIGNAL_COUNT
                || (input != 0 && !ram.user_range(input, len, false))
                || (output != 0 && !ram.user_range(output, len, true)) { return false; }
            let slot = memory::SIGNAL_ACTIONS + offset;
            // Snapshot both sources before either write, including aliased user buffers.
            (input == 0 || ram.read(input, &mut new)) && (output == 0 || ram.read(slot, &mut old))
                && (input == 0 || ram.write(slot, &new)) && (output == 0 || ram.write(output, &old))
        });
        cpu.regs.gpr[0] = u64::from(!copied);
        return vmx::advance();
    }
    if in_shim && reason == CPUID_EXIT && cpu.regs.gpr[0] == u64::from(super::shim_syscalls::EXCHANGE_WORD) {
        let (input, output, old) = (cpu.regs.gpr[5] as usize, cpu.regs.gpr[4] as usize, cpu.regs.gpr[3]);
        let value = threads.wait(|_| {
            if (input != 0 && !ram.user_range(input, 8, false)) || (output != 0 && !ram.user_range(output, 8, true)) {
                return None;
            }
            let mut word = [0; 8];
            if input != 0 { ram.read(input, &mut word).then_some(())?; }
            if output != 0 { ram.write(output, &old.to_le_bytes()).then_some(())?; }
            Some(u64::from_le_bytes(word))
        });
        cpu.regs.gpr[0] = u64::from(value.is_none());
        cpu.regs.gpr[3] = value.unwrap_or(0);
        return vmx::advance();
    }
    if CHECK_TABLES && ring3 && role.linux_abi() {
        assert_eq!(vmx::read(vmcs_fields::GUEST_CR3)?, memory::shim_paging::PROCESS_ROOT as u64);
    }
    if in_shim && reason == TIMER_EXIT {
        return Some(());
    }
    let syscall_exit = role.linux_abi()
        && reason == 0
        && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == 0x8000_0306;
    // Reflection updates only this VMCS. Keep the translation permit until
    // instruction validation finishes; mapping changes still rendezvous.
    use super::linux_syscalls::{route, Route};
    let syscall_route = syscall_exit.then(|| route(cpu.regs.gpr[0]));
    if ring3 && syscall_route == Some(Route::Shim) {
        let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
        if threads.wait(|_| ram.is_syscall(rip)) {
            if PROFILE { EXIT_PAGES[id].syscall(cpu.regs.gpr[0]); }
            return vmx::reflect_invalid_opcode();
        }
    }
    drop(permit);
    // Worker exits can retire all threads or publish a replacement process.
    // Check the exiting incarnation after the rendezvous, before using its RAM.
    let concurrent_worker = matches!(role, Role::Worker(_)) && channel::WORKER_VCPUS > 1;
    let stop_worker = concurrent_worker && (reason == 0 || reason == 48);
    let stop_for_syscall = syscall_route.is_some_and(|r| r != Route::Concurrent);
    // VMX reports the faulting linear address in EXIT_QUALIFICATION for #PF.
    const USER_PAGE_FAULT: u64 = 0x8000_0b0e;
    let page_fault = role.linux_abi() && ring3 && reason == 0
        && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == USER_PAGE_FAULT;
    let mut peers = 0;
    let _exclusive = (role.linux_abi() && (stop_worker || stop_for_syscall || page_fault || reason == 48)).then(|| {
        translations.stop(|mask| {
            peers = mask;
            crate::smp::kick(mask);
        })
    });
    if stop_worker && (!ADMISSION[id].runnable() || !threads.wait(|group| group.select_live(slot, cpu.generation))) {
        return Some(());
    }
    if DIAGNOSTIC && peers != 0 {
        let addr = channel::TEST_REPORT + 192;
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
    if syscall_exit && ring3 && syscall_route != Some(Route::Shim) {
        let rip = usize::try_from(vmx::read(vmcs_fields::GUEST_RIP)?).ok()?;
        if threads.wait(|_| ram.is_syscall(rip)) {
            if PROFILE { EXIT_PAGES[id].syscall(cpu.regs.gpr[0]); }
            let next = rip.checked_add(2)? as u64;
            cpu.regs.gpr[2] = next; // RCX and R11 are clobbered by Linux SYSCALL.
            cpu.regs.gpr[10] = vmx::read(vmcs_fields::GUEST_RFLAGS)?;
            vmx::resume_syscall(next)?;
            let nr = cpu.regs.gpr[0];
            if option_env!("MONITOR_SERIAL") == Some("1") && role == Role::PeerProcess {
                static CALLS: AtomicU64 = AtomicU64::new(0);
                let sample = CALLS.fetch_add(1, Relaxed) + 1;
                if sample <= 64 || sample.is_power_of_two() {
                    super::serial_status::record(b"syscall", current_vm, nr as u32);
                }
            }
            let arg = cpu.regs.gpr[5];
            if nr == 62 && channel::WORKER_VMS != 0 && matches!(cpu.regs.gpr[4], 0 | 9 | super::threads::SIGINT | super::threads::SIGTERM)
                && matches!(role, Role::Linux | Role::ExecChild | Role::ForkChild | Role::Worker(_) | Role::PeerProcess | Role::SecondProcess) {
                cpu.regs.gpr[0] = signal_worker(vm_index(id), arg, cpu.regs.gpr[4]) as u64;
                return Some(());
            }
            let diagnostic_args = [arg, cpu.regs.gpr[4], cpu.regs.gpr[3]];
            // A sibling may have retired the group while this exit waited for
            // the lock. Its syscall argument is not another process exit code.
            let mut stale = false;
            let alive = threads.wait(|group| {
                if !group.select_live(slot, cpu.generation) {
                    stale = true;
                    return Some(false);
                }
                let bank = match role {
                    Role::SecondProcess => Some(process_index(vm_index(id))),
                    Role::Worker(worker) => channel::worker_bank(worker),
                    _ => None,
                };
                let image = bank.and_then(|index| PROCESS_IMAGES.get(index));
                let image_exec = match role {
                    // A manager-launched health check retains its fixed command.
                    Role::ExecChild if channel::CONTAINER_PROCESS && !PREFORK && channel::EXEC_THREADS == 1
                        && !channel::EXEC_AFTER_LISTEN && group.syscall().file_table() == channel::SUBPROCESS_TABLE => {
                        Some((&SUBPROCESS_EXECUTABLE, &SUBPROCESS_EXEC_GENERATION, channel::exec_thread_mailbox(0)))
                    }
                    Role::PeerProcess => Some((&PEER_EXECUTABLE, &PEER_EXEC_PID, 0)),
                    Role::SecondProcess if channel::PROCESS_SLOTS[bank?].workers != 0 => {
                        let image = image?;
                        Some((&image.executable, &image.exec_pid, 0))
                    }
                    Role::Worker(worker) if channel::PEER_FORK => Some((&WORKER_EXECUTABLE[worker], &WORKER_EXEC_PID[worker], channel::worker_mailbox(channel::local_worker(worker)))),
                    _ => None,
                };
                let (grants, initial) = match image {
                    Some(image) => (image.programs, image.launch.map_or(&[][..], |entry| entry.1)),
                    None if role == Role::ExecChild => (memory::workload::EXECUTABLES, channel::EXEC_CHILD_PATH.as_bytes()),
                    None if matches!(role, Role::Worker(w) if channel::primary_worker(w)) =>
                        (memory::workload::EXECUTABLES, memory::workload::EXECUTABLE_PATH),
                    None => (peer_image::EXECUTABLES, peer_image::EXECUTABLE_PATH),
                };
                if let (Some((executable, _, _)), 89) = (image_exec, nr) {
                    let path = grants.get(executable.load(Relaxed)).copied()
                        .or_else(|| core::str::from_utf8(initial).ok())?;
                    if let Some(result) = exec_arguments::read_exe_link(ram, arg as usize, cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize, path) {
                        cpu.regs.gpr[0] = result as u64;
                        return Some(true);
                    }
                }
                if let (Some((executable, exec_pid, mailbox)), 59) = (image_exec, nr) {
                    let worker = matches!(role, Role::Worker(_)) && channel::WORKER_VCPUS == 1;
                    if slot != 0 || (!worker && group.live_mask() != 1) {
                        cpu.regs.gpr[0] = (-11i64) as u64;
                        return Some(true);
                    }
                    static CAPTURE: super::lock::Lock<exec_arguments::Arguments> =
                        super::lock::Lock::new(exec_arguments::Arguments::new());
                    return CAPTURE.wait(|args| {
                        let current = grants.get(executable.load(Relaxed)).map(|s| s.as_bytes())
                            .unwrap_or(initial);
                        let mut directory = [0; 255];
                        let cwd = if worker {
                            ram.mailboxes().socket_endpoint(mailbox)?.peer.exec_cwd(&mut directory)
                        } else { &[] };
                        let vectors = [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize];
                        let script = group.syscall().take_script(|path, header|
                            args.capture_script(ram, grants, path, header, vectors));
                        let target = script.unwrap_or_else(|| args.capture_program(ram, grants, current, cwd, arg as usize, vectors));
                        let index = match target {
                            Ok(index) => index,
                            // Only an idle single-threaded worker can retry without
                            // a sibling changing the address space during lookup.
                            Err(2) if script.is_none() && worker && group.live_mask() == 1 => {
                                match group.syscall().request_script(ram, arg as usize, rip as u64) {
                                    Ok(()) => cpu.spin_reply = group.syscall().waiting_slot(),
                                    Err(errno) => cpu.regs.gpr[0] = (-i64::from(errno)) as u64,
                                }
                                return Some(true);
                            }
                            Err(errno) => { cpu.regs.gpr[0] = (-i64::from(errno)) as u64; return Some(true); }
                        };
                        let (index, image) = match args.executable(grants, ram.image_files(), index) {
                            Ok(target) => target,
                            Err(errno) => { cpu.regs.gpr[0] = (-i64::from(errno)) as u64; return Some(true); }
                        };
                        let mut ids = [0; 8];
                        ram.read(ram.process_ids_slot(0), &mut ids).then_some(())?;
                        let ids = u64::from_le_bytes(ids);
                        // Only a single-vCPU worker is guaranteed quiescent here.
                        // Keep siblings intact until the image and arguments validate.
                        if worker && !group.retire_exec_siblings() {
                            cpu.regs.gpr[0] = (-11i64) as u64;
                            return Some(true);
                        }
                        initialize_elf(vm_index(id), memory::boot::EXEC, true, image)?;
                        args.install(ram, ids).ok()?;
                        group.reset_exec_signal_stack();
                        let generation = &ram.mailboxes().socket_endpoint(mailbox)?.socket_control().fork_generation;
                        if let Role::Worker(worker) = role {
                            ram.mailboxes().worker_commands.get(channel::local_worker(worker))?
                                .wait(|cmd| cmd.replace(ids as u32, args));
                            // Publish the resolved interpreter, independent of argv[0].
                            let program = u32::try_from(index).ok()?.checked_add(1)?;
                            ram.mailboxes().socket_endpoint(mailbox)?.socket_control().worker_program
                                .store(program, core::sync::atomic::Ordering::Release);
                            generation.store(ids as u32 | channel::EXEC_GENERATION, core::sync::atomic::Ordering::Release);
                        } else {
                            generation.fetch_add(1, core::sync::atomic::Ordering::Release);
                        }
                        executable.store(index, Relaxed);
                        // Keep the live thread slot across exec. A vfork child has
                        // its own Linux PID but uses the reserved slot's generation.
                        exec_pid.store(cpu.generation, core::sync::atomic::Ordering::Release);
                        Some(true)
                    });
                }
                if let Role::Worker(worker) = role {
                    if nr == 89 {
                        let kind = WORKER_IMAGE[worker].load(Relaxed);
                        if let Some(&(path, _)) = WORKER_PROGRAMS.iter().find(|(_, tag)| *tag == kind) {
                            if let Some(result) = exec_arguments::read_exe_link(ram, arg as usize,
                                cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize, path) {
                                cpu.regs.gpr[0] = result as u64;
                                return Some(true);
                            }
                        }
                    }
                    if nr == 59 {
                        // Only named executables from the immutable package may replace a worker.
                        static CAPTURE: super::lock::Lock<exec_arguments::Arguments> =
                            super::lock::Lock::new(exec_arguments::Arguments::new());
                        return CAPTURE.wait(|args| {
                            // Passenger may re-exec its own helper before replacing it with Python.
                            for (path, image_kind) in WORKER_PROGRAMS {
                                let Some((_, image)) = ram.image_files().iter().find(|(name, _)| *name == path) else { continue; };
                                match args.capture(ram, path.as_bytes(), arg as usize, [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize]) {
                                    Err(2) => continue,
                                    Err(errno) => { cpu.regs.gpr[0] = (-i64::from(errno)) as u64; return Some(true); }
                                    Ok(()) => {}
                                }
                                let mut ids = [0; 8];
                                ram.read(ram.process_ids_slot(0), &mut ids).then_some(())?;
                                let ids = u64::from_le_bytes(ids);
                                // Validate the path and arguments before ending any siblings.
                                if !group.retire_exec_siblings() {
                                    cpu.regs.gpr[0] = (-11i64) as u64;
                                    return Some(true);
                                }
                                publish_worker_helpers(vm_index(id), group);
                                initialize_elf(vm_index(id), memory::boot::EXEC, true, image)?;
                                args.install(ram, ids).ok()?;
                                group.reset_exec_signal_stack();
                                ram.mailboxes().socket_endpoint(channel::worker_mailbox(channel::local_worker(worker)))?.socket_control().fork_generation.store(
                                    ids as u32 | channel::EXEC_GENERATION, core::sync::atomic::Ordering::Release);
                                if DIAGNOSTIC {
                                    RAM[1].write(worker_report(worker) + 4, &image_kind.to_le_bytes());
                                }
                                WORKER_IMAGE[worker].store(image_kind, Relaxed);
                                WORKER_EXEC_PID[worker].store(ids as u32, core::sync::atomic::Ordering::Release);
                                return Some(true);
                            }
                            cpu.regs.gpr[0] = (-2i64) as u64;
                            Some(true)
                        });
                    }
                }
                // A private worker snapshots only the caller's thread context.
                // Other threads stay in the parent during the exec handoff.
                let worker_vfork = nr == 58 && channel::PEER_FORK
                    && (matches!(role, Role::ExecChild | Role::Worker(_))
                        || role == Role::Linux && channel::PRIMARY_CHILDREN != 0)
                    && !group.vfork_active();
                // An independently started primary has an idle exec VM. The
                // manager owns that slot in health-gated deployments.
                let primary_exec = channel::CONTAINER_PROCESS && !channel::EXEC_AFTER_LISTEN
                    && role == Role::Linux && slot == 0;
                if primary_exec || PREFORK && matches!(role, Role::ForkChild | Role::Linux) {
                    if nr == 59 && channel::EXEC_CHILD && role == Role::ForkChild && !group.vfork_active() {
                        if NESTED_CHILD.load(core::sync::atomic::Ordering::Acquire) {
                            // This handoff installs a fresh leader VMCS. Only the
                            // single surviving thread after fork can use it.
                            if slot != 0 || group.live_mask() != 1 {
                                cpu.regs.gpr[0] = (-11i64) as u64;
                                return Some(true);
                            }
                            static CAPTURE: super::lock::Lock<exec_arguments::Arguments> =
                                super::lock::Lock::new(exec_arguments::Arguments::new());
                            return CAPTURE.wait(|args| {
                                if let Err(errno) = args.capture(ram, channel::EXEC_CHILD_PATH.as_bytes(), arg as usize,
                                    [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize]) {
                                    cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                                    return Some(true);
                                }
                                let mut ids = [0; 8];
                                ram.read(ram.process_ids_slot(0), &mut ids).then_some(())?;
                                let ids = u64::from_ne_bytes(ids);
                                initialize_image(3, memory::boot::EXEC, true)?;
                                args.install(ram, ids).ok()?;
                                group.reset_exec_signal_stack();
                                for slot in 1..channel::CORE_THREADS { group.admit_slot(slot)?; }
                                ram.mailboxes().socket_endpoint(3)?.socket_control().vfork_generation.store(ids as u32 | channel::EXEC_GENERATION,
                                    core::sync::atomic::Ordering::Release);
                                NESTED_EXEC_PID.store(ids as u32, core::sync::atomic::Ordering::Release);
                                Some(true)
                            });
                        }
                        if !same_container(vm_index(id), 0) || started || VFORK_PARENT.compare_exchange(NO_VFORK_PARENT, FORK_EXEC_OWNER,
                            core::sync::atomic::Ordering::AcqRel, Relaxed).is_err() {
                            cpu.regs.gpr[0] = (-11i64) as u64;
                            return Some(true);
                        }
                        let mut ids = [0; 8];
                        ram.read(ram.process_ids_slot(0), &mut ids).then_some(())?;
                        let ids = u64::from_le_bytes(ids);
                        if let Err(errno) = exec_arguments::prepare(ram, &RAM[0], channel::EXEC_CHILD_PATH.as_bytes(),
                            arg as usize, [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize], ids) {
                            VFORK_PARENT.store(NO_VFORK_PARENT, core::sync::atomic::Ordering::Release);
                            cpu.regs.gpr[0] = (-i64::from(errno)) as u64;
                        } else {
                            let table = group.syscall().endpoint_slot();
                            RECOVERY_THREADS.wait(|exec| exec.syscall().select_file_table(table))?;
                            ram.release_shared();
                            group.retire_group();
                            ram.mailboxes().socket_endpoint(0)?.socket_control().fork_generation.store(
                                ids as u32 | channel::EXEC_GENERATION, core::sync::atomic::Ordering::Release);
                            EXEC_STARTED.store(true, core::sync::atomic::Ordering::Release);
                            BELLS.tick();
                        }
                        return Some(true);
                    }
                    if nr == 59 && channel::EXEC_CHILD && group.vfork_active() {
                        let result = if started || !same_container(vm_index(id), 0) { Err(11) } else {
                            let mut ids = [0; 8];
                            ram.read(ram.process_ids_slot(0), &mut ids).then_some(())?;
                            exec_arguments::prepare(ram, &RAM[0], channel::EXEC_CHILD_PATH.as_bytes(), arg as usize,
                                [cpu.regs.gpr[4] as usize, cpu.regs.gpr[3] as usize], u64::from_ne_bytes(ids))
                        };
                        if let Err(errno) = result { cpu.regs.gpr[0] = (-i64::from(errno)) as u64; }
                        else {
                            if primary_exec {
                                // The exec mailbox is distinct from the inherited file table.
                                RECOVERY_THREADS.wait(|exec| exec.syscall().select_file_table(channel::SUBPROCESS_TABLE))?;
                            }
                            group.begin_exec(ram, &mut cpu.regs)?;
                            EXEC_STARTED.store(true, core::sync::atomic::Ordering::Release);
                            BELLS.tick();
                        }
                        return Some(true);
                    }
                    if group.vfork_active() && matches!(nr, 56 | 57 | 58 | 435) {
                        cpu.regs.gpr[0] = (-11i64) as u64;
                        return Some(true);
                    }
                    if (nr == 58 && !worker_vfork) || (nr == 56 && arg == 0x4111) {
                        let stack = if nr == 58 { 0 } else { cpu.regs.gpr[4] };
                        if VFORK_PARENT.compare_exchange(NO_VFORK_PARENT, id, core::sync::atomic::Ordering::AcqRel, Relaxed).is_err() {
                            cpu.regs.gpr[0] = (-11i64) as u64;
                        } else {
                            cpu.regs.gpr[0] = group.vfork(ram, &mut cpu.regs, stack)?;
                            if cpu.regs.gpr[0] != 0 {
                                VFORK_PARENT.store(NO_VFORK_PARENT, core::sync::atomic::Ordering::Release);
                            }
                        }
                        return Some(true);
                    }
                    if matches!(nr, 60 | 231) && group.exit_vfork(ram, &mut cpu.regs, arg as u8)? {
                        VFORK_PARENT.store(NO_VFORK_PARENT, core::sync::atomic::Ordering::Release);
                        return Some(true);
                    }
                }
                let clone_process = nr == 56 && matches!(arg, 17 | 0x0120_0011) && cpu.regs.gpr[4] == 0;
                if channel::WORKER_VMS != 0 && (nr == 57 || clone_process || worker_vfork)
                    && (channel::PEER_FORK && matches!(role, Role::PeerProcess | Role::SecondProcess) || role == Role::Linux && (channel::PRIMARY_CHILDREN != 0 || nr == 57 || VFORK_PARENT.load(core::sync::atomic::Ordering::Acquire) == FORK_EXEC_OWNER)
                        || role == Role::ExecChild && (channel::PRIMARY_CHILDREN != 0 || nr == 57 || NESTED_CHILD.load(core::sync::atomic::Ordering::Acquire))
                        || role == Role::ForkChild && NESTED_CHILD.load(core::sync::atomic::Ordering::Acquire) || matches!(role, Role::Worker(_))) {
                    let mut result = (-11i64) as u64;
                    for (worker, destination) in WORKER_THREADS.iter().enumerate() {
                        if !same_container(vm_index(id), ORIGINAL_VMS + worker) { continue; }
                        let owner = &PROCESS_PARENTS[worker];
                        if owner.compare_exchange(0, vm_index(id) + 1, core::sync::atomic::Ordering::AcqRel,
                            core::sync::atomic::Ordering::Relaxed).is_err() { continue; }
                        let vm = ORIGINAL_VMS + worker;
                        let _closed = TRANSLATIONS[vm].stop(crate::smp::kick);
                        result = destination.wait(|child| {
                            if child.live_mask() != 0 { return Some((-11i64) as u64); }
                            initialize_image(vm, memory::boot::MAIN, true)?;
                            group.fork_into(ram, child, &RAM[vm], &cpu.regs, (nr == 56 && arg == 0x0120_0011).then_some(cpu.regs.gpr[9] as usize),
                                super::threads::ForkTarget::Worker(worker))
                        }).unwrap_or((-12i64) as u64);
                        if result as i64 > 0 {
                            WORKER_TREE[worker].store(process_tree(vm_index(id)), core::sync::atomic::Ordering::Release);
                            if worker_vfork { group.wait_for_worker_exec()?; }
                            if DIAGNOSTIC {
                                let image_kind = WORKER_IMAGE[worker].load(Relaxed);
                                RAM[1].write(worker_report(worker), &[0; channel::WORKER_REPORT_SIZE]);
                                RAM[1].write(worker_report(worker), &(result as u32).to_le_bytes());
                                RAM[1].write(worker_report(worker) + 4, &image_kind.to_le_bytes());
                            }
                            let queue = QUEUE_BASES[vm];
                            ADMISSION[queue].set_context_ready(true);
                            BELLS.ring(queue);
                            break;
                        }
                        owner.store(0, core::sync::atomic::Ordering::Release);
                    }
                    cpu.regs.gpr[0] = result;
                    return Some(true);
                }
                if PREFORK && matches!(role, Role::Linux | Role::ExecChild) && nr == 56 && arg == 0x0120_0011 && cpu.regs.gpr[4] == 0 {
                    let nested = role == Role::ExecChild;
                    let owner = VFORK_PARENT.load(core::sync::atomic::Ordering::Acquire);
                    let ret = if !same_container(vm_index(id), 3) || (nested && owner != FORK_EXEC_OWNER) || (!nested && owner == FORK_EXEC_OWNER)
                        || NESTED_CHILD.load(core::sync::atomic::Ordering::Acquire) {
                        (-11i64) as u64
                    } else {
                        let _stopped = TRANSLATIONS[3].stop(crate::smp::kick);
                        FORK_THREADS.wait(|child| {
                            if child.live_mask() != 0 { return Some((-11i64) as u64); }
                            if FORK_IMAGE_IS_EXEC.load(Relaxed) != nested {
                                FORK_IMAGE_IS_EXEC.store(nested, Relaxed);
                                initialize_image(3, memory::boot::MAIN, true)?;
                            }
                            let ret = group.fork_into(ram, child, &RAM[3], &cpu.regs, Some(cpu.regs.gpr[9] as usize), if nested { super::threads::ForkTarget::Nested } else { super::threads::ForkTarget::First })?;
                            if (ret as i64) > 0 {
                                FORK_FIRST_ENTRY.store(true, core::sync::atomic::Ordering::Release);
                                if nested { NESTED_CHILD.store(true, core::sync::atomic::Ordering::Release); }
                                BELLS.ring(3);
                            }
                            Some(ret)
                        })?
                    };
                    cpu.regs.gpr[0] = ret;
                    return Some(true);
                }
                if nr == super::linux_syscalls::GETCPU {
                    cpu.regs.gpr[0] = super::linux_syscalls::getcpu(ram, arg as usize,
                        cpu.regs.gpr[4] as usize, (id - QUEUE_BASES[vm_index(id)]) as u32);
                    return Some(true);
                }
                if nr == super::linux_syscalls::SCHED_GETAFFINITY {
                    cpu.regs.gpr[0] = group.get_affinity(ram, arg as i32, cpu.regs.gpr[4] as usize,
                        cpu.regs.gpr[3] as usize, if matches!(role, Role::Worker(_)) { (1 << channel::WORKER_VCPUS) - 1 } else if matches!(role, Role::ExecChild | Role::ForkChild | Role::PeerProcess | Role::SecondProcess) { 1 } else { affinity(id) });
                    return Some(true);
                }
                if let Some(ret) = group.call(ram, &mut cpu.regs) {
                    if PROFILE && nr == 202 {
                        EXIT_PAGES[id].futex_result(cpu.regs.gpr[4], cpu.regs.gpr[9] != 0, ret);
                    }
                    cpu.regs.gpr[0] = ret;
                    // WAIT returns zero when queued. Only a positive WAKE
                    // result changed another slot. Exit may clear a child TID.
                    if nr == 60 || (nr == 202 && (ret as i64) > 0) {
                        if shell { wake_finished_futex(group, id); }
                        else {
                            for peer in LINUX_ID..WORKER_QUEUE_BASE { wake_finished_futex(group, peer); }
                        }
                    }
                    if matches!(nr, 56 | 60 | 435) {
                        if matches!(role, Role::Worker(_)) { publish_worker_helpers(vm_index(id), group); }
                        else if !shell { publish_thread_contexts(group); }
                    }
                    return Some(true);
                }
                let alive = group.forward_syscall(ram, &mut cpu.regs)?;
                cpu.spin_reply = group.syscall().waiting_slot();
                if !alive {
                    if RESTART_ON_TEMPFAIL && id == LINUX_ID && nr == 231 && arg == 75 && group.live_mask() == 1
                        && VFORK_PARENT.load(core::sync::atomic::Ordering::Acquire) == NO_VFORK_PARENT
                        && FORK_THREADS.wait(|worker| worker.live_mask() == 0) {
                        RESTART_REQUESTED.store(true, core::sync::atomic::Ordering::Release);
                    }
                    for (peer, endpoint) in group.live_endpoints() {
                        let vcpu = if shell { id } else { LINUX_ID + peer };
                        ram.mailboxes().socket_endpoint(endpoint)?.own.waiting_for_reply.store(0, Relaxed);
                        ram.mailboxes().set_clock(endpoint, false);
                        FUTEX_STATE[vcpu].store(FUTEX_IDLE, Relaxed);
                    }
                    EXIT_CODES[vm_index(id)].store(u32::from(arg as u8), core::sync::atomic::Ordering::Release);
                    ram.release_shared();
                    group.retire_group();
                    if !shell {
                        publish_thread_contexts(group);
                    }
                }
                Some(alive)
            })?;
            if stale { return Some(()); }
            if DIAGNOSTIC && role == Role::ForkChild {
                let start = channel::TEST_REPORT + channel::REPORT_CORE_CALLS + slot * 16;
                let result = cpu.regs.gpr[0] as i64;
                let errno = if (-4095..0).contains(&result) { (-result) as u64 } else { 0 };
                let detail = match nr {
                    202 => (arg as u32 as u64) | ((diagnostic_args[1] & 0xffff) << 32),
                    56 | 61 | 0 | 1 | 3 | 7 | 23 | 232 | 271 | 281 => arg & 0xffff_ffff,
                    _ => 0,
                };
                let site = (rip as u32 as u64) | ((nr & 0xffff) << 32) | (errno << 48);
                RAM[1].write(start, &site.to_le_bytes());
                RAM[1].write(start + 8, &detail.to_le_bytes());
            }
            if !alive { super::serial_status::record(b"exit", vm_index(id), arg as u32); report_exit(role, false, u32::from(arg as u8), 0); }
            if DIAGNOSTIC {
                if let Role::Worker(worker) = role {
                    static SEQUENCE: [AtomicU64; channel::WORKER_VMS] = [const { AtomicU64::new(0) }; channel::WORKER_VMS];
                    let seq = SEQUENCE[worker].fetch_add(1, Relaxed);
                    let result = cpu.regs.gpr[0] as i64;
                    // Record only the syscall number and an immediate errno, never guest arguments or result pointers.
                    let errno = if (-4095..0).contains(&result) { (-result) as u64 } else { 0 };
                    let record = ((seq + 1) << 32) | (errno << 16) | (nr & 0xffff);
                    let offset = channel::REPORT_WORKER_CALLS + worker * channel::WORKER_CALL_BYTES
                        + (seq as usize % (channel::WORKER_CALL_BYTES / 8)) * 8;
                    RAM[1].write(channel::TEST_REPORT + offset, &record.to_le_bytes());
                    RAM[1].write(worker_report(worker) + 8, &nr.to_le_bytes());
                    RAM[1].write(worker_report(worker) + 16, &cpu.regs.gpr[0].to_le_bytes());
                }
            }
            if DIAGNOSTIC && matches!(role, Role::ExecChild | Role::ForkChild | Role::Worker(_))
                && matches!(nr, 33 | 56 | 58 | 59 | 60 | 61 | 80 | 231 | 247 | 293 | 435) {
                static SEQUENCE: AtomicU64 = AtomicU64::new(0);
                let sequence = SEQUENCE.fetch_add(1, Relaxed);
                let start = channel::TEST_REPORT + channel::REPORT_PROCESS + (sequence as usize % 16) * 16;
                let process = match role { Role::ExecChild => 1, Role::Worker(index) => 2 + index as u64, _ => 0 };
                let label = ((sequence + 1) << 32) | (process << 16) | (nr & 0xffff);
                RAM[1].write(start, &label.to_le_bytes());
                RAM[1].write(start + 8, &cpu.regs.gpr[0].to_le_bytes());
            }
            if matches!(nr, 9 | 10 | 11 | 12 | 28) {
                check_tables(vm_index(id));
            }
            if let Role::Worker(worker) = role {
                if !alive {
                    stop_worker_lanes(worker);
                    drop(_exclusive);
                    publish_worker_termination(worker, super::threads::Termination::Exit(arg as u8))?;
                    return Some(());
                }
            }
            if !alive && role == Role::Linux && channel::WORKER_VMS != 0 {
                let page = ram.mailboxes().socket_endpoint(0)?.socket_control();
                let pid = page.service_generation.load(core::sync::atomic::Ordering::Acquire).max(1);
                page.exited_generation.store(pid, core::sync::atomic::Ordering::Release);
            }
            if !alive && role == Role::ForkChild {
                if NESTED_CHILD.load(core::sync::atomic::Ordering::Acquire) {
                    RECOVERY_THREADS.wait(|parent| {
                        ram.mailboxes().socket_endpoint(3)?.socket_control().vfork_generation.store(0, core::sync::atomic::Ordering::Release);
                        parent.child_exited(arg as u8);
                        NESTED_CHILD.store(false, core::sync::atomic::Ordering::Release);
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
                let report = channel::TEST_REPORT;
                let result = cpu.regs.gpr[0];
                if let Role::Worker(worker) = role {
                    if (nr == 9 && (result as i64) < 0) || (nr == 12 && arg != 0 && result != arg) {
                        let start = report + channel::REPORT_ALLOCATION_FAILURES + worker * channel::ALLOCATION_FAILURE_BYTES;
                        let values = [nr, diagnostic_args[0], diagnostic_args[1], diagnostic_args[2], result];
                        for (i, value) in values.into_iter().chain(ram.allocation_stats()[1..].iter().map(|v| *v as u64)).enumerate() {
                            RAM[1].write(start + i * 8, &value.to_le_bytes());
                        }
                    }
                }
                if nr == 9 && cpu.regs.gpr[0] as i64 == -12 {
                    for (i, value) in ram.allocation_stats().into_iter().enumerate() {
                        RAM[1].write(report + 328 + i * 8, &value.to_le_bytes());
                    }
                }
                if let Some(index) = [9,10,56,158].iter().position(|&x| x == nr) {
                    for (i, value) in diagnostic_args.into_iter().chain([cpu.regs.gpr[0]]).enumerate() {
                        RAM[1].write(report + 200 + index*32 + i*8, &value.to_le_bytes());
                    }
                }
                let trace = report
                    + 96
                    + (if shell {
                        channel::THREAD_SLOTS - 1
                    } else {
                        slot
                    }) * 16;
                RAM[1].write(trace, &nr.to_le_bytes());
                RAM[1].write(trace + 8, &cpu.regs.gpr[0].to_le_bytes());
                if cpu.regs.gpr[0] == (-38i64) as u64 {
                    static UNSUPPORTED_SEQUENCE: AtomicU64 = AtomicU64::new(0);
                    let seq = UNSUPPORTED_SEQUENCE.fetch_add(1, Relaxed);
                    let record = ((seq + 1) << 32) | u64::from(nr as u32);
                    RAM[1].write(report + channel::REPORT_UNSUPPORTED + (seq as usize % 16) * 8, &record.to_le_bytes());
                    let mut seen = [0];
                    RAM[1].read(report, &mut seen);
                    if seen == [0] {
                        RAM[1].write(report + 1, &(nr as u32).to_le_bytes());
                        RAM[1].write(report + 5, &(-38i32).to_le_bytes());
                        RAM[1].write(report, &[1]);
                    }
                }
                if !alive {
                    if role == Role::Linux {
                        let ms = elapsed_ms()?.saturating_add(1).saturating_sub(RUN_START.load(Relaxed));
                        RAM[1].write(report + channel::REPORT_RUNTIME, &ms.to_le_bytes());
                    }
                    RAM[1].write(report + 10, &(arg as u32).to_le_bytes());
                    RAM[1].write(report + 9, &[1]);
                }
            }
            return Some(());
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
    if ring3 && role.linux_abi() && reason == 48 && {
        let address = vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? as usize;
        let access = vmx::read(vmcs_fields::EXIT_QUALIFICATION)?;
        threads.wait(|_| {
            let handled = (access & 7 == 4 && ram.sparse_fetch(address)) || match role {
                Role::Linux => ram.code_fault(address, access),
                Role::Worker(_) => ram.seal_callback(address, access),
                _ => false,
            };
            if handled { check_tables(vm_index(id)); }
            handled
        })
    } {
        return Some(());
    }
    // A migrating vCPU must continue the same virtual clock.
    const RDTSC_EXIT: u64 = 16;
    if ring3 && matches!(role, Role::Linux | Role::Worker(_) | Role::ForkChild | Role::ExecChild | Role::PeerProcess | Role::SecondProcess) && reason == RDTSC_EXIT && !ram.image_files().is_empty() {
        let (seconds, nanos) = crate::ticks::clock(1)?;
        static LAST: [AtomicU64; ROLES.len()] = [const { AtomicU64::new(0) }; ROLES.len()];
        let coarse_ns = seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
        let ticks = super::virtual_tsc::sample(&LAST[vm_index(id)], coarse_ns);
        cpu.regs.gpr[0] = ticks & u64::from(u32::MAX);
        cpu.regs.gpr[3] = ticks >> 32;
        return vmx::advance();
    }
    const CPUID_EXIT: u64 = 10;
    let caps = &CAPS[vm_index(id)];
    if ring3 && reason == CPUID_EXIT {
        use super::resource_manager_calls::{MAP_READ, MAP_WRITE, UNMAP};
        let op = cpu.regs.gpr[0] as u32;
        if matches!(op & !255, MAP_READ | MAP_WRITE | UNMAP) {
            let vm = vm_index(id);
            let access = match op & !255 { MAP_READ => Some(false), MAP_WRITE => Some(true), _ => None };
            // Close admission before checking the handle. An authorized call
            // and its EPT update are serialized against capability revocation.
            let handle = u64::from(op & 255);
            if cpu.regs.gpr[2] != 0 || !caps.wait(|s| matches!(s.get(handle), Some(Right::Page { vm: owner, .. }) if owner == vm)) {
                cpu.regs.gpr[..4].copy_from_slice(&[u64::from(u32::MAX), 0, 0, 0]);
                return vmx::advance();
            }
            let _closed = TRANSLATIONS[vm].stop(crate::smp::kick);
            let ok = caps.wait(|s| match s.get(handle) {
                Some(Right::Page { vm: owner, index }) if owner == vm =>
                    EPTS[vm].wait(|ept| ept.set_grant(ram, index, access)),
                _ => None,
            });
            if ok.is_some() { check_tables(vm); }
            cpu.regs.gpr[..4].copy_from_slice(&[if ok.is_some() { 0 } else { u64::from(u32::MAX) }, 0, 0, 0]);
            return vmx::advance();
        }
    }
    if ring3 && reason == CPUID_EXIT && role == Role::Kernel
        && cpu.regs.gpr[0] as u32 == channel::RANDOM_WORD_LEAF {
        let sample = crate::cpu::random_word();
        let bits = sample.unwrap_or(0);
        cpu.regs.gpr[..4].copy_from_slice(&[u64::from(sample.is_some()), bits & u64::from(u32::MAX), bits >> 32, 0]);
        return vmx::advance();
    }
    if ring3 && reason == CPUID_EXIT && cpu.regs.gpr[0] as u32 == channel::RETIRE_LEAF {
        let accepted = caps.wait(|space| {
            let Right::Retire(target) = space.get(cpu.regs.gpr[2])? else { return None };
            ADMISSION.get(*QUEUE_BASES.get(target)?)?.request_retirement()
        }).is_some();
        if accepted { BELLS.tick(); }
        cpu.regs.gpr[0] = if accepted { 0 } else { u64::MAX };
        return vmx::advance();
    }
    if ring3 && reason == CPUID_EXIT && cpu.regs.gpr[0] as u32 == channel::DOORBELL_LEAF {
        let handled = caps.wait(|space| {
            match space.get(cpu.regs.gpr[2]) {
                Some(Right::Signal(target)) => BELLS.ring(*QUEUE_BASES.get(target)?),
                Some(Right::Reply { mailbox, vcpu }) => {
                    if !core::ptr::eq(ram.mailboxes(), RAM.get(vm_index(vcpu))?.mailboxes()) { return None; }
                    let slot = ram.mailboxes().reply_slot(mailbox)?;
                    let endpoint = ram.mailboxes().socket_endpoint(slot)?;
                    if endpoint.unread() && endpoint.own.waiting_for_reply.swap(0, core::sync::atomic::Ordering::AcqRel) != 0 {
                        BELLS.wake_socket(vcpu);
                    }
                    if DIAGNOSTIC { REPLY_BELLS.fetch_add(1, Relaxed); }
                }
                _ => return Some(false),
            }
            Some(true)
        })?;
        if handled { return vmx::advance(); }
    }
    if ring3
        && (reason == 12
            || (reason == 0 && vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)? == 0x8000_0b0d))
    {
        let parked = caps.wait(|space| {
            if space.get(0) != Some(Right::Wait) { return Some(false); }
            let rip = vmx::read(vmcs_fields::GUEST_RIP)? as usize;
            if !ram.code_pair(rip, [0xf4, 0xc3]) { return Some(false); }
            vmx::resume_syscall(rip.checked_add(1)? as u64)?;
            BELLS.wait(id);
            Some(true)
        })?;
        if parked { return Some(()); }
    }
    if ring3 && reason == CPUID_EXIT && role.linux_abi() {
        let leaf = cpu.regs.gpr[0] as u32;
        let host_ecx = match leaf {
            1 | 0x8000_0001 => core::arch::x86_64::__cpuid(leaf).ecx,
            _ => 0,
        };
        let [eax, ebx, ecx, edx] = super::linux_syscalls::cpuid(leaf, host_ecx);
        cpu.regs.gpr[..4].copy_from_slice(&[eax, ebx, ecx, edx].map(u64::from));
        return vmx::advance();
    }
    if ring3 && reason == CPUID_EXIT && cpu.regs.gpr[0] as u32 == nic_driver_calls::LEAF && caps.wait(|space| space.get(0)) == Some(Right::Device)
    {
        if let Some(result) = device.and_then(|d| d.call(cpu.regs.gpr[2] as u32)) {
            cpu.regs.gpr[0] = u64::from(result as u32);
            cpu.regs.gpr[1] = 0;
            cpu.regs.gpr[2] = 0;
            cpu.regs.gpr[3] = result >> 32;
            return vmx::advance();
        }
    }
    if (ring3 || in_shim) && matches!(reason, interrupt::EXCEPTION_OR_NMI | interrupt::EXTERNAL) {
        match interrupt::decode(reason, vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?) {
            Some(interrupt::Interrupt::Nmi) => return Some(()),
            Some(interrupt::Interrupt::External(vector))
                if crate::smp::finish_interrupt(vector).is_some() =>
            {
                return Some(())
            }
            _ => {}
        }
    }
    const PAUSE_EXIT: u64 = 40;
    const TIMER_EXIT: u64 = 52;
    if ring3 && reason == PAUSE_EXIT {
        return vmx::advance();
    }
    if reason != TIMER_EXIT || !ring3 {
        if DIAGNOSTIC {
            if let Role::Worker(worker) = role {
                RAM[1].write(worker_report(worker) + 24, &(1 + reason).to_le_bytes());
            }
        }
        if DIAGNOSTIC && matches!(role, Role::Linux | Role::Worker(_) | Role::ForkChild | Role::ExecChild) {
            report_exit(role, true, reason as u32, vmx::read(vmcs_fields::GUEST_RIP)?);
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
                RAM[1].write(channel::TEST_REPORT + 32 + 8 * i, &value.to_le_bytes());
            }
            if ram.user_range(rsp as usize, 16, false) {
                let mut stack = [0; 16];
                ram.read(rsp as usize, &mut stack);
                RAM[1].write(channel::TEST_REPORT + 80, &stack);
            }
            RAM[1].write(channel::TEST_REPORT + 14, &(reason as u16).to_le_bytes());
            RAM[1].write(
                channel::TEST_REPORT + 16,
                &vmx::read(vmcs_fields::GUEST_RIP)?.to_le_bytes(),
            );
            RAM[1].write(
                channel::TEST_REPORT + 24,
                &vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?.to_le_bytes(),
            );
        }
        if let Role::Worker(worker) = role {
            if ring3 && reason == 0 {
                let info = vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?;
                if info & 0x8000_0700 == 0x8000_0300 {
                    if let Some(signal) = super::threads::FatalSignal::from_exception(info as u8) {
                        // The translation stop excludes peer execution. Reuse only a
                        // lone leader with no outstanding IPC and no child workers.
                        // Otherwise retain its occupied thread slots until reset.
                        let reusable = threads.wait(|group| {
                            let reusable = slot == 0 && group.live_mask() == 1 && group.syscall().waiting_slot().is_none()
                                && !(0..channel::WORKER_VMS).any(|n| worker_parent(n) == Some(role));
                            if reusable {
                                cpu.spin_reply = None;
                                group.retire_group();
                                ram.release_shared();
                            }
                            reusable
                        });
                        stop_worker_lanes(worker);
                        drop(_exclusive);
                        publish_worker_termination(worker, super::threads::Termination::Signal(signal))?;
                        cpu.alive = reusable;
                        return Some(());
                    }
                }
            }
        }
        if reason == 48 && option_env!("MONITOR_SERIAL") == Some("1") {
            super::serial_status::record(b"fault-page", vm_index(id), (vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? >> 12) as u32);
        }
        super::serial_status::record(b"fault", vm_index(id), reason as u32);
        // A privilege failure or unsupported exit retires only this guest.
        if option_env!("APP_FAULT_TEST") == Some("1") && role == Role::App && ring3 && reason == 48
        {
            let access = vmx::read(vmcs_fields::EXIT_QUALIFICATION)?;
            if access & 0x3f == 0x0a
                && vmx::read(vmcs_fields::GUEST_PHYSICAL_ADDRESS)? == channel::TEST_WRITE as u64
            {
                RAM[1].write(channel::TEST_REPORT, &[1]);
            }
        }
        cpu.alive = false;
        if role == Role::Nic {
            platform::command(platform::DeviceAccess::Disabled);
        }
    }
    Some(())
}
pub fn ap(index: usize) -> ! {
    let gdt = &crate::cpu::AP_GDTS[index - 1];
    crate::cpu::load_gdt(gdt);
    let mut vmxon = Table::empty();
    let mut tss = vmx::HostTss::new();
    if let Some(hw) = vmx::Hardware::enable(&mut vmxon, &mut tss, gdt) {
        crate::smp::ready(index);
        let _ = serve_core(index, &hw, NicSlot::default());
    }
    crate::cpu::halt(&(&vmxon, &tss))
}
