#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Linux threads and processes in worker VMs: thread table, futexes, clone/vfork/wait, signals, and helper-thread pools.
#[cfg(test)]
use crate::guest_memory_layout::LaunchGrants;
use super::{
    guest_memory::GuestRam,
    vmx::{self, GuestRegisters, UserState},
};

use super::guest_kernel_local_syscalls::futex_queue;
mod helper_thread_pool;
mod child_processes;
pub(super) use child_processes::{FatalSignal, ParentBinding, ProcessId, ProcessTermination};

// Only positive PIDs can address a worker outside the caller's direct
// children and siblings. The original process tree survives intermediate
// parent exit. The scheduler also checks the live container grant.
pub(super) fn tree_signal_target(source: usize, target: usize, group: bool,
    pid: u32, generation: u32) -> bool {
    !group && source != 0 && source == target && pid != 0
        && generation & !super::guest_memory_layout::EXEC_GENERATION == pid
}

#[test]
fn tree_signal_target_requires_live_pid_and_matching_tree() {
    let exec = super::guest_memory_layout::EXEC_GENERATION;
    assert!(tree_signal_target(4, 4, false, 42, 42 | exec));
    assert!(tree_signal_target(4, 4, false, 42, 42));
    assert!(!tree_signal_target(0, 0, false, 42, 42));
    assert!(!tree_signal_target(4, 5, false, 42, 42));
    assert!(!tree_signal_target(4, 4, true, 42, 42));
    assert!(!tree_signal_target(4, 4, false, 42, 0));
    assert!(!tree_signal_target(4, 4, false, 42, 43 | exec));
    assert!(!tree_signal_target(4, 4, false, 0, 0));
}
use super::guest_memory_layout::MAX_THREAD_CONTEXTS as MAX_THREADS;
const _: () = assert!(MAX_THREADS <= u8::MAX as usize);
// Keep room for every worker wait slot and the separate exec child,
// even when a workload has more processes than threads per process.
const CHILD_CAPACITY: usize = if MAX_THREADS > super::guest_memory_layout::FORK_VM_COUNT {
    MAX_THREADS
} else {
    super::guest_memory_layout::FORK_VM_COUNT + 1
};
const EFAULT: u64 = (-14i64) as u64;
const EINVAL: u64 = (-22i64) as u64;
const EAGAIN: u64 = (-11i64) as u64;

use futex_queue::ThreadWait;
mod signal_delivery;
use signal_delivery::{SignalDisposition, SignalDelivery, SignalInfo, SignalStack};
pub(super) use child_processes::{SIGNAL_REQUEST, SIGNAL_DRAIN, SENDER_SHIFT, signal_tag, pending_signal};

// kill takes a signed pid_t. libc can extend it with either zeros or ones.
// The group form addresses a live setsid leader and its inherited group.
// Never reinterpret kill(-1) as a signal to PID 1.
pub(super) fn fork_vm_target(raw: u64) -> Result<(u64, bool), i64> {
    match raw as i32 {
        i32::MIN | -1 | 0 => Err(-22),
        pid => Ok((u64::from(pid.unsigned_abs()), pid < 0)),
    }
}

// Without setpgid, fork and exec preserve the session as the process group.
pub(super) fn in_process_group(ram: &GuestRam, leader: u64) -> bool {
    leader > 1 && read64(ram, super::guest_memory::SESSION_LEADER) == leader
}

pub(super) const SIGTERM: u64 = FatalSignal::Terminated as u64;

#[derive(Debug, PartialEq)]
pub(super) enum TermAction { Deferred, Consumed, Terminate }
const TERM_MASK: u64 = 1 << (SIGTERM - 1);
use super::guest_kernel_local_syscalls::{sender_info, SIGINFO_BYTES, SI_USER, SI_TKILL};
const SIGCHLD: u64 = 17;
const SIGUSR1: u64 = 10;
const USR1_MASK: u64 = 1 << (SIGUSR1 - 1);
struct SignalReturn {
    registers: GuestRegisters,
    state: UserState,
    mask: u64,
}
static APPLICATION_HELPERS: helper_thread_pool::ThreadPool = helper_thread_pool::ThreadPool::range(
    super::guest_memory_layout::APPLICATION_HELPER_BASE, super::guest_memory_layout::APPLICATION_HELPERS);
static HELPERS: helper_thread_pool::ThreadPool = helper_thread_pool::ThreadPool::mapped(&super::guest_memory_layout::THREAD_POOL_ENDPOINTS);
static PROCESS_POOLS: [helper_thread_pool::ThreadPool; super::guest_memory_layout::ADDITIONAL_PROCESSES] = {
    let mut pools = [const { helper_thread_pool::ThreadPool::range(0, 0) }; super::guest_memory_layout::ADDITIONAL_PROCESSES];
    let mut i = 0;
    while i < pools.len() {
        let layout = super::guest_memory_layout::PROCESS_LAYOUTS[i];
        if layout.fork_vms != 0 {
            pools[i] = helper_thread_pool::ThreadPool::range(1, layout.threads - 1);
        }
        i += 1;
    }
    pools
};

// Resolve the pool by the private RPC table, both when lending helpers and
// when cancelling replies that can never arrive after service teardown.
fn endpoint_pool(table: &super::guest_memory::RpcEndpointTable) -> Option<&'static helper_thread_pool::ThreadPool> {
    use super::{guest_memory, guest_memory_layout as layout};
    if !layout::LAUNCH.has_fork_pool() {
        return (layout::FORK_VM_COUNT != 0 && core::ptr::eq(table, &guest_memory::APPLICATION_ENDPOINTS))
            .then_some(&HELPERS);
    }
    if core::ptr::eq(table, &guest_memory::APPLICATION_ENDPOINTS) {
        return (layout::APPLICATION_CHILDREN != 0).then_some(&APPLICATION_HELPERS);
    }
    if core::ptr::eq(table, &guest_memory::PEER_ENDPOINTS) { return Some(&HELPERS); }
    let index = guest_memory::PROCESS_ENDPOINT_TABLES.iter().position(|&other| core::ptr::eq(table, other))?;
    (layout::PROCESS_LAYOUTS[index].fork_vms != 0).then_some(&PROCESS_POOLS[index])
}

fn helper_pool(ram: &GuestRam, leader: usize) -> Option<&'static helper_thread_pool::ThreadPool> {
    use super::guest_memory_layout as layout;
    let pool = endpoint_pool(ram.rpc_endpoints())?;
    let fork = leader >= layout::fork_vm_endpoint_index(0);
    if layout::LAUNCH.has_fork_pool() {
        return (fork || !core::ptr::eq(pool, &APPLICATION_HELPERS)).then_some(pool);
    }
    (fork || leader == 2 || leader == layout::core_thread_endpoint_index(0)).then_some(pool)
}

/// Called only after all clients and the service have lost their mappings
/// and the manager has cleared the private request and reply pages.
pub(super) fn release_deferred_helpers(table: &super::guest_memory::RpcEndpointTable) {
    if let Some(pool) = endpoint_pool(table) { pool.reclaim(|_| true); }
}


#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(super) struct ThreadId(pub(super) u32);

impl ThreadId {
    const VACANT: Self = Self(0);
}

struct ScheduledThread {
    guest_ticks: u64,
    suspend_mask: Option<u64>,
    term_wait: Option<usize>, // Optional siginfo address, zero when the caller discards it.
    pending_term: Option<SignalInfo>,
    pending_signal: Option<SignalDelivery>,
    signal_return: Option<SignalReturn>,
    signal_stack: SignalStack,
    id: ThreadId,
    wait: Option<ThreadWait>,
    wait_child: Option<(i32, usize, bool)>,
    regs: GuestRegisters,
    state: UserState,
    syscall: super::forwarded_linux_syscalls::SyscallState,
}
impl ScheduledThread {
    fn temporary_mask(&self) -> Option<u64> {
        self.suspend_mask.or_else(|| self.syscall.poll_mask())
    }

    fn interrupt_for_signal(&mut self) {
        self.syscall.interrupt_wait();
        if self.wait_child.take().is_some() || self.wait.is_some() {
            self.wait = Some(ThreadWait::Interrupted);
        }
    }

    const fn empty() -> Self {
        Self {
            suspend_mask: None, term_wait: None, pending_term: None, pending_signal: None, signal_return: None,
            signal_stack: SignalStack::DISABLED,
            id: ThreadId::VACANT, guest_ticks: 0,
            wait: None, wait_child: None,
            regs: GuestRegisters::new(),
            state: UserState::new(),
            syscall: super::forwarded_linux_syscalls::SyscallState::new(0),
        }
    }
}
struct SuspendedParent {
    guest_ticks: u64,
    signal_stack: SignalStack,
    regs: GuestRegisters,
    state: UserState,
    context: [u8; core::mem::size_of::<super::guest_kernel_local_syscalls::ThreadContext>()],
    actions: [u8; core::mem::size_of::<super::guest_kernel_local_syscalls::SignalDispositions>()],
    session_leader: u64,
    pid: u32,
}

pub(super) fn allocate_process_id() -> Option<u32> {
    static NEXT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1 << 24);
    NEXT.fetch_update(core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed,
        |pid| (pid < 0x3fff_ffff).then_some(pid + 1)).ok()
}

#[derive(Clone, Copy)]
pub(crate) enum ForkTarget { Fork, Vfork, ForkVm(usize) }
impl ForkTarget {
    fn wait_index(self) -> usize { match self { Self::ForkVm(index) => 1 + index, Self::Fork
                                                                                      | Self::Vfork => 0 } }
}

#[derive(Clone, Copy)]
struct PendingFork {
    endpoint: usize,
    pid: u32,
    wait_for_exec: bool,
}

pub(crate) struct ThreadGroup {
    parent: Option<SuspendedParent>,
    running_subprocess: Option<usize>,
    pending_inheritance: Option<PendingFork>,
    contexts: [ScheduledThread; MAX_THREADS],
    leases: [Option<helper_thread_pool::ThreadLease<'static>>; MAX_THREADS],
    active: usize,
    next_id: u32,
    children: child_processes::ChildTable<CHILD_CAPACITY>,
    child_notice: Option<SignalInfo>,
    admitted: [bool; MAX_THREADS],
    futexes: futex_queue::FutexQueue<MAX_THREADS>,
}
impl ThreadGroup {
    pub(crate) const fn new() -> Self {
        Self::with_endpoint(0, super::guest_memory_layout::APPLICATION_THREADS)
    }
    pub(crate) const fn with_endpoint(endpoint: usize, thread_limit: usize) -> Self {
        Self::with_rpc_endpoints(endpoint, thread_limit, &super::guest_memory::APPLICATION_ENDPOINTS)
    }
    pub(crate) const fn with_rpc_endpoints(endpoint: usize, thread_limit: usize, endpoints: &'static super::guest_memory::RpcEndpointTable) -> Self {
        let mut contexts = [const { ScheduledThread::empty() }; MAX_THREADS];
        contexts[0].syscall = super::forwarded_linux_syscalls::SyscallState::with_rpc_endpoints(endpoint, endpoints);
        contexts[0].id = ThreadId(1);
        let mut admitted = [false; MAX_THREADS];
        let mut i = 0;
        while i < thread_limit { admitted[i] = true; i += 1; }
        Self {
            parent: None,
            running_subprocess: None,
            pending_inheritance: None,
            contexts,
            leases: [const { None }; MAX_THREADS],
            active: 0,
            next_id: 2,
            children: child_processes::ChildTable::new(),
            child_notice: None,
            admitted, futexes: futex_queue::FutexQueue::new(),
        }
    }
    pub(crate) const fn child_group(endpoint: usize) -> Self {
        let mut group = Self::with_endpoint(endpoint, 1);
        group.contexts[0].id = ThreadId::VACANT;
        group
    }

    pub(crate) fn can_track_child(&self) -> bool {
        self.children.has_capacity()
    }

    /// Called after advancing the parent's syscall RIP, with its peers stopped
    /// and the destination group locked. Only publish the child after copying.
    pub(crate) fn fork_into(&mut self, source: &GuestRam, fork_group: &mut Self, dest: &GuestRam,
                     regs: &GuestRegisters, child_tid: Option<usize>, target: ForkTarget) -> Option<u64> {
        // The translation rendezvous has stopped all parent vCPUs. The child
        // inherits the calling thread alone, even when another thread owns slot 0.
        if self.contexts[self.active].id == ThreadId::VACANT || !fork_group.is_empty() { return Some(EAGAIN); }
        if child_tid.is_some_and(|addr| !source.user_range(addr, 4, true)) { return Some(EFAULT); }
        let parent_pid = read64(source, source.process_ids_address(self.active)) as u32;
        if parent_pid == 0 { return None; }
        let pid = match target {
            ForkTarget::ForkVm(_) => {
                allocate_process_id()?
            }
            ForkTarget::Fork | ForkTarget::Vfork => self.next_id.max(parent_pid.checked_add(1)?),
        };
        let next = pid.checked_add(1).filter(|&n| n <= i32::MAX as u32)?;
        let parent_table = self.contexts[self.active].syscall.file_table();
        let rpc_endpoint = source.rpc_endpoints().socket_endpoint(parent_table)?;
        let state = vmx::user_state()?;
        source.copy_process_image(dest)?;
        let context = dest.guest_kernel_context(0);
        let ids = u64::from(pid) | (u64::from(parent_pid) << 32);
        let mask = read64(source, source.signal_mask_address(self.active));
        for (addr, value) in [(context, u64::from(pid)), (dest.process_ids_address(0), ids),
            (dest.clear_tid_address(0), child_tid.unwrap_or(0) as u64), (dest.signal_mask_address(0), mask)] {
            dest.write(addr, &value.to_le_bytes()).then_some(())?;
        }
        if let Some(addr) = child_tid { dest.write(addr, &pid.to_le_bytes()).then_some(())?; }
        fork_group.children = child_processes::ChildTable::new();
        fork_group.child_notice = None;
        fork_group.admitted[1..].fill(matches!(target, ForkTarget::ForkVm(_)));
        let endpoint = match target {
            ForkTarget::ForkVm(index) => super::guest_memory_layout::fork_vm_endpoint_index(super::guest_memory_layout::local_fork_vm(index)),
            ForkTarget::Fork | ForkTarget::Vfork => fork_group.contexts[0].syscall.endpoint_index(),
        };
        let table = match target {
            ForkTarget::ForkVm(index) => super::guest_memory_layout::fork_vm_table(super::guest_memory_layout::local_fork_vm(index)),
            ForkTarget::Vfork => super::guest_memory_layout::SUBPROCESS_TABLE,
            ForkTarget::Fork => endpoint,
        };
        let mut syscall = super::forwarded_linux_syscalls::SyscallState::with_rpc_endpoints(endpoint, dest.rpc_endpoints());
        syscall.select_file_table(table)?;
        source.rpc_endpoints().packages().inherit(parent_table, table)?;
        let mut child_regs = regs.clone();
        child_regs.gpr[0] = 0;
        let generation = match target {
            ForkTarget::ForkVm(_) => {
                let page = source.rpc_endpoints().socket_endpoint(endpoint)?.socket_control();
                page.fork_vm_program.store(0, core::sync::atomic::Ordering::Relaxed);
                page.fork_parent_table.store(u16::try_from(parent_table).ok()?, core::sync::atomic::Ordering::Relaxed);
                &page.fork_generation
            }
            ForkTarget::Vfork => &rpc_endpoint.socket_control().vfork_generation,
            ForkTarget::Fork => &rpc_endpoint.socket_control().fork_generation,
        };
        if self.children.start(target.wait_index(), ProcessId(pid as i32)).is_none() { return Some(EAGAIN); }
        fork_group.contexts[0] = ScheduledThread { guest_ticks: 0, suspend_mask: None, term_wait: None, pending_term: None, pending_signal: None, signal_return: None, signal_stack: self.contexts[self.active].signal_stack, id: ThreadId(pid), wait: None, wait_child: None, regs: child_regs, state,
            syscall };
        if let ForkTarget::ForkVm(_) = target {
            fork_group.pending_inheritance = Some(PendingFork { endpoint, pid, wait_for_exec: false });
            self.pending_inheritance = fork_group.pending_inheritance;
        }
        generation.store(pid, core::sync::atomic::Ordering::Release);
        source.rpc_endpoints().service_wait.notify();
        if !matches!(target, ForkTarget::ForkVm(_)) { self.next_id = next; }
        Some(u64::from(pid))
    }

    pub(crate) fn wait_for_fork_vm_exec(&mut self) -> Option<()> {
        self.pending_inheritance.as_mut()?.wait_for_exec = true;
        Some(())
    }

    /// The calling thread lends its address space and vCPU to the child
    /// until exit or exec. Only the guest kernel's process-owned signal state is saved.
    pub(crate) fn vfork(&mut self, ram: &GuestRam, regs: &mut GuestRegisters, stack: u64) -> Option<u64> {
        if self.running_subprocess.is_some() || self.active != 0 || self.contexts[1..].iter().any(|t|
            t.id != ThreadId::VACANT && t.wait.is_none() && t.wait_child.is_none() && t.syscall.waiting_endpoint_index().is_none()) {
            return Some(EAGAIN);
        }
        if stack != 0 && !ram.user_range((stack - 1) as usize, 1, true) { return Some(EFAULT); }
        let endpoint = self.contexts[0].syscall.endpoint_index();
        let rpc_endpoint = ram.rpc_endpoints().socket_endpoint(endpoint)?;
        let pid = self.next_id.max(65536);
        let next = pid.checked_add(1).filter(|&n| n <= i32::MAX as u32)?;
        let mut parent = SuspendedParent { guest_ticks: self.contexts[0].guest_ticks, signal_stack: self.contexts[0].signal_stack, regs: regs.clone(), state: vmx::user_state()?,
            context: [0; size_of::<super::guest_kernel_local_syscalls::ThreadContext>()],
            actions: [0; size_of::<super::guest_kernel_local_syscalls::SignalDispositions>()],
            session_leader: read64(ram, super::guest_memory::SESSION_LEADER), pid };
        ram.read(ram.guest_kernel_context(0), &mut parent.context).then_some(())?;
        ram.read(super::guest_memory::SIGNAL_ACTIONS, &mut parent.actions).then_some(())?;
        let Some(wait_index) = self.children.start_available(ProcessId(pid as i32)) else { return Some(EAGAIN); };
        self.running_subprocess = Some(wait_index);
        let parent_pid = read64(ram, ram.process_ids_address(0)) as u32;
        for (addr, value) in [(ram.guest_kernel_context(0), u64::from(pid)),
            (ram.process_ids_address(0), u64::from(pid) | (u64::from(parent_pid) << 32)),
            (ram.clear_tid_address(0), 0)] {
            ram.write(addr, &value.to_ne_bytes()).then_some(())?;
        }
        if stack != 0 {
            let mut fork_state = parent.state;
            fork_state.rsp = stack;
            fork_state.restore()?;
        }
        ram.rpc_endpoints().packages().inherit(endpoint, super::guest_memory_layout::SUBPROCESS_TABLE)?;
        self.contexts[0].syscall.select_file_table(super::guest_memory_layout::SUBPROCESS_TABLE)?;
        rpc_endpoint.socket_control().vfork_generation.store(pid, core::sync::atomic::Ordering::Release);
        self.next_id = next;
        self.contexts[0].guest_ticks = 0;
        self.parent = Some(parent);
        Some(0)
    }

    pub(crate) fn vfork_active(&self) -> bool { self.parent.is_some() }
    pub(crate) fn begin_exec(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<()> {
        let pid = self.restore_parent(ram, regs)?;
        let rpc_endpoint = self.contexts[0].syscall.rpc_endpoints().socket_endpoint(self.contexts[0].syscall.endpoint_index())?;
        rpc_endpoint.socket_control().vfork_generation.store(pid | super::guest_memory_layout::EXEC_GENERATION,
            core::sync::atomic::Ordering::Release);
        Some(())
    }
    pub(crate) fn finish_exec(&mut self, status: u8) -> Option<()> {
        let rpc_endpoint = self.contexts[0].syscall.rpc_endpoints().socket_endpoint(self.contexts[0].syscall.endpoint_index())?;
        rpc_endpoint.socket_control().vfork_generation.store(0, core::sync::atomic::Ordering::Release);
        self.children.exited(self.running_subprocess.take()?, status)
    }
    pub(crate) fn exit_vfork(&mut self, ram: &GuestRam, regs: &mut GuestRegisters, status: u8) -> Option<bool> {
        if self.parent.is_none() { return Some(false); }
        self.restore_parent(ram, regs)?;
        self.finish_exec(status)?;
        Some(true)
    }
    fn restore_parent(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<u32> {
        let parent = self.parent.take()?;
        let endpoint = self.contexts[0].syscall.endpoint_index();
        self.contexts[0].syscall.select_file_table(endpoint)?;
        ram.write(ram.guest_kernel_context(0), &parent.context).then_some(())?;
        ram.write(super::guest_memory::SIGNAL_ACTIONS, &parent.actions).then_some(())?;
        ram.write(super::guest_memory::SESSION_LEADER, &parent.session_leader.to_le_bytes()).then_some(())?;
        self.contexts[0].signal_stack = parent.signal_stack;
        parent.state.restore()?;
        self.contexts[0].guest_ticks = parent.guest_ticks;
        *regs = parent.regs;
        regs.gpr[0] = u64::from(parent.pid);
        Some(parent.pid)
    }

    // Resolve under the parent's lock. An unreaped exit can still be
    // probed, but must never target a new occupant of the same VM slot.
    pub(crate) fn signal_target(&self, pid: i32, probe: bool) -> Result<Option<usize>, i64> {
        if !self.children.contains(ProcessId(pid)) { return Err(-3); }
        if probe { return Ok(None); }
        (0..super::guest_memory_layout::FORK_VM_COUNT)
            .find(|&index| self.fork_vm_pid_at(index) == Some(ProcessId(pid)))
            .map(Some).ok_or(-3)
    }

    // A supervisor worker can address a sibling only while the same
    // parent still has both live children. Reaping or reusing either slot
    // invalidates the old PID pair, including for signal-zero probes.
    pub(crate) fn sibling_target(&self, caller: usize, generation: u32, pid: i32) -> Result<usize, i64> {
        let source = generation & !super::guest_memory_layout::EXEC_GENERATION;
        if source == 0 || source == pid as u32 || self.fork_vm_pid_at(caller) != Some(ProcessId(source as i32)) {
            return Err(-3);
        }
        self.signal_target(pid, false)?.ok_or(-3)
    }

    pub(crate) fn fork_vm_pid_at(&self, index: usize) -> Option<ProcessId> {
        self.children.running_pid(ForkTarget::ForkVm(index).wait_index())
    }

    pub(crate) fn fork_vm_terminated(&mut self, index: usize, status: ProcessTermination) -> Option<()> {
        let (pid, status) = self.children.terminated(ForkTarget::ForkVm(index).wait_index(), status)?;
        // Coalesce notifications. The exit statuses remain available to wait4.
        self.child_notice.get_or_insert(SignalInfo::ChildExit { pid, status });
        Some(())
    }

    pub(crate) fn child_exited(&mut self, status: u8) {
        self.children.exited(0, status);
    }

    pub(crate) fn limit_before_start(&mut self, count: usize) -> Option<()> {
        if !(1..=self.admitted.iter().take_while(|&&v| v).count()).contains(&count) || !self.only_leader() { return None; }
        self.admitted[count..].fill(false);
        Some(())
    }
    pub(crate) fn admit_thread(&mut self, thread_index: usize) -> Option<()> {
        *self.admitted.get_mut(thread_index)? = true;
        Some(())
    }
    fn known_tid(&self, tid: i32) -> bool {
        tid == 0 || tid > 0 && self.contexts.iter().any(|thread| thread.id == ThreadId(tid as u32))
    }
    /// Linux CPU numbers are local to this workload. Each admitted vCPU may
    /// run on any CPU in its group's placement mask.
    pub(crate) fn get_affinity(&self, ram: &GuestRam, tid: i32, size: usize, dst: usize, cpu_mask: usize) -> u64 {
        if !self.known_tid(tid) {
            return (-3i64) as u64; // ESRCH
        }
        let word = size_of::<u64>();
        if size < word || !size.is_multiple_of(word) { return EINVAL; }
        let count = self.admitted.iter().filter(|&&v| v).count().min(cpu_mask.count_ones() as usize);
        let mask = u64::MAX.checked_shl(count as u32).map_or(u64::MAX, |bits| !bits);
        if !ram.copy_out(dst, &mask.to_le_bytes()) { return EFAULT; }
        word as u64
    }
    pub(crate) fn live_endpoints(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.contexts.iter().enumerate().filter(|(_, t)| t.id != ThreadId::VACANT)
            .map(|(thread_index, t)| (thread_index, t.syscall.endpoint_index()))
    }
    pub(crate) fn pooled_helper(&self, thread_index: usize) -> Option<(usize, u32)> {
        let lease = self.leases.get(thread_index)?.as_ref()?;
        let tid = self.contexts[thread_index].id.0;
        (tid != 0).then_some((lease.ordinal(), tid))
    }

    pub(crate) fn is_live(&self, index: usize) -> bool {
        self.contexts.get(index).is_some_and(|t| t.id != ThreadId::VACANT)
    }
    pub(crate) fn live_threads(&self) -> impl Iterator<Item = usize> + Clone + '_ {
        (0..MAX_THREADS).filter(|&index| self.is_live(index))
    }
    pub(crate) fn only_leader(&self) -> bool { self.live_threads().eq([0]) }
    pub(crate) fn is_empty(&self) -> bool { self.live_threads().next().is_none() }
    pub(crate) fn relaunch(&mut self) -> Option<u32> {
        if !self.is_empty() { return None; }
        let pid = self.next_id;
        let next = pid.checked_add(1).filter(|&n| n <= i32::MAX as u32)?;
        let admitted = self.admitted;
        *self = Self::with_rpc_endpoints(self.contexts[0].syscall.endpoint_index(), 0, self.contexts[0].syscall.rpc_endpoints());
        self.admitted = admitted;
        self.contexts[0].id = ThreadId(pid);
        self.next_id = next;
        Some(pid)
    }

    // Called by the leader under the worker queue claim and translation stop.
    // An outstanding service RPC still owns its reply endpoint until consumption.
    pub(crate) fn retire_exec_siblings(&mut self) -> bool {
        if self.active != 0 || self.contexts[1..].iter().zip(&self.leases[1..]).any(|(t, lease)|
            lease.is_none() && t.syscall.waiting_endpoint_index().is_some()) {
            return false;
        }
        self.retire_from(1);
        for thread in &mut self.contexts[1..] { *thread = ScheduledThread::empty(); }
        true
    }

    pub(crate) fn reset_exec_signal_stack(&mut self) {
        self.child_notice = None;
        let thread = &mut self.contexts[self.active];
        thread.signal_stack = SignalStack::DISABLED;
        thread.pending_signal = None;
        thread.signal_return = None;
        thread.suspend_mask = None;
    }

    // Called under the worker translation stop. Keep a masked request pending
    // until a thread can take it, without overwriting another delivery.
    pub(crate) fn request_signal(&mut self, ram: &GuestRam, signal: FatalSignal, sender: u32) -> TermAction {
        let number = signal as u64;
        // A synchronous waiter blocks SIGTERM for ordinary handler delivery.
        // Complete one wait before consulting that mask or the disposition.
        if matches!(signal, FatalSignal::Terminated) {
            if let Some(waiter) = self.contexts.iter_mut().find(|t|
                t.id != ThreadId::VACANT && t.term_wait.is_some() && t.pending_term.is_none())
            {
                waiter.pending_term = Some(SignalInfo::User(sender));
                return TermAction::Consumed;
            }
        }
        let Some(action) = SignalDisposition::read(ram, number) else { return TermAction::Terminate };
        if action.signal.handler == 1 { return TermAction::Consumed; }
        let Some((_, t)) = self.contexts.iter_mut().enumerate().find(|(thread_index, t)| {
            t.id != ThreadId::VACANT && t.temporary_mask().unwrap_or_else(|| read64(ram, ram.signal_mask_address(*thread_index))) & (1 << (number - 1)) == 0
        }) else { return TermAction::Deferred; };
        if action.signal.handler == 0 { return TermAction::Terminate; }
        if t.pending_signal.is_some() || t.signal_return.is_some() { return TermAction::Deferred; }
        let Some(signal) = action.delivery(ram, true, Some(SignalInfo::User(sender))) else { return TermAction::Terminate };
        t.pending_signal = Some(signal);
        t.interrupt_for_signal();
        TermAction::Consumed
    }

    pub(crate) fn drain_on_exit(&mut self) -> bool {
        let mut drained = true;
        for thread in self.contexts.iter_mut().filter(|t| t.id != ThreadId::VACANT) {
            drained &= thread.syscall.drain_on_exit();
        }
        drained
    }

    // The caller has stopped sibling vCPUs. Keep endpoint ownership until
    // the service has acknowledged every outstanding request.
    pub(crate) fn try_retire_signalled_group(&mut self, endpoints: &super::guest_memory::RpcEndpointTable) -> bool {
        if !self.drain_on_exit() {
            return false;
        }
        for (_, index) in self.live_endpoints() {
            endpoints.set_clock(index, false);
            if let Some(endpoint) = endpoints.socket_endpoint(index) {
                endpoint.own.waiting_for_reply.store(0, core::sync::atomic::Ordering::Relaxed);
            }
        }
        self.retire_group();
        true
    }

    // Final container teardown differs from exec and supervised relaunch.
    // Keep cancelled RPCs quarantined until the service is fenced. Clear
    // contexts in place to avoid a full thread group on the monitor stack.
    pub(crate) fn discard_process(&mut self) {
        self.retire_group();
        for context in &mut self.contexts { *context = ScheduledThread::empty(); }
        self.admitted.fill(false);
        self.active = 0;
        self.next_id = 2;
        self.parent = None;
        self.running_subprocess = None;
        self.pending_inheritance = None;
        self.children = child_processes::ChildTable::new();
        self.child_notice = None;
        self.futexes = futex_queue::FutexQueue::new();
    }

    pub(crate) fn prepare_process(&mut self, endpoint: usize, capacity: usize,
        endpoints: &'static super::guest_memory::RpcEndpointTable, awaits_fork: bool) {
        self.contexts[0].syscall = super::forwarded_linux_syscalls::SyscallState::with_rpc_endpoints(endpoint, endpoints);
        self.contexts[0].id = if awaits_fork { ThreadId::VACANT } else { ThreadId(1) };
        self.admitted[..capacity].fill(true);
    }

    pub(crate) fn retire_group(&mut self) {
        self.retire_from(0);
    }

    // A cancelled call keeps its pooled endpoint until the service acknowledges it.
    fn retire_from(&mut self, first: usize) {
        for (t, lease) in self.contexts[first..].iter_mut().zip(&mut self.leases[first..]) {
            if let Some(lease) = lease.take() {
                if !t.syscall.drain_on_exit() {
                    // The pool now owns the outstanding reply. A later fork
                    // reuses this thread slot before the endpoint can be leased.
                    lease.defer();
                    *t = ScheduledThread::empty();
                }
            }
            t.id = ThreadId::VACANT;
        }
    }
    // Charge only the thread incarnation that entered the guest. A sibling
    // may have retired the slot while this vCPU was returning to the monitor.
    pub(crate) fn charge_guest(&mut self, thread_index: usize, tid: ThreadId, ticks: u64) -> Option<u64> {
        let t = self.contexts.get_mut(thread_index)?;
        if tid == ThreadId::VACANT || t.id != tid { return None; }
        t.guest_ticks = t.guest_ticks.saturating_add(ticks);
        Some(t.guest_ticks)
    }

    pub(crate) fn select_live(&mut self, thread_index: usize, tid: ThreadId) -> bool {
        if tid == ThreadId::VACANT || self.contexts.get(thread_index).map(|s| s.id) != Some(tid) {
            return false;
        }
        self.active = thread_index;
        true
    }
    #[cfg(test)]
    pub fn prepare(
        &mut self,
        thread_index: usize,
        generation: &mut u32,
        ram: &GuestRam,
        regs: &mut GuestRegisters,
    ) -> Option<bool> {
        self.prepare_for_entry(thread_index, generation, ram, regs, || Some(()))
    }

    pub(crate) fn prepare_for_entry(
        &mut self,
        thread_index: usize,
        generation: &mut u32,
        ram: &GuestRam,
        regs: &mut GuestRegisters,
        select: impl Fn() -> Option<()>,
    ) -> Option<bool> {
        self.active = thread_index;
        if let Some(PendingFork { endpoint, pid, wait_for_exec }) = self.pending_inheritance {
            // Freeze both sides of fork until the socket service takes its
            // snapshot. Either process could immediately close fds or fork again.
            let rpc_endpoint = ram.rpc_endpoints().socket_endpoint(endpoint)?;
            let acquire = core::sync::atomic::Ordering::Acquire;
            if rpc_endpoint.peer.inherited_pid.load(acquire) < pid { return Some(false); }
            // The worker sets the exec bit on replacement and clears the PID
            // on exit. A reused slot also releases the previous parent.
            if wait_for_exec && rpc_endpoint.socket_control().fork_generation.load(acquire) == pid {
                return Some(false);
            }
            self.pending_inheritance = None;
        }
        let t = &mut self.contexts[thread_index];
        if t.id == ThreadId::VACANT {
            return Some(false);
        }
        let restoring = ThreadId(*generation) != t.id;
        if restoring {
            select()?;
            t.state.restore()?;
            *regs = t.regs.clone();
            *generation = t.id.0;
        }
        if let Some(dst) = t.term_wait {
            let Some(sender) = t.pending_term.take() else { return Some(false); };
            t.term_wait = None;
            regs.gpr[0] = SIGTERM;
            if dst != 0 {
                let info = sender.record(SIGTERM);
                if !ram.user_range(dst, info.len(), true) || !ram.write(dst, &info) { regs.gpr[0] = EFAULT; }
            }
        }
        if let Some(wait) = t.wait {
            let Some(result) = wait.expired(millis)? else { return Some(false) };
            t.wait = None;
            regs.gpr[0] = result as u64;
        }
        if let Some((pid, dst, info)) = t.wait_child {
            let result = reap(&mut self.children, ram, pid, dst, info);
            if result == 0 { return Some(false); }
            regs.gpr[0] = if info && result > 0 { 0 } else { result as u64 };
            t.wait_child = None;
        }
        let poll_mask = t.temporary_mask();
        if t.pending_signal.as_ref().is_some_and(|signal|
            poll_mask.is_some_and(|mask| mask & (1 << (signal.number - 1)) == 0)) {
            t.syscall.interrupt_wait();
        }
        if !t.syscall.ready(ram, &mut regs.gpr[0]) { return Some(false); }
        // From here on signal delivery, script retry and EPT invalidation
        // all require this vCPU's current VMCS, even on an ordinary return.
        if !restoring { select()?; }
        // A worker with a validated script reply re-enters the same SYSCALL.
        // Defer signals until the retry consumes its saved pathname and header.
        if t.syscall.script_retry().is_some() { return Some(true); }
        // Deliver only to a runnable user context. No restart of a blocked
        // syscall or nested signal frame is needed for this notification.
        if self.child_notice.is_some() && t.pending_signal.is_none() && t.signal_return.is_none()
            && poll_mask.unwrap_or_else(|| read64(ram, ram.signal_mask_address(thread_index))) & (1 << (SIGCHLD - 1)) == 0
            && UserState::can_deliver_signal()? {
            t.pending_signal = SignalDisposition::read(ram, SIGCHLD)?.delivery(ram, true, self.child_notice.take());
        }
        if let Some(mask) = t.suspend_mask {
            let Some(signal) = &t.pending_signal else { return Some(false) };
            if mask & (1 << (signal.number - 1)) != 0 || !UserState::can_deliver_signal()? {
                return Some(false);
            }
            regs.gpr[0] = (-4i64) as u64; // EINTR after sigreturn
            t.suspend_mask = None;
        }
        if let Some(signal) = &t.pending_signal {
            let bit = 1u64 << (signal.number - 1);
            let mask_addr = ram.signal_mask_address(thread_index);
            let old_mask = read64(ram, mask_addr);
            let delivery_mask = if regs.gpr[0] as i64 == -4 { poll_mask.unwrap_or(old_mask) } else { old_mask };
            if t.signal_return.is_some() || delivery_mask & bit != 0 || !UserState::can_deliver_signal()? { return Some(true); }
            let state = vmx::user_state()?;
            // Keep siginfo above the return address and below the interrupted
            // red zone. The 128-byte record preserves SysV stack alignment.
            // sigreturn restores only the monitor's private saved context.
            let frame = 8 + if signal.info.is_some() { SIGINFO_BYTES } else { 0 };
            let stack = t.signal_stack.frame(state.rsp, signal.alternate, frame as u64);
            let Some(stack) = stack.filter(|sp| ram.user_range(*sp as usize, frame, true)
                && ram.executable_address(signal.handler) && ram.executable_address(signal.restorer)) else {
                t.id = ThreadId::VACANT;
                self.leases[thread_index] = None;
                return Some(false);
            };
            ram.write(stack as usize, &signal.restorer.to_le_bytes()).then_some(())?;
            ram.write(mask_addr, &(delivery_mask | bit | signal.mask).to_le_bytes()).then_some(())?;
            t.signal_return = Some(SignalReturn { registers: regs.clone(), state, mask: old_mask });
            if let Some(info) = signal.info {
                let info = info.record(signal.number);
                ram.write(stack as usize + 8, &info).then_some(())?;
                regs.gpr[4] = stack + 8;
                regs.gpr[3] = 0; // no editable ucontext
            }
            regs.gpr[5] = signal.number;
            state.enter_signal(signal.handler, stack)?;
            t.pending_signal = None;
        }
        Some(true)
    }
    // The thread group lock keeps this slot bound to the same request
    // until the scheduler finishes waking it. A doorbell is only a hint.
    pub(crate) fn has_socket_reply(&self, thread_index: usize) -> bool {
        let Some(thread) = self.contexts.get(thread_index).filter(|t| t.id != ThreadId::VACANT) else { return false; };
        let call = &thread.syscall;
        call.waiting_endpoint_index()
            .and_then(|endpoint| call.rpc_endpoints().socket_endpoint(endpoint))
            .is_some_and(|mail| mail.unread())
    }

    // A helper that cannot yet complete its wait needs no VMCS load. This
    // is only a scheduling hint. prepare() still validates the incarnation
    // and consumes the wake or timeout after selection.
    pub(crate) fn helper_blocked(&self, thread_index: usize) -> bool {
        let t = &self.contexts[thread_index];
        (t.term_wait.is_some() && t.pending_term.is_none()) || self.futex_waiting(thread_index)
            // Signal delivery can interrupt a pending read or poll.
            || (t.pending_signal.is_none() && t.pending_term.is_none() && t.syscall.waiting_for_service())
    }

    pub(crate) fn pending_futex_timeout(&self, thread_index: usize) -> bool {
        matches!(self.contexts[thread_index].wait, Some(ThreadWait::Futex { deadline: Some(_), .. }))
    }

    pub(crate) fn wait_deadline(&self, thread_index: usize) -> Option<(u64, u64)> {
        self.contexts[thread_index].wait?.deadline()
    }

    pub(crate) fn futex_waiting(&self, thread_index: usize) -> bool {
        self.contexts[thread_index].wait.is_some_and(|w| w.expired(millis).flatten().is_none())
    }

    pub(crate) fn forward_syscall(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<bool> {
        let thread_index = self.active;
        let threads = u32::try_from(self.live_threads().count()).ok()?;
        self.contexts[thread_index].syscall.call_for_thread(ram, &mut regs.gpr, threads)
    }
    pub(crate) fn syscall(&mut self) -> &mut super::forwarded_linux_syscalls::SyscallState {
        &mut self.contexts[self.active].syscall
    }
    #[cfg(test)]
    fn wait_on_futex(&mut self, addr: usize, bits: u32, deadline: Option<(u64, u64)>) {
        let request = super::guest_kernel_local_syscalls::FutexRequest::Wait { bits, deadline };
        assert_eq!(self.futexes.apply(self.active, addr, request, &mut self.contexts, |t| &mut t.wait), Some(0));
    }

    pub(crate) fn last_futex_wake(&self) -> impl Iterator<Item = usize> + '_ { self.futexes.last_wake() }

    fn wake(&mut self, addr: usize, max: u32, bits: u32) -> u64 {
        self.futexes.wake(addr, max, bits, &mut self.contexts, |thread_index| &mut thread_index.wait)
    }
    // None means the ordinary Linux dispatcher owns this syscall.
    pub(crate) fn call(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<u64> {
        use super::forwarded_linux_syscalls::{SCHED_GETPARAM, SCHED_GETSCHEDULER};
        let g = &regs.gpr;
        let (nr, [a, b, c, d, e, f]) = match super::forwarded_linux_syscalls::task_call(ram, g) {
            Ok(args) => args,
            Err(errno) => return Some((-i64::from(errno)) as u64),
        };
        Some(match nr {
            // pthread_getschedparam sees SCHED_OTHER with priority zero.
            SCHED_GETPARAM | SCHED_GETSCHEDULER => {
                if !self.known_tid(a as i32) { return Some((-3i64) as u64); }
                if nr == SCHED_GETPARAM && !ram.copy_out(b as usize, &0i32.to_ne_bytes()) { return Some(EFAULT); }
                0
            }
            // Disposition reads and updates share the group lock. No translation changes.
            super::guest_kernel_local_syscalls::RT_SIGACTION => super::guest_kernel_local_syscalls::signal_action(a, b, c, d, |offset| {
                super::guest_kernel_local_syscalls::exchange_action(b as usize, c as usize, offset,
                    |src, dst| ram.copy_in(src, dst).is_ok(), |dst, src| ram.copy_out(dst, src),
                    |address, old| ram.read(address, old), |address, new| ram.write(address, new)).is_some()
            }) as u64,
            130 => { // rt_sigsuspend
                if b != 8 { return Some(EINVAL); }
                let mut mask = [0; 8];
                if ram.copy_in(a as usize, &mut mask).is_err() { return Some(EFAULT); }
                let thread = &mut self.contexts[self.active];
                // Nested handler frames are unsupported. Never strand a handler.
                if thread.signal_return.is_some() { return Some((-4i64) as u64); }
                thread.suspend_mask = Some(u64::from_ne_bytes(mask));
                0
            }
            // Support indefinite SIGTERM waits in any process.
            128 => {
                if d != 8 { return Some(EINVAL); }
                if !ram.user_range(a as usize, 8, false)
                    || b != 0 && !ram.user_range(b as usize, SIGINFO_BYTES, true) { return Some(EFAULT); }
                if c != 0 || read64(ram, a as usize) & TERM_MASK == 0 { return Some((-95i64) as u64); }
                self.contexts[self.active].term_wait = Some(b as usize);
                0
            }
            234 if c == SIGTERM => {
                let pid = read64(ram, ram.process_ids_address(self.active)) as u32;
                let Some(thread_index) = self.contexts.iter().position(|t| b != 0 && u64::from(t.id.0) == b && a == u64::from(pid))
                    else { return Some((-3i64) as u64); };
                if self.contexts[thread_index].term_wait.is_none() && self.contexts[thread_index].temporary_mask().unwrap_or_else(|| read64(ram, ram.signal_mask_address(thread_index))) & TERM_MASK == 0 {
                    return Some((-95i64) as u64);
                }
                self.contexts[thread_index].pending_term.get_or_insert(SignalInfo::Thread(pid));
                0
            }
            // tgkill targets a live thread in this process. The endpoint
            // location and number of vCPUs do not identify the thread group.
            234 if c == SIGUSR1 => {
                let pid = read64(ram, ram.process_ids_address(self.active)) as u32;
                if a != u64::from(pid) || b == 0 { return Some((-3i64) as u64); }
                let Some(thread_index) = self.contexts.iter().position(|t| u64::from(t.id.0) == b) else { return Some((-3i64) as u64) };
                let action = SignalDisposition::read(ram, SIGUSR1)?;
                if action.signal.handler == 1 { return Some(0); }
                let Some(signal) = action.delivery(ram, false, None) else { return Some((-95i64) as u64) };
                let t = &mut self.contexts[thread_index];
                t.pending_signal = Some(signal);
                if t.temporary_mask().unwrap_or_else(|| read64(ram, ram.signal_mask_address(thread_index))) & USR1_MASK == 0 {
                    t.interrupt_for_signal();
                }
                0
            }
            15 => {
                let Some(saved) = self.contexts[self.active].signal_return.take() else { return Some(EINVAL); };
                saved.state.restore()?;
                ram.write(ram.signal_mask_address(self.active), &saved.mask.to_le_bytes()).then_some(())?;
                *regs = saved.registers;
                regs.gpr[0]
            }
            131 => self.contexts[self.active].signal_stack.configure(ram, a as usize, b as usize),
            // There is no controlling terminal. Without setpgid, the session
            // leader is also the process group leader.
            112 => {
                let pid = read64(ram, ram.process_ids_address(self.active)) as u32 as u64;
                if pid == 0 || pid == read64(ram, super::guest_memory::SESSION_LEADER) { return Some((-1i64) as u64); }
                ram.write(super::guest_memory::SESSION_LEADER, &pid.to_le_bytes()).then_some(())?;
                pid
            }
            61 if c <= 1 && d == 0 && (a as i32 == -1 || a as i32 > 0) => {
                let info = g[0] == 247;
                let result = reap(&mut self.children, ram, a as i32, b as usize, info);
                if result == 0 && c == 0 {
                    self.contexts[self.active].wait_child = Some((a as i32, b as usize, info));
                } else if result == 0 && info && b != 0 &&
                    (!ram.user_range(b as usize, 128, true) || !ram.write(b as usize, &[0; 128])) {
                    return Some(EFAULT);
                }
                if info && result > 0 { 0 } else { result as u64 }
            }
            56 => {
                // Linux pthread clone shares address space and descriptors; TLS and both
                // TID pointers must be in this task's own writable pages.
                // musl also sets the obsolete, ignored CLONE_DETACHED flag.
                if a & !0x00400000 != 0x003d0f00
                    || b == 0
                    || !ram.user_range((b - 1) as usize, 1, true)
                    || !ram.user_range(c as usize, 4, true)
                    || !ram.user_range(d as usize, 4, true)
                    || !ram.user_range(e as usize, 1, true)
                {
                    return Some(EINVAL);
                }
                let Some(i) = self.contexts.iter().zip(self.admitted).position(|(t, admitted)| admitted && t.id == ThreadId::VACANT) else {
                    return Some(EAGAIN);
                };
                let process_id = read64(ram, ram.process_ids_address(self.active)) as u32;
                // Leaders have dedicated endpoints. Only helper threads compete
                // for the workload's bounded set of VMCS/endpoint pairs.
                let leader = self.contexts[0].syscall.endpoint_index();
                let lease = if let Some(pool) = helper_pool(ram, leader).filter(|_| i != 0) {
                    pool.reclaim(|endpoint_index| ram.rpc_endpoints().socket_endpoint(endpoint_index).is_some_and(|mail|
                        mail.try_receive(&mut []) != super::guest_memory_layout::ReceiveResult::Empty));
                    let Some(lease) = pool.acquire() else { return Some(EAGAIN); };
                    Some(lease)
                } else { None };
                let id = if lease.is_some() || leader >= super::guest_memory_layout::fork_vm_endpoint_index(0) {
                    allocate_process_id()?
                } else { self.next_id.max(process_id.checked_add(1)?) };
                self.next_id = id.checked_add(1)?;
                let mut state = vmx::user_state()?;
                state.rsp = b;
                state.fs = e;
                let mut fork_regs = regs.clone();
                fork_regs.gpr[0] = 0;
                ram.write(ram.guest_kernel_context(i), &u64::from(id).to_le_bytes()).then_some(())?;
                ram.write(ram.clear_tid_address(i), &d.to_le_bytes()).then_some(())?;
                let mut ids = [0; 8];
                ram.read(ram.process_ids_address(self.active), &mut ids).then_some(())?;
                ram.write(ram.process_ids_address(i), &ids).then_some(())?;
                let mask = read64(ram, ram.signal_mask_address(self.active));
                ram.write(ram.signal_mask_address(i), &mask.to_ne_bytes()).then_some(())?;
                self.contexts[i] = ScheduledThread {
                    guest_ticks: 0,
                    suspend_mask: None, term_wait: None, pending_term: None, pending_signal: None, signal_return: None,
                    signal_stack: SignalStack::DISABLED,
                    id: ThreadId(id),
                    wait: None, wait_child: None,
                    regs: fork_regs,
                    state,
                    syscall: self.contexts[self.active].syscall.for_fork(
                        if let Some(lease) = &lease { lease.index() } else if super::guest_memory_layout::EXEC_THREADS > 2 && self.contexts[0].syscall.endpoint_index() == 2 {
                            super::guest_memory_layout::exec_thread_endpoint_index(i)
                        } else if super::guest_memory_layout::CORE_THREADS > 1 && self.contexts[0].syscall.endpoint_index() == super::guest_memory_layout::BASE_THREAD_CAPACITY - 1 {
                            super::guest_memory_layout::core_thread_endpoint_index(i)
                        } else if self.contexts[0].syscall.endpoint_index() == 0 && core::ptr::eq(
                            self.contexts[0].syscall.rpc_endpoints(), &super::guest_memory::APPLICATION_ENDPOINTS) {
                            super::guest_memory_layout::application_thread_endpoint_index(i)
                        } else { i }),
                };
                self.leases[i] = lease;
                self.contexts[i].syscall.publish_file_table()?;
                ram.write(c as usize, &id.to_ne_bytes());
                u64::from(id)
            }
            230 => {
                let time = || super::forwarded_linux_syscalls::read_time_pair(ram, c as usize);
                match super::guest_kernel_local_syscalls::sleep_deadline(a, b, time, millis)? {
                    Err(errno) => return Some(errno as u64),
                    Ok(None) => return Some(0),
                    Ok(Some(end)) => {
                        self.contexts[self.active].wait = Some(ThreadWait::Sleep { clock: a, end });
                    }
                }
                0
            }
            202 => {
                let key = futex_queue::bucket(a as usize);
                let hint = super::guest_kernel_local_syscalls::FUTEX_HINTS + usize::from(key);
                // Group lock serializes writers. A stale one only forces an exit.
                ram.write(hint, &[1]).then_some(())?;
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                let request = super::guest_kernel_local_syscalls::futex_request([a, b, c, d, 0, f],
                    |ptr, len| ram.user_range(ptr, len, false), |ptr, bytes| ram.copy_in(ptr, bytes), millis)?;
                let result = match request {
                    Err(errno) => errno as u64,
                    Ok(op) => self.futexes.apply(self.active, a as usize, op, &mut self.contexts, |t| &mut t.wait)?,
                };
                if !self.futexes.occupied(key) {
                    ram.write(hint, &[0]).then_some(())?;
                }
                result
            }
            60 if self.contexts.iter().filter(|t| t.id != ThreadId::VACANT).count() > 1 => {
                let clear = read64(ram, ram.clear_tid_address(self.active)) as usize;
                if clear != 0 && ram.user_range(clear, 4, true) {
                    ram.write(clear, &0u32.to_ne_bytes());
                    self.wake(clear, 1, u32::MAX);
                }
                // A thread can execute exit only after its outstanding reply is consumed.
                // Before adding asynchronous retirement, invalidate or drain in-flight
                // requests and late replies before assigning this endpoint to a new thread.
                self.contexts[self.active].id = ThreadId::VACANT;
                self.leases[self.active] = None;
                0
            }
            _ => return None,
        })
    }
}
fn reap(children: &mut child_processes::ChildTable<CHILD_CAPACITY>, ram: &GuestRam, pid: i32, dst: usize, info: bool) -> i64 {
    children.collect(pid, |child_pid, status| {
        if dst == 0 { return true; }
        if !info { return ram.copy_out(dst, &status.to_le_bytes()); }
        let record = SignalInfo::ChildExit { pid: child_pid, status }.record(SIGCHLD);
        ram.copy_out(dst, &record)
    })
}
fn read64(ram: &GuestRam, addr: usize) -> u64 {
    let mut v = [0; 8];
    ram.read(addr, &mut v);
    u64::from_ne_bytes(v)
}
fn millis(id: u64) -> Option<u64> {
    let (s, n) = crate::tsc_ticks::clock(id)?;
    Some(s.saturating_mul(1000) + n / 1_000_000)
}

#[cfg(test)]
mod thread_group_tests;
