#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Linux threads and processes in worker VMs: thread table, futexes, clone/vfork/wait, signals, and helper-thread pools.
#[cfg(test)]
use crate::guest_memory_layout::ProcessGrants;
use super::{
    guest_memory::GuestRam,
    vmx::{self, GuestRegisters, UserState},
};

use super::shim_local_syscalls::futex_queue;
#[path = "helper_thread_pool.rs"]
mod helper_thread_pool;
#[path = "child_processes.rs"]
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
#[path = "signal_delivery.rs"]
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
use super::shim_local_syscalls::{sender_info, SIGINFO_BYTES, SI_USER, SI_TKILL};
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

fn helper_pool(ram: &GuestRam, leader: usize) -> Option<&'static helper_thread_pool::ThreadPool> {
    use super::guest_memory_layout;
    if guest_memory_layout::LAUNCH.has_fork_pool() {
        if guest_memory_layout::APPLICATION_CHILDREN != 0 && leader >= guest_memory_layout::fork_vm_endpoint_index(0)
            && core::ptr::eq(ram.rpc_endpoints(), &super::guest_memory::APPLICATION_ENDPOINTS) {
            return Some(&APPLICATION_HELPERS);
        }
        if core::ptr::eq(ram.rpc_endpoints(), &super::guest_memory::PEER_ENDPOINTS) { return Some(&HELPERS); }
        let process_index = super::guest_memory::PROCESS_ENDPOINT_TABLES.iter().position(|&b| core::ptr::eq(b, ram.rpc_endpoints()))?;
        return (guest_memory_layout::PROCESS_LAYOUTS[process_index].fork_vms != 0).then_some(&PROCESS_POOLS[process_index]);
    }
    (guest_memory_layout::FORK_VM_COUNT != 0 && (leader == 2 || leader == guest_memory_layout::core_thread_endpoint_index(0)
        || leader >= guest_memory_layout::fork_vm_endpoint_index(0))).then_some(&HELPERS)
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
    pending_term: Option<u32>, // Sending process ID for SI_TKILL.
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
    context: [u8; core::mem::size_of::<super::shim_local_syscalls::ThreadContext>()],
    actions: [u8; core::mem::size_of::<super::shim_local_syscalls::SignalDispositions>()],
    session_leader: u64,
    pid: u32,
}

pub(super) fn allocate_process_id() -> Option<u32> {
    static NEXT: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(1 << 24);
    NEXT.fetch_update(core::sync::atomic::Ordering::Relaxed, core::sync::atomic::Ordering::Relaxed,
        |pid| (pid < 0x3fff_ffff).then_some(pid + 1)).ok()
}

#[derive(Clone, Copy)]
pub enum ForkTarget { Fork, Vfork, ForkVm(usize) }
impl ForkTarget {
    fn wait_index(self) -> usize { match self { Self::ForkVm(index) => 1 + index, _ => 0 } }
}

#[derive(Clone, Copy)]
struct PendingFork {
    endpoint: usize,
    pid: u32,
    wait_for_exec: bool,
}

pub struct ThreadGroup {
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
    pub const fn new() -> Self {
        Self::with_endpoint(0, super::guest_memory_layout::APPLICATION_THREADS)
    }
    pub const fn with_endpoint(endpoint: usize, thread_limit: usize) -> Self {
        Self::with_rpc_endpoints(endpoint, thread_limit, &super::guest_memory::APPLICATION_ENDPOINTS)
    }
    pub const fn with_rpc_endpoints(endpoint: usize, thread_limit: usize, endpoints: &'static super::guest_memory::RpcEndpointTable) -> Self {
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
    pub const fn child_group(endpoint: usize) -> Self {
        let mut group = Self::with_endpoint(endpoint, 1);
        group.contexts[0].id = ThreadId::VACANT;
        group
    }

    pub fn can_track_child(&self) -> bool {
        self.children.has_capacity()
    }

    /// Called after advancing the parent's syscall RIP, with its peers stopped
    /// and the destination group locked. Only publish the child after copying.
    pub fn fork_into(&mut self, source: &GuestRam, fork_group: &mut Self, dest: &GuestRam,
                     regs: &GuestRegisters, child_tid: Option<usize>, target: ForkTarget) -> Option<u64> {
        // The translation rendezvous has stopped all parent vCPUs. The child
        // inherits the calling thread alone, even when another thread owns slot 0.
        if self.contexts[self.active].id == ThreadId::VACANT || fork_group.live_mask() != 0 { return Some(EAGAIN); }
        if child_tid.is_some_and(|addr| !source.user_range(addr, 4, true)) { return Some(EFAULT); }
        let parent_pid = read64(source, source.process_ids_address(self.active)) as u32;
        if parent_pid == 0 { return None; }
        let pid = match target {
            ForkTarget::ForkVm(_) => {
                allocate_process_id()?
            }
            _ => self.next_id.max(parent_pid.checked_add(1)?),
        };
        let next = pid.checked_add(1).filter(|&n| n <= i32::MAX as u32)?;
        let parent_table = self.contexts[self.active].syscall.file_table();
        let rpc_endpoint = source.rpc_endpoints().socket_endpoint(parent_table)?;
        let state = vmx::user_state()?;
        source.copy_process_image(dest)?;
        let context = dest.shim_context(0);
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
            _ => fork_group.contexts[0].syscall.endpoint_index(),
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
                page.fork_parent_table.store(parent_table as u8, core::sync::atomic::Ordering::Relaxed);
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
        if !matches!(target, ForkTarget::ForkVm(_)) { self.next_id = next; }
        Some(u64::from(pid))
    }

    pub fn wait_for_fork_vm_exec(&mut self) -> Option<()> {
        self.pending_inheritance.as_mut()?.wait_for_exec = true;
        Some(())
    }

    /// The calling thread lends its address space and vCPU to the child
    /// until exit or exec. Only the shim's process-owned signal state is saved.
    pub fn vfork(&mut self, ram: &GuestRam, regs: &mut GuestRegisters, stack: u64) -> Option<u64> {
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
            context: [0; size_of::<super::shim_local_syscalls::ThreadContext>()],
            actions: [0; size_of::<super::shim_local_syscalls::SignalDispositions>()],
            session_leader: read64(ram, super::guest_memory::SESSION_LEADER), pid };
        ram.read(ram.shim_context(0), &mut parent.context).then_some(())?;
        ram.read(super::guest_memory::SIGNAL_ACTIONS, &mut parent.actions).then_some(())?;
        let Some(wait_index) = self.children.start_available(ProcessId(pid as i32)) else { return Some(EAGAIN); };
        self.running_subprocess = Some(wait_index);
        let parent_pid = read64(ram, ram.process_ids_address(0)) as u32;
        for (addr, value) in [(ram.shim_context(0), u64::from(pid)),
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

    pub fn vfork_active(&self) -> bool { self.parent.is_some() }
    pub fn begin_exec(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<()> {
        let pid = self.restore_parent(ram, regs)?;
        let rpc_endpoint = self.contexts[0].syscall.rpc_endpoints().socket_endpoint(self.contexts[0].syscall.endpoint_index())?;
        rpc_endpoint.socket_control().vfork_generation.store(pid | super::guest_memory_layout::EXEC_GENERATION,
            core::sync::atomic::Ordering::Release);
        Some(())
    }
    pub fn finish_exec(&mut self, status: u8) -> Option<()> {
        let rpc_endpoint = self.contexts[0].syscall.rpc_endpoints().socket_endpoint(self.contexts[0].syscall.endpoint_index())?;
        rpc_endpoint.socket_control().vfork_generation.store(0, core::sync::atomic::Ordering::Release);
        self.children.exited(self.running_subprocess.take()?, status)
    }
    pub fn exit_vfork(&mut self, ram: &GuestRam, regs: &mut GuestRegisters, status: u8) -> Option<bool> {
        if self.parent.is_none() { return Some(false); }
        self.restore_parent(ram, regs)?;
        self.finish_exec(status)?;
        Some(true)
    }
    fn restore_parent(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<u32> {
        let parent = self.parent.take()?;
        let endpoint = self.contexts[0].syscall.endpoint_index();
        self.contexts[0].syscall.select_file_table(endpoint)?;
        ram.write(ram.shim_context(0), &parent.context).then_some(())?;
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
    pub fn signal_target(&self, pid: i32, probe: bool) -> Result<Option<usize>, i64> {
        if !self.children.contains(ProcessId(pid)) { return Err(-3); }
        if probe { return Ok(None); }
        (0..super::guest_memory_layout::FORK_VM_COUNT)
            .find(|&index| self.fork_vm_pid_at(index) == Some(ProcessId(pid)))
            .map(Some).ok_or(-3)
    }

    // A supervisor worker can address a sibling only while the same
    // parent still has both live children. Reaping or reusing either slot
    // invalidates the old PID pair, including for signal-zero probes.
    pub fn sibling_target(&self, caller: usize, generation: u32, pid: i32) -> Result<usize, i64> {
        let source = generation & !super::guest_memory_layout::EXEC_GENERATION;
        if source == 0 || source == pid as u32 || self.fork_vm_pid_at(caller) != Some(ProcessId(source as i32)) {
            return Err(-3);
        }
        self.signal_target(pid, false)?.ok_or(-3)
    }

    pub fn fork_vm_pid_at(&self, index: usize) -> Option<ProcessId> {
        self.children.running_pid(ForkTarget::ForkVm(index).wait_index())
    }

    pub fn fork_vm_terminated(&mut self, index: usize, status: ProcessTermination) -> Option<()> {
        let (pid, status) = self.children.terminated(ForkTarget::ForkVm(index).wait_index(), status)?;
        // Coalesce notifications. The exit statuses remain available to wait4.
        self.child_notice.get_or_insert(SignalInfo::ChildExit { pid, status });
        Some(())
    }

    pub fn child_exited(&mut self, status: u8) {
        self.children.exited(0, status);
    }

    pub fn limit_before_start(&mut self, count: usize) -> Option<()> {
        if !(1..=self.admitted.iter().take_while(|&&v| v).count()).contains(&count) || self.live_mask() != 1 { return None; }
        self.admitted[count..].fill(false);
        Some(())
    }
    pub fn admit_thread(&mut self, thread_index: usize) -> Option<()> {
        *self.admitted.get_mut(thread_index)? = true;
        Some(())
    }
    fn known_tid(&self, tid: i32) -> bool {
        tid == 0 || tid > 0 && self.contexts.iter().any(|thread| thread.id == ThreadId(tid as u32))
    }
    /// Linux CPU numbers are local to this workload. Each admitted vCPU may
    /// run on any core in its group's placement mask.
    pub fn get_affinity(&self, ram: &GuestRam, tid: i32, size: usize, dst: usize, cores: usize) -> u64 {
        if !self.known_tid(tid) {
            return (-3i64) as u64; // ESRCH
        }
        let word = size_of::<u64>();
        if size < word || !size.is_multiple_of(word) { return EINVAL; }
        let count = self.admitted.iter().filter(|&&v| v).count().min(cores.count_ones() as usize);
        let mask = u64::MAX.checked_shl(count as u32).map_or(u64::MAX, |bits| !bits);
        if !ram.copy_out(dst, &mask.to_le_bytes()) { return EFAULT; }
        word as u64
    }
    pub fn live_endpoints(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.contexts.iter().enumerate().filter(|(_, t)| t.id != ThreadId::VACANT)
            .map(|(thread_index, t)| (thread_index, t.syscall.endpoint_index()))
    }
    pub fn pooled_helper(&self, thread_index: usize) -> Option<(usize, u32)> {
        let lease = self.leases.get(thread_index)?.as_ref()?;
        let tid = self.contexts[thread_index].id.0;
        (tid != 0).then_some((lease.ordinal(), tid))
    }

    pub fn live_mask(&self) -> usize {
        self.contexts
            .iter()
            .enumerate()
            .fold(0, |mask, (thread_index, t)| mask | (usize::from(t.id != ThreadId::VACANT) << thread_index))
    }
    pub fn relaunch(&mut self) -> Option<u32> {
        if self.live_mask() != 0 { return None; }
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
    pub fn retire_exec_siblings(&mut self) -> bool {
        if self.active != 0 || self.contexts[1..].iter().zip(&self.leases[1..]).any(|(t, lease)|
            lease.is_none() && t.syscall.waiting_endpoint_index().is_some()) {
            return false;
        }
        self.retire_from(1);
        for thread in &mut self.contexts[1..] { *thread = ScheduledThread::empty(); }
        true
    }

    pub fn reset_exec_signal_stack(&mut self) {
        self.child_notice = None;
        let thread = &mut self.contexts[self.active];
        thread.signal_stack = SignalStack::DISABLED;
        thread.pending_signal = None;
        thread.signal_return = None;
        thread.suspend_mask = None;
    }

    // Called under the worker translation stop. Keep a masked request pending
    // until a thread can take it, without overwriting another delivery.
    pub fn request_signal(&mut self, ram: &GuestRam, signal: FatalSignal, sender: u32) -> TermAction {
        let number = signal as u64;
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

    pub fn drain_on_exit(&mut self) -> bool {
        let mut drained = true;
        for thread in self.contexts.iter_mut().filter(|t| t.id != ThreadId::VACANT) {
            drained &= thread.syscall.drain_on_exit();
        }
        drained
    }

    // The caller has stopped sibling vCPUs. Keep endpoint ownership until
    // the service has acknowledged every outstanding request.
    pub fn try_retire_signalled_group(&mut self, endpoints: &super::guest_memory::RpcEndpointTable) -> bool {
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

    pub fn retire_group(&mut self) {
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
    pub fn charge_guest(&mut self, thread_index: usize, tid: ThreadId, ticks: u64) -> Option<u64> {
        let t = self.contexts.get_mut(thread_index)?;
        if tid == ThreadId::VACANT || t.id != tid { return None; }
        t.guest_ticks = t.guest_ticks.saturating_add(ticks);
        Some(t.guest_ticks)
    }

    pub fn select_live(&mut self, thread_index: usize, tid: ThreadId) -> bool {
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

    pub fn prepare_for_entry(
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
            let Some(pid) = t.pending_term.take() else { return Some(false); };
            t.term_wait = None;
            regs.gpr[0] = SIGTERM;
            if dst != 0 {
                let info = sender_info(SIGTERM, SI_TKILL, pid);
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
    pub fn has_socket_reply(&self, thread_index: usize) -> bool {
        let Some(thread) = self.contexts.get(thread_index).filter(|t| t.id != ThreadId::VACANT) else { return false; };
        let call = &thread.syscall;
        call.waiting_endpoint_index()
            .and_then(|endpoint| call.rpc_endpoints().socket_endpoint(endpoint))
            .is_some_and(|mail| mail.unread())
    }

    // A helper that cannot yet complete its wait needs no VMCS load. This
    // is only a scheduling hint. prepare() still validates the incarnation
    // and consumes the wake or timeout after selection.
    pub fn helper_blocked(&self, thread_index: usize) -> bool {
        let t = &self.contexts[thread_index];
        (t.term_wait.is_some() && t.pending_term.is_none()) || self.futex_waiting(thread_index)
            // Signal delivery can interrupt a pending read or poll.
            || (t.pending_signal.is_none() && t.pending_term.is_none() && t.syscall.waiting_for_service())
    }

    pub fn pending_futex_timeout(&self, thread_index: usize) -> bool {
        matches!(self.contexts[thread_index].wait, Some(ThreadWait::Futex { deadline: Some(_), .. }))
    }

    pub fn wait_deadline(&self, thread_index: usize) -> Option<(u64, u64)> {
        self.contexts[thread_index].wait?.deadline()
    }

    pub fn futex_waiting(&self, thread_index: usize) -> bool {
        self.contexts[thread_index].wait.is_some_and(|w| w.expired(millis).flatten().is_none())
    }

    pub fn forward_syscall(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<bool> {
        let thread_index = self.active;
        let threads = self.live_mask().count_ones();
        self.contexts[thread_index].syscall.call_for_thread(ram, &mut regs.gpr, threads)
    }
    pub fn syscall(&mut self) -> &mut super::forwarded_linux_syscalls::SyscallState {
        &mut self.contexts[self.active].syscall
    }
    #[cfg(test)]
    fn wait_on_futex(&mut self, addr: usize, bits: u32, deadline: Option<(u64, u64)>) {
        let request = super::shim_local_syscalls::FutexRequest::Wait { bits, deadline };
        assert_eq!(self.futexes.apply(self.active, addr, request, &mut self.contexts, |t| &mut t.wait), Some(0));
    }

    pub fn last_futex_wake(&self) -> usize { self.futexes.last_wake() }

    fn wake(&mut self, addr: usize, max: u32, bits: u32) -> u64 {
        self.futexes.wake(addr, max, bits, &mut self.contexts, |thread_index| &mut thread_index.wait)
    }
    // None means the ordinary Linux dispatcher owns this syscall.
    pub fn call(&mut self, ram: &GuestRam, regs: &mut GuestRegisters) -> Option<u64> {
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
            super::shim_local_syscalls::RT_SIGACTION => super::shim_local_syscalls::signal_action(a, b, c, d, |offset| {
                super::shim_local_syscalls::exchange_action(b as usize, c as usize, offset,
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
            // The database peer waits indefinitely for its own shutdown signal.
            128 if core::ptr::eq(ram.rpc_endpoints(), &super::guest_memory::PEER_ENDPOINTS) => {
                if d != 8 { return Some(EINVAL); }
                if !ram.user_range(a as usize, 8, false)
                    || b != 0 && !ram.user_range(b as usize, SIGINFO_BYTES, true) { return Some(EFAULT); }
                if c != 0 || read64(ram, a as usize) & TERM_MASK == 0 { return Some((-95i64) as u64); }
                self.contexts[self.active].term_wait = Some(b as usize);
                0
            }
            234 if c == SIGTERM && core::ptr::eq(ram.rpc_endpoints(), &super::guest_memory::PEER_ENDPOINTS) => {
                let pid = read64(ram, ram.process_ids_address(self.active)) as u32;
                let Some(thread_index) = self.contexts.iter().position(|t| b != 0 && u64::from(t.id.0) == b && a == u64::from(pid))
                    else { return Some((-3i64) as u64); };
                if self.contexts[thread_index].term_wait.is_none() && self.contexts[thread_index].temporary_mask().unwrap_or_else(|| read64(ram, ram.signal_mask_address(thread_index))) & TERM_MASK == 0 {
                    return Some((-95i64) as u64);
                }
                self.contexts[thread_index].pending_term = Some(pid);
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
                ram.write(ram.shim_context(i), &u64::from(id).to_le_bytes()).then_some(())?;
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
                match super::shim_local_syscalls::sleep_deadline(a, b, time, millis)? {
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
                let hint = super::shim_local_syscalls::FUTEX_HINTS + usize::from(key);
                // Group lock serializes writers. A stale one only forces an exit.
                ram.write(hint, &[1]).then_some(())?;
                core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
                let request = super::shim_local_syscalls::futex_request([a, b, c, d, 0, f],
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

#[test]
fn usr1_requires_a_live_thread_in_the_callers_group_and_a_valid_disposition() {
    if super::guest_memory_layout::CORE_THREADS < 2 { return; }
    static RAM: GuestRam = GuestRam::new();
    let mut group = ThreadGroup::with_endpoint(super::guest_memory_layout::core_thread_endpoint_index(0), 2);
    assert!(RAM.write(RAM.process_ids_address(0), &5u64.to_le_bytes()));
    group.contexts[1].id = ThreadId(99);
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 234;
    regs.gpr[5] = 6;
    regs.gpr[4] = 99;
    regs.gpr[3] = SIGUSR1;
    assert_eq!(group.call(&RAM, &mut regs), Some((-3i64) as u64));
    regs.gpr[5] = 5;
    regs.gpr[4] = 100;
    assert_eq!(group.call(&RAM, &mut regs), Some((-3i64) as u64));
    regs.gpr[4] = 99;
    assert_eq!(group.call(&RAM, &mut regs), Some((-95i64) as u64));
    assert!(RAM.write(super::guest_memory::SIGNAL_ACTIONS + 9*32, &1u64.to_le_bytes()));
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(group.contexts[1].pending_signal.is_none());
    regs.gpr[0] = 15;
    assert_eq!(group.call(&RAM, &mut regs), Some(EINVAL));
}

#[test]
fn blocking_wait_resumes_only_when_a_matching_child_is_reapable() {
    static RAM: GuestRam = GuestRam::new();
    let mut threads = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    let mut generation = 1;
    threads.children.start(0, ProcessId(2)).unwrap();
    regs.gpr[0] = 61;
    regs.gpr[5] = 2;
    assert_eq!(threads.call(&RAM, &mut regs), Some(0));
    assert_eq!(threads.prepare_for_entry(0, &mut generation, &RAM, &mut regs,
        || panic!("blocked child wait selected a VMCS")), Some(false));
    threads.child_exited(7);
    let selections = core::cell::Cell::new(0);
    assert_eq!(threads.prepare_for_entry(0, &mut generation, &RAM, &mut regs, || {
        selections.set(selections.get() + 1);
        Some(())
    }), Some(true));
    assert_eq!(selections.get(), 1);
    assert_eq!(regs.gpr[0], 2);
    regs.gpr[0] = 61;
    assert_eq!(threads.call(&RAM, &mut regs), Some((-10i64) as u64));
}

#[test]
fn fork_vm_vfork_waits_for_inheritance_then_exec_or_exit() {
    use core::sync::atomic::Ordering::Release;
    static RPC_ENDPOINTS: super::guest_memory::RpcEndpointTable = super::guest_memory::RpcEndpointTable::new();
    static RAM: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    let rpc_endpoint = RPC_ENDPOINTS.socket_endpoint(0).unwrap();
    let mut regs = GuestRegisters::new();
    let mut generation = 1;
    let pid = 42;
    for released in [pid | super::guest_memory_layout::EXEC_GENERATION, 0, pid + 1] {
        let mut parent = ThreadGroup::with_rpc_endpoints(0, 2, &RPC_ENDPOINTS);
        parent.contexts[1].id = ThreadId(2);
        let mut helper = 2;
        parent.pending_inheritance = Some(PendingFork { endpoint: 0, pid, wait_for_exec: false });
        parent.wait_for_fork_vm_exec().unwrap();
        rpc_endpoint.peer.inherited_pid.store(0, Release);
        rpc_endpoint.socket_control().fork_generation.store(pid, Release);
        assert_eq!(parent.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
        rpc_endpoint.peer.inherited_pid.store(pid, Release);
        assert_eq!(parent.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
        // A sibling cannot race the child's exec or reuse its descriptors.
        assert_eq!(parent.prepare(1, &mut helper, &RAM, &mut regs), Some(false));
        rpc_endpoint.socket_control().fork_generation.store(released, Release);
        assert_eq!(parent.prepare(1, &mut helper, &RAM, &mut regs), Some(true));
        assert_eq!(parent.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    }
}

#[test]
fn vfork_child_shares_bytes_but_exit_restores_parent_state() {
    static RAM: GuestRam = GuestRam::new();
    let mut fork_vm = ThreadGroup::with_endpoint(3, 1);
    let mut regs = GuestRegisters::new();
    regs.gpr[4] = 123;
    RAM.write(RAM.process_ids_address(0), &2u64.to_le_bytes());
    assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(0));
    let process_ids = read64(&RAM, RAM.process_ids_address(0));
    assert_eq!(process_ids >> 32, 2);
    assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(EAGAIN));
    regs.gpr[0] = 112;
    assert_eq!(fork_vm.call(&RAM, &mut regs), Some(process_ids as u32 as u64));
    assert_eq!(fork_vm.call(&RAM, &mut regs), Some((-1i64) as u64));
    regs.gpr[4] = 0;
    RAM.write(super::guest_memory::SIGNAL_ACTIONS, &[9]);
    RAM.write(RAM.clear_tid_address(0), &12u64.to_le_bytes());
    let shared = super::guest_memory::STACK_TOP - 8;
    RAM.write(shared, &7u64.to_le_bytes());
    assert_eq!(fork_vm.exit_vfork(&RAM, &mut regs, 7), Some(true));
    assert_eq!(regs.gpr[4], 123);
    assert_eq!(regs.gpr[0], process_ids as u32 as u64);
    assert_eq!(read64(&RAM, RAM.process_ids_address(0)), 2);
    assert_eq!(read64(&RAM, RAM.clear_tid_address(0)), 0);
    assert_eq!(read64(&RAM, super::guest_memory::SIGNAL_ACTIONS), 0);
    assert_eq!(read64(&RAM, super::guest_memory::SESSION_LEADER), 0);
    assert_eq!(read64(&RAM, shared), 7);
    assert_eq!(fork_vm.children.try_wait(process_ids as i32, |status| status == 7 << 8), process_ids as i32 as i64);
}

#[test]
fn application_vfork_requires_its_other_threads_to_be_waiting() {
    static RAM: GuestRam = GuestRam::new();
    let mut group = ThreadGroup::with_endpoint(0, 2);
    let mut regs = GuestRegisters::new();
    group.contexts[1].id = ThreadId(2);
    assert_eq!(group.vfork(&RAM, &mut regs, 0), Some(EAGAIN));
    group.contexts[1].wait_child = Some((3, 0, false));
    assert_eq!(group.vfork(&RAM, &mut regs, 0), Some(0));
    assert_eq!(group.exit_vfork(&RAM, &mut regs, 0), Some(true));
    assert_eq!(group.contexts[1].wait_child, Some((3, 0, false)));
}

#[test]
fn exec_releases_vfork_parent_before_the_child_exits() {
    static RAM: GuestRam = GuestRam::new();
    let mut fork_vm = ThreadGroup::with_endpoint(1, 1);
    let mut regs = GuestRegisters::new();
    assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(0));
    fork_vm.begin_exec(&RAM, &mut regs).unwrap();
    let pid = regs.gpr[0] as i32;
    assert!(!fork_vm.vfork_active());
    assert_eq!(fork_vm.children.try_wait(pid, |_| unreachable!()), 0);
    fork_vm.finish_exec(7).unwrap();
    assert_eq!(fork_vm.children.try_wait(pid, |status| status == 7 << 8), i64::from(pid));
}

#[test]
fn exited_children_keep_their_status_without_occupying_the_execution_entry() {
    static RAM: GuestRam = GuestRam::new();
    let mut fork_vm = ThreadGroup::with_endpoint(1, 1);
    let mut regs = GuestRegisters::new();
    let mut pids = [0; 2];
    for (i, pid) in pids.iter_mut().enumerate() {
        assert_eq!(fork_vm.vfork(&RAM, &mut regs, 0), Some(0));
        assert_eq!(fork_vm.exit_vfork(&RAM, &mut regs, i as u8), Some(true));
        *pid = regs.gpr[0] as i32;
    }
    assert_ne!(pids[0], pids[1]);
    for (i, &pid) in pids.iter().enumerate().rev() {
        assert_eq!(fork_vm.children.try_wait(pid, |s| s == (i as i32) << 8), i64::from(pid));
    }
}

#[test]
fn faulted_process_waits_for_service_ack_before_reuse() {
    use super::guest_memory_layout::{RpcDirection, RpcEndpoint, ReceiveResult};
    static RAM: GuestRam = GuestRam::new();
    let endpoints = RAM.rpc_endpoints();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 2, endpoints);
    group.contexts[1].id = ThreadId(7);
    group.contexts[1].syscall = group.contexts[0].syscall.for_fork(1);
    let mut regs = [0; 15];
    regs[0] = 3; // close
    assert_eq!(group.contexts[1].syscall.call(&RAM, &mut regs), Some(true));
    let endpoint = endpoints.socket_endpoint(1).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    assert!(matches!(service.receive(&mut [0; 64]), ReceiveResult::Message(_)));
    for _ in 0..2 {
        assert!(!group.try_retire_signalled_group(endpoints));
        assert_eq!(group.live_mask(), 3);
    }
    assert!(service.send(&(-4i64).to_le_bytes()));
    assert!(group.try_retire_signalled_group(endpoints));
    assert_eq!(group.live_mask(), 0);
    assert_eq!(endpoint.try_receive(&mut []), ReceiveResult::Empty);
    for signal in [FatalSignal::Trap, FatalSignal::SegmentationFault, FatalSignal::Arithmetic,
                   FatalSignal::IllegalInstruction, FatalSignal::Interrupt, FatalSignal::Quit, FatalSignal::Terminated] {
        assert_eq!(FatalSignal::from_drain_code(signal as u64).unwrap() as u64, signal as u64);
    }
    assert!(FatalSignal::from_drain_code(0).is_none());
}

#[test]
fn signalled_multithreaded_process_releases_all_contexts() {
    static ENDPOINTS: super::guest_memory::RpcEndpointTable = super::guest_memory::RpcEndpointTable::new();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 2, &ENDPOINTS);
    group.contexts[1].id = ThreadId(2);
    group.next_id = 3;
    assert_eq!(group.live_mask(), 3);
    assert!(group.try_retire_signalled_group(&ENDPOINTS));
    assert_eq!(group.live_mask(), 0);
    assert_eq!(group.relaunch(), Some(3));
    assert!(!group.select_live(1, ThreadId(2)));
}

#[test]
fn guest_clock_follows_thread_incarnation() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    group.contexts[1].id = ThreadId(2);
    assert_eq!(group.charge_guest(0, ThreadId(1), 7), Some(7));
    assert_eq!(group.charge_guest(1, ThreadId(2), 3), Some(3));
    assert_eq!(group.charge_guest(0, ThreadId(1), 5), Some(12));
    group.retire_group();
    group.next_id = 3;
    assert_eq!(group.relaunch(), Some(3));
    assert_eq!(group.charge_guest(0, ThreadId(1), 100), None);
    assert_eq!(group.charge_guest(0, ThreadId(3), 1), Some(1));
}

#[test]
fn stale_syscall_cannot_select_a_recycled_thread() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    group.contexts[1].id = ThreadId(7);
    assert!(group.select_live(0, ThreadId(1)));
    assert!(!group.select_live(1, ThreadId(2)));
    assert_eq!(group.active, 0);
    assert!(group.select_live(1, ThreadId(7)));
    group.retire_group();
    assert!(!group.select_live(1, ThreadId(7)));
}

#[test]
fn supervised_relaunch_uses_a_fresh_tid_and_preserves_cpu_admission() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    assert_eq!(group.relaunch(), None);
    let admitted = group.admitted;
    group.next_id = 9;
    group.retire_group();
    assert_eq!(group.relaunch(), Some(9));
    assert_eq!(group.live_mask(), 1);
    assert_eq!(group.admitted, admitted);
    assert!(group.select_live(0, ThreadId(9)));
    assert!(!group.select_live(0, ThreadId(1)));
    assert_eq!(group.next_id, 10);
}

#[test]
fn leader_exec_retires_sibling_futex_wait_and_preserves_the_leader() {
    let mut group = ThreadGroup::new();
    group.contexts[1].id = ThreadId(7);
    group.contexts[1].wait = Some(ThreadWait::Futex { addr: 4096, bits: 1, deadline: None });
    group.active = 1;
    assert!(!group.retire_exec_siblings());
    assert_eq!(group.live_mask(), 3);
    group.active = 0;
    assert!(group.retire_exec_siblings());
    assert_eq!(group.live_mask(), 1);
    assert!(group.contexts[1].wait.is_none());
}

#[test]
fn signal_action_preserves_overlapping_input_and_rejects_bad_output() {
    use super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_test_bank(&HIGH, super::guest_memory::workload::FILES, &super::guest_memory::PEER_ENDPOINTS);
    ExtendedPageTable::new().init(&RAM, super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 1, &super::guest_memory::PEER_ENDPOINTS);
    let mut call = |input, output| {
        let mut regs = GuestRegisters::new();
        regs.gpr[0] = super::shim_local_syscalls::RT_SIGACTION;
        regs.gpr[5] = 10;
        regs.gpr[4] = input;
        regs.gpr[3] = output;
        regs.gpr[9] = 8;
        group.call(&RAM, &mut regs)
    };
    let addr = STACK_TOP - 1024;
    let ptr = addr as u64;
    let mut result = [0; 32];
    assert!(RAM.write(addr, &[42; 32]));
    assert_eq!(call(ptr, ptr), Some(0));
    assert!(RAM.read(addr, &mut result));
    assert_eq!(result, [0; 32]);
    assert_eq!(call(ptr, u64::MAX), Some(EFAULT));
    assert_eq!(call(0, ptr), Some(0));
    assert!(RAM.read(addr, &mut result));
    assert_eq!(result, [42; 32]);
}

#[test]
fn peer_wait_consumes_only_its_targeted_shutdown_signal() {
    use super::guest_memory::{ExtendedPageTable, LinuxPages, PEER_ENDPOINTS, STACK_TOP};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_test_bank(&HIGH, super::guest_memory::workload::FILES, &PEER_ENDPOINTS);
    ExtendedPageTable::new().init(&RAM, super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let set = STACK_TOP - 512;
    let info = set + 16;
    assert!(RAM.write(set, &TERM_MASK.to_le_bytes()));
    assert!(RAM.write(RAM.process_ids_address(0), &1u64.to_le_bytes()));
    assert!(RAM.write(RAM.signal_mask_address(0), &TERM_MASK.to_le_bytes()));
    for send_first in [false, true] {
        let mut group = ThreadGroup::with_rpc_endpoints(0, 1, &PEER_ENDPOINTS);
        let mut regs = GuestRegisters::new();
        let mut generation = 1;
        let send = |group: &mut ThreadGroup, tid| {
            let mut r = GuestRegisters::new();
            r.gpr[0] = 234;
            r.gpr[5] = 1;
            r.gpr[4] = tid;
            r.gpr[3] = SIGTERM;
            group.call(&RAM, &mut r)
        };
        assert_eq!(send(&mut group, 2), Some((-3i64) as u64));
        if send_first { assert_eq!(send(&mut group, 1), Some(0)); }
        regs.gpr[0] = 128;
        regs.gpr[5] = set as u64;
        regs.gpr[4] = info as u64;
        regs.gpr[9] = 8;
        assert_eq!(group.call(&RAM, &mut regs), Some(0));
        if !send_first {
            assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
            assert_eq!(send(&mut group, 1), Some(0));
        }
        assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
        assert_eq!(regs.gpr[0], SIGTERM);
        let mut bytes = [0; SIGINFO_BYTES];
        assert!(RAM.read(info, &mut bytes));
        assert_eq!(&bytes[0..4], &(SIGTERM as u32).to_le_bytes());
        assert_eq!(&bytes[8..12], &(-6i32).to_le_bytes());
        assert_eq!(&bytes[16..20], &1u32.to_le_bytes());
        assert_eq!(&bytes[20..24], &super::shim_local_syscalls::USER_ID.to_le_bytes());
    }
}

#[test]
fn sleeping_helper_becomes_eligible_on_wake_timeout_or_signal() {
    let mut group = ThreadGroup::with_endpoint(0, 2);
    group.active = 1;
    group.contexts[1].id = ThreadId(2);
    group.wait_on_futex(4096, 1, None);
    assert!(group.helper_blocked(1));
    assert_eq!(group.wake(4096, 1, 2), 0);
    assert!(group.helper_blocked(1));
    assert_eq!(group.wake(4096, 1, 1), 1);
    assert!(!group.helper_blocked(1));
    // Test clock is fixed at 1,000 ms.
    group.wait_on_futex(4096, 1, Some((1, 1001)));
    assert!(group.helper_blocked(1));
    group.wait_on_futex(4096, 1, Some((1, 1000)));
    assert!(!group.helper_blocked(1));
    assert!(group.contexts[1].wait.is_some());
    assert!(group.pending_futex_timeout(1));
    group.wake(4096, 1, 1);
    assert!(!group.pending_futex_timeout(1));
    group.contexts[1].wait = None;
    group.contexts[1].term_wait = Some(0);
    assert!(group.helper_blocked(1));
    group.contexts[1].pending_term = Some(1);
    assert!(!group.helper_blocked(1));
}

#[test]
fn futex_wakes_follow_arrival_order_even_when_a_low_entry_requeues() {
    let mut group = ThreadGroup::new();
    for (thread_index, bits) in [(0, 1), (2, 2), (3, 1), (1, 1)] {
        group.active = thread_index;
        group.wait_on_futex(4096, bits, None);
    }
    assert_eq!(group.wake(4096, 1, 1), 1);
    assert!(!group.futex_waiting(0));
    group.active = 0;
    group.wait_on_futex(4096, 1, None);
    assert_eq!(group.wake(4096, 1, 1), 1);
    assert_eq!(group.last_futex_wake(), 1 << 3);
    assert!(!group.futex_waiting(3));
    assert!(group.futex_waiting(0) && group.futex_waiting(1) && group.futex_waiting(2));
    assert_eq!(group.wake(4096, 2, u32::MAX), 2);
    assert!(group.futex_waiting(0));
    assert!(!group.futex_waiting(1) && !group.futex_waiting(2));
    assert_eq!(group.last_futex_wake(), (1 << 1) | (1 << 2));
    assert_eq!(group.wake(4100, 1, 1), 0);
    assert_eq!(group.last_futex_wake(), 0);
}

#[test]
fn child_notifications_coalesce_while_masked_without_consuming_wait_status() {
    static RAM: GuestRam = GuestRam::new();
    let mut group = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    let mut generation = 1;
    let mask = RAM.signal_mask_address(0);
    assert!(RAM.write(mask, &(1u64 << (SIGCHLD - 1)).to_ne_bytes()));
    for index in 0..2 {
        let wait_index = ForkTarget::ForkVm(index).wait_index();
        group.children.start(wait_index, ProcessId(20 + index as i32)).unwrap();
        group.fork_vm_terminated(index, ProcessTermination::Exit(0)).unwrap();
    }
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    assert!(group.child_notice.is_some());
    assert!(RAM.write(mask, &0u64.to_ne_bytes()));
    // Unmasking cannot redirect a pending exception into the signal handler.
    vmx::ENTRY_PENDING.set(true);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    assert!(group.child_notice.is_some());
    vmx::ENTRY_PENDING.set(false);
    // The default disposition ignores the notification, preserving both exits.
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    assert!(group.child_notice.is_none());
    assert!(group.contexts[0].pending_signal.is_none());
    for pid in [20, 21] {
        assert_eq!(group.children.try_wait(pid, |_| true), i64::from(pid));
    }
}

#[test]
fn every_fork_vm_has_a_wait_entry_even_with_a_small_thread_budget() {
    let mut children = child_processes::ChildTable::<CHILD_CAPACITY>::new();
    children.start(0, ProcessId(1)).unwrap();
    for fork_vm in 0..super::guest_memory_layout::FORK_VM_COUNT {
        children.start(ForkTarget::ForkVm(fork_vm).wait_index(), ProcessId(2 + fork_vm as i32)).unwrap();
    }
}

#[test]
fn fork_vm_banks_lease_the_same_local_entries_independently() {
    use super::{guest_memory_layout, guest_memory};
    let mut held = Vec::new();
    for (i, layout) in guest_memory_layout::PROCESS_LAYOUTS.iter().enumerate() {
        let ram = GuestRam::with_rpc_endpoints(&[], guest_memory::PROCESS_ENDPOINT_TABLES[i]);
        if layout.fork_vms == 0 {
            assert!(helper_pool(&ram, 0).is_none());
            continue;
        }
        let pool = helper_pool(&ram, 0).unwrap();
        for fork_vm in layout.first_fork_vm..layout.first_fork_vm + layout.fork_vms {
            assert_eq!(guest_memory_layout::fork_vm_bank(fork_vm), Some(i));
            let local = guest_memory_layout::local_fork_vm(fork_vm);
            assert_eq!(local, fork_vm - layout.first_fork_vm);
            let endpoint_index = guest_memory_layout::fork_vm_endpoint_index(local);
            assert!(core::ptr::eq(pool, helper_pool(&ram, endpoint_index).unwrap()));
            let handle = layout.endpoint_index + endpoint_index;
            assert_eq!(ram.rpc_endpoints().local_reply_index(handle), Some(endpoint_index));
            assert_eq!(guest_memory::PEER_ENDPOINTS.local_reply_index(handle), None);
            assert_eq!(guest_memory::APPLICATION_ENDPOINTS.local_reply_index(handle), None);
        }
        for index in 1..layout.threads {
            let lease = pool.acquire().unwrap();
            assert_eq!(lease.index(), index);
            held.push(lease);
        }
        assert!(pool.acquire().is_none());
    }
    if guest_memory_layout::APPLICATION_CHILDREN != 0 {
        let ram = GuestRam::with_rpc_endpoints(&[], &guest_memory::APPLICATION_ENDPOINTS);
        assert!(helper_pool(&ram, 0).is_none());
        let pool = helper_pool(&ram, guest_memory_layout::fork_vm_endpoint_index(0)).unwrap();
        for (local, fork_vm) in (0..guest_memory_layout::FORK_VM_COUNT).filter(|&w| guest_memory_layout::is_application_fork_vm(w)).enumerate() {
            assert_eq!(guest_memory_layout::local_fork_vm(fork_vm), local);
            let endpoint_index = guest_memory_layout::fork_vm_endpoint_index(local);
            assert_eq!(guest_memory::APPLICATION_ENDPOINTS.local_reply_index(endpoint_index), Some(endpoint_index));
            assert_eq!(guest_memory::PEER_ENDPOINTS.local_reply_index(endpoint_index), None);
            assert!(endpoint_index >= guest_memory_layout::APPLICATION_HELPER_BASE + guest_memory_layout::APPLICATION_HELPERS);
        }
        for i in 0..guest_memory_layout::APPLICATION_HELPERS {
            let lease = pool.acquire().unwrap();
            assert_eq!(lease.index(), guest_memory_layout::APPLICATION_THREADS + 1 + i);
            held.push(lease);
        }
        assert!(pool.acquire().is_none());
    }
    if guest_memory_layout::PEER_CHILDREN > 0 && guest_memory_layout::THREAD_POOL_LIMIT != 0 {
        let ram = GuestRam::with_rpc_endpoints(&[], &guest_memory::PEER_ENDPOINTS);
        let pool = helper_pool(&ram, 0).unwrap();
        assert_eq!(pool.acquire().unwrap().index(), 1);
    }
}

#[test]
fn task_variants_preserve_arguments_and_copy_child_info_before_reaping() {
    use super::guest_memory::{ExtendedPageTable, LinuxPages, STACK_TOP};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    ExtendedPageTable::new().init(&RAM, super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let dst = STACK_TOP - 512;
    let mut group = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 247;
    regs.gpr[3] = dst as u64;
    regs.gpr[9] = 5;
    group.children.start(0, ProcessId(42)).unwrap();
    assert!(RAM.write(dst, &[0xaa; 128]));
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert_eq!(read64(&RAM, dst + 16), 0);
    group.children.exited(0, 13).unwrap();
    regs.gpr[3] = u64::MAX;
    assert_eq!(group.call(&RAM, &mut regs), Some(EFAULT));
    regs.gpr[3] = dst as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    // si_pid and si_uid are adjacent 32-bit fields in siginfo_t.
    let sender = read64(&RAM, dst + 16);
    assert_eq!(sender as u32, 42);
    assert_eq!(sender >> 32, u64::from(super::shim_local_syscalls::USER_ID));
    assert_eq!(read64(&RAM, dst + 24), 13);
    assert_eq!(group.call(&RAM, &mut regs), Some((-10i64) as u64));
    let base = STACK_TOP as u64 - 8192;
    let args = [0x003d0f00, 0, base, base+4, 0, base, 4096, base+8];
    for (i, arg) in args.iter().enumerate() { assert!(RAM.write(dst + i*8, &arg.to_le_bytes())); }
    regs.gpr[0] = 435;
    regs.gpr[5] = dst as u64;
    regs.gpr[4] = 64;
    let before = regs.gpr;
    assert_eq!(super::forwarded_linux_syscalls::task_call(&RAM, &regs.gpr),
        Ok((56, [args[0], base+4096, base+4, base, base+8, 0])));
    assert!(RAM.write(dst, &0u64.to_le_bytes()));
    assert_eq!(group.call(&RAM, &mut regs), Some((-38i64) as u64));
    assert_eq!(regs.gpr, before);

    use super::guest_memory::PAGE;
    let stack = RAM.map_anonymous(PAGE * 2, 3).unwrap();
    RAM.change_anonymous(stack, PAGE, Some(0)).unwrap();
    assert!(!RAM.user_range(stack, PAGE * 2, true));
    assert!(RAM.write(dst, &args[0].to_le_bytes()));
    assert!(RAM.write(dst + 40, &(stack as u64).to_le_bytes()));
    // A stack ending inside the guard must still fail.
    assert_eq!(group.call(&RAM, &mut regs), Some(EINVAL));
    assert!(RAM.write(dst + 48, &(2 * PAGE as u64).to_le_bytes()));
    assert_eq!(group.call(&RAM, &mut regs), Some(2));
    assert_eq!(regs.gpr, before);
    assert!(!RAM.user_range(stack, PAGE, true));
}

#[test]
fn signal_target_is_local_to_live_children_and_survives_entry_reuse() {
    let mut parent = ThreadGroup::new();
    let wait_index = ForkTarget::ForkVm(0).wait_index();
    parent.children.start(wait_index, ProcessId(42)).unwrap();
    assert_eq!(ThreadGroup::new().signal_target(42, false), Err(-3));
    if super::guest_memory_layout::FORK_VM_COUNT > 0 {
        assert_eq!(parent.signal_target(42, false), Ok(Some(0)));
    }
    parent.fork_vm_terminated(0, ProcessTermination::Exit(1)).unwrap();
    parent.children.start(wait_index, ProcessId(43)).unwrap();
    assert_eq!(parent.signal_target(42, true), Ok(None));
    assert_eq!(parent.signal_target(42, false), Err(-3));
    assert_eq!(parent.children.try_wait(42, |_| true), 42);
    assert_eq!(parent.signal_target(42, true), Err(-3));
}

#[test]
fn fork_vm_reuse_does_not_inherit_a_retired_helpers_pending_call() {
    static RPC_ENDPOINTS: super::guest_memory::RpcEndpointTable = super::guest_memory::RpcEndpointTable::new();
    static POOL: helper_thread_pool::ThreadPool = helper_thread_pool::ThreadPool::range(1, 1);
    static RAM: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    check_busy_helper(&RAM, &POOL, true);
}

#[test]
fn leader_exec_defers_a_busy_helper_endpoint_index_until_reply() {
    static RPC_ENDPOINTS: super::guest_memory::RpcEndpointTable = super::guest_memory::RpcEndpointTable::new();
    static POOL: helper_thread_pool::ThreadPool = helper_thread_pool::ThreadPool::range(1, 1);
    static RAM: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    check_busy_helper(&RAM, &POOL, false);
}

#[cfg(test)]
fn check_busy_helper(ram: &'static GuestRam,
                     pool: &'static helper_thread_pool::ThreadPool, reuse_fork_vm: bool) {
    use super::guest_memory_layout::{RpcDirection, RpcEndpoint, ReceiveResult};
    let endpoints = ram.rpc_endpoints();
    let mut group = ThreadGroup::with_rpc_endpoints(0, 2, endpoints);
    group.contexts[1].id = ThreadId(7);
    group.contexts[1].syscall = group.contexts[0].syscall.for_fork(1);
    let mut regs = [0; 15];
    regs[0] = 3; // close
    assert_eq!(group.contexts[1].syscall.call(ram, &mut regs), Some(true));
    let endpoint = endpoints.socket_endpoint(1).unwrap();
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: endpoint.peer, peer: endpoint.own };
    assert!(matches!(service.receive(&mut [0; 64]), ReceiveResult::Message(_)));
    assert!(!group.retire_exec_siblings());
    group.leases[1] = pool.acquire();
    if reuse_fork_vm {
        group.retire_group();
        // fork_into installs a new leader while the old RPC is draining.
        group.contexts[0].id = ThreadId(8);
    }
    assert!(group.retire_exec_siblings());
    assert_eq!(group.live_mask(), 1);
    let drain = |endpoint_index| endpoints.socket_endpoint(endpoint_index).unwrap().try_receive(&mut []) != ReceiveResult::Empty;
    pool.reclaim(drain);
    assert!(pool.acquire().is_none());
    assert!(service.send(&0u64.to_le_bytes()));
    pool.reclaim(drain);
    assert_eq!(pool.acquire().unwrap().index(), 1);
    assert_eq!(endpoint.try_receive(&mut []), ReceiveResult::Empty);
}

#[test]
fn sibling_target_requires_two_live_children_of_one_parent() {
    if super::guest_memory_layout::FORK_VM_COUNT < 2 { return; }
    let mut parent = ThreadGroup::new();
    let a = ForkTarget::ForkVm(0).wait_index();
    let b = ForkTarget::ForkVm(1).wait_index();
    parent.children.start(a, ProcessId(42)).unwrap();
    assert_eq!(parent.sibling_target(0, 42, 43), Err(-3));
    parent.children.start(b, ProcessId(43)).unwrap();
    assert_eq!(parent.sibling_target(0, 42 | super::guest_memory_layout::EXEC_GENERATION, 43), Ok(1));
    assert_eq!(parent.sibling_target(0, 42, 42), Err(-3));
    assert_eq!(parent.sibling_target(1, 42, 43), Err(-3));
    parent.fork_vm_terminated(1, ProcessTermination::Exit(0)).unwrap();
    parent.children.start(b, ProcessId(44)).unwrap();
    assert_eq!(parent.sibling_target(0, 42, 43), Err(-3));
    assert_eq!(parent.sibling_target(1, 43, 42), Err(-3));
    assert_eq!(parent.sibling_target(1, 44, 42), Ok(0));
}

#[test]
fn fork_vm_term_respects_masks_dispositions_and_wait_status() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION);
    super::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::new();
    let base = super::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let mask = RAM.signal_mask_address(0);
    assert!(RAM.write(mask, &TERM_MASK.to_le_bytes()));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Deferred);
    assert!(RAM.write(base, &1u64.to_le_bytes()));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    assert!(group.contexts[0].pending_signal.is_none());
    assert!(RAM.write(mask, &[0; 8]));
    assert!(RAM.write(base, &[0; 8]));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Terminate);
    group.children.start(0, ProcessId(42)).unwrap();
    group.children.terminated(0, ProcessTermination::Signal(FatalSignal::Terminated)).unwrap();
    assert_eq!(group.children.try_wait(42, |status| status == 15), 42);

    let entry = RAM.start(role).0;
    assert!(RAM.write(base, &entry.to_le_bytes()));
    assert!(RAM.write(base + 8, &0x04000000u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry.to_le_bytes()));
    group.contexts[0].wait_child = Some((123, 0, false));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    assert_eq!(group.contexts[0].pending_signal.as_ref().unwrap().number, SIGTERM);
    assert!(group.contexts[0].wait_child.is_none());
    assert_eq!(group.contexts[0].wait.unwrap().expired(millis), Some(Some(-4)));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Deferred);
}


#[test]
fn fork_vm_interrupt_checks_inherited_session_and_uses_its_own_mask() {
    static RAM: GuestRam = GuestRam::new();
    for raw in [0, u64::MAX, u32::MAX as u64, i32::MIN as u64] {
        assert_eq!(fork_vm_target(raw), Err(-22));
    }
    assert_eq!(fork_vm_target(42), Ok((42, false)));
    for raw in [(-42i32) as u64, (-42i32) as u32 as u64] {
        assert_eq!(fork_vm_target(raw), Ok((42, true)));
    }
    static MEMBER: GuestRam = GuestRam::new();
    assert!(!in_process_group(&RAM, 42));
    assert!(!in_process_group(&RAM, 0));
    assert!(RAM.write(super::guest_memory::SESSION_LEADER, &42u64.to_ne_bytes()));
    assert!(in_process_group(&RAM, 42));
    RAM.inherit_signal_page(&MEMBER).unwrap();
    assert!(in_process_group(&MEMBER, 42));
    assert!(MEMBER.write(super::guest_memory::SESSION_LEADER, &43u64.to_ne_bytes()));
    assert!(!in_process_group(&MEMBER, 42));
    assert!(in_process_group(&RAM, 42));
    let mut group = ThreadGroup::new();
    let mask = RAM.signal_mask_address(0);
    for signal in [FatalSignal::Interrupt, FatalSignal::Quit] {
        let bit = 1u64 << (signal as u64 - 1);
        assert!(RAM.write(mask, &bit.to_ne_bytes()));
        assert_eq!(group.request_signal(&RAM, signal, 77), TermAction::Deferred);
        assert!(RAM.write(mask, &TERM_MASK.to_ne_bytes()));
        assert_eq!(group.request_signal(&RAM, signal, 77), TermAction::Terminate);
        assert!(RAM.write(super::guest_memory::SIGNAL_ACTIONS + (signal as usize - 1) * 32, &1u64.to_ne_bytes()));
        assert_eq!(group.request_signal(&RAM, signal, 77), TermAction::Consumed);
        group.children.start(0, ProcessId(42)).unwrap();
        group.children.terminated(0, ProcessTermination::Signal(signal)).unwrap();
        assert_eq!(group.children.try_wait(42, |status| status == signal as i32), 42);
    }
}

#[test]
fn futex_signal_interrupt_supersedes_the_published_deadline() {
    let mut group = ThreadGroup::new();
    let hint = super::run_queue::WaitHint::new();
    for deadline in [None, Some((1, 5000))] {
        group.wait_on_futex(4096, 1, deadline);
        hint.publish(group.wait_deadline(0));
        assert!(!hint.due(1000));
        group.contexts[0].interrupt_for_signal();
        // The signal path must recheck the actual wait even when the
        // timer would skip this group. The interrupted wait reports EINTR.
        assert!(hint.parked() && !group.futex_waiting(0));
        assert_eq!(group.contexts[0].wait.unwrap().expired(millis), Some(Some(-4)));
        hint.clear();
    }
}

#[test]
fn fork_vm_usr1_interrupts_only_the_addressed_live_thread() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION);
    super::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::with_endpoint(super::guest_memory_layout::fork_vm_endpoint_index(0), 2);
    group.contexts[1].id = ThreadId(99);
    assert!(RAM.write(RAM.process_ids_address(0), &42u64.to_le_bytes()));
    let base = super::guest_memory::SIGNAL_ACTIONS + super::shim_local_syscalls::action_offset(SIGUSR1, true).unwrap();
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x04000000u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    group.active = 1;
    group.wait_on_futex(4096, 1, None);
    group.active = 0;
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 234;
    regs.gpr[3] = SIGUSR1;
    regs.gpr[4] = 99;
    regs.gpr[5] = 43;
    assert_eq!(group.call(&RAM, &mut regs), Some((-3i64) as u64));
    assert!(group.futex_waiting(1));
    regs.gpr[5] = 42;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(group.contexts[0].pending_signal.is_none());
    assert_eq!(group.contexts[1].pending_signal.as_ref().unwrap().number, SIGUSR1);
    assert!(!group.futex_waiting(1));
    assert_eq!(group.contexts[1].wait.unwrap().expired(millis), Some(Some(-4)));
}

#[test]
fn fork_vm_term_sigsuspend_uses_a_temporary_mask() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION);
    super::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::new();
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 130;
    assert_eq!(group.call(&RAM, &mut regs), Some(EINVAL));
    regs.gpr[4] = 8;
    assert_eq!(group.call(&RAM, &mut regs), Some(EFAULT));
    let mask = RAM.signal_mask_address(0);
    assert!(RAM.write(mask, &TERM_MASK.to_ne_bytes()));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Deferred);
    let ptr = super::guest_memory::launch_packet_limits::INITIAL_SP;
    assert!(RAM.write(ptr, &[0; 8]));
    regs.gpr[5] = ptr as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(RAM.write(ptr, &TERM_MASK.to_ne_bytes()));
    let mut generation = group.contexts[0].id.0;
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Terminate);
    assert_eq!(read64(&RAM, mask), TERM_MASK);

    let base = super::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x04000000u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    vmx::ENTRY_PENDING.set(true);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(false));
    vmx::ENTRY_PENDING.set(false);
    vmx::USER_RSP.set(ptr as u64);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    vmx::USER_RSP.set(0);
    assert_eq!(regs.gpr[5], SIGTERM);
    assert!(group.contexts[0].suspend_mask.is_none());
    regs.gpr[0] = 15;
    assert_eq!(group.call(&RAM, &mut regs), Some((-4i64) as u64));
    assert_eq!(read64(&RAM, mask), TERM_MASK);
}

#[test]
fn fork_vm_term_siginfo_preserves_red_zone_and_restores_argument_registers() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION);
    super::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let base = super::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x14000004u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    let sp = super::guest_memory::launch_packet_limits::INITIAL_SP;
    assert!(RAM.write(sp - 128, &[0xab; 128]));
    let mut group = ThreadGroup::new();
    let mut generation = group.contexts[0].id.0;
    let mut regs = GuestRegisters::new();
    regs.gpr[4] = 123;
    regs.gpr[3] = 456;
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    vmx::USER_RSP.set(sp as u64);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
    vmx::USER_RSP.set(0);
    assert_eq!(regs.gpr[5], SIGTERM);
    let mut info = [0; SIGINFO_BYTES];
    assert!(RAM.read(regs.gpr[4] as usize, &mut info));
    assert_eq!(&info[..4], &(SIGTERM as u32).to_le_bytes());
    assert_eq!(&info[8..12], &[0; 4]); // SI_USER
    assert_eq!(&info[20..24], &super::shim_local_syscalls::USER_ID.to_le_bytes());
    assert_eq!(&info[16..20], &77u32.to_ne_bytes());
    let mut red_zone = [0; 128];
    assert!(RAM.read(sp - 128, &mut red_zone));
    assert_eq!(red_zone, [0xab; 128]);
    regs.gpr[0] = 15;
    group.call(&RAM, &mut regs).unwrap();
    assert_eq!((regs.gpr[4], regs.gpr[3]), (123, 456));
}

#[test]
fn fork_vm_child_siginfo_wakes_sigsuspend_without_reaping() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION);
    super::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let entry = RAM.start(role).0.to_le_bytes();
    let base = super::guest_memory::SIGNAL_ACTIONS + (SIGCHLD as usize - 1) * 32;
    assert!(RAM.write(base, &entry));
    assert!(RAM.write(base + 8, &0x04000004u64.to_le_bytes()));
    assert!(RAM.write(base + 16, &entry));
    let mut group = ThreadGroup::new();
    let mut generation = group.contexts[0].id.0;
    for (termination, code, value, status) in [
        (ProcessTermination::Exit(7), 1i32, 7i32, 7 << 8),
        (ProcessTermination::Signal(FatalSignal::Terminated), 2, 15, 15),
    ] {
        group.children.start(ForkTarget::ForkVm(0).wait_index(), ProcessId(42)).unwrap();
        group.contexts[0].suspend_mask = Some(0);
        group.fork_vm_terminated(0, termination).unwrap();
        let mut regs = GuestRegisters::new();
        vmx::USER_RSP.set(super::guest_memory::launch_packet_limits::INITIAL_SP as u64);
        assert_eq!(group.prepare(0, &mut generation, &RAM, &mut regs), Some(true));
        vmx::USER_RSP.set(0);
        assert_eq!(regs.gpr[5], SIGCHLD);
        let mut info = [0; SIGINFO_BYTES];
        assert!(RAM.read(regs.gpr[4] as usize, &mut info));
        assert_eq!(&info[8..12], &code.to_ne_bytes());
        assert_eq!(&info[16..20], &42u32.to_ne_bytes());
        assert_eq!(&info[24..28], &value.to_ne_bytes());
        regs.gpr[0] = 15;
        assert_eq!(group.call(&RAM, &mut regs), Some((-4i64) as u64));
        assert_eq!(group.children.try_wait(42, |s| s == status), 42);
    }
}

#[test]
fn fork_vm_onstack_selects_registered_stack_and_checks_frame_bounds() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let role = super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION);
    super::guest_memory::ExtendedPageTable::new().init(&RAM, role, crate::TEST_PROGRAM).unwrap();
    let action = super::guest_memory::SIGNAL_ACTIONS + (SIGTERM as usize - 1) * 32;
    let entry = RAM.start(role).0.to_le_bytes();
    assert!(RAM.write(action, &entry));
    assert!(RAM.write(action + 8, &0x0c000000u64.to_le_bytes()));
    assert!(RAM.write(action + 16, &entry));
    let sp = super::guest_memory::launch_packet_limits::INITIAL_SP & !15;
    let end = sp - 512;
    let mut group = ThreadGroup::new();
    let stack = &mut group.contexts[0].signal_stack;
    assert_eq!(stack.frame(sp as u64, true, 8), Some((sp - 136) as u64));
    let descriptor = sp - 64;
    assert!(RAM.write(descriptor, &(end - 2048).to_le_bytes()));
    assert!(RAM.write(descriptor + 8, &0u64.to_le_bytes()));
    assert!(RAM.write(descriptor + 16, &2048u64.to_le_bytes()));
    assert_eq!(stack.configure(&RAM, descriptor, 0), 0);
    assert_eq!(stack.frame(sp as u64, false, 8), Some((sp - 136) as u64));
    assert_eq!(stack.frame((end - 16) as u64, true, 8), Some((end - 152) as u64));
    assert_eq!(stack.frame((end - 2040) as u64, true, 8), None);
    let mut generation = group.contexts[0].id.0;
    assert_eq!(group.request_signal(&RAM, FatalSignal::Terminated, 77), TermAction::Consumed);
    vmx::USER_RSP.set(sp as u64);
    assert_eq!(group.prepare(0, &mut generation, &RAM, &mut GuestRegisters::new()), Some(true));
    vmx::USER_RSP.set(0);
    let mut restored = [0; 8];
    assert!(RAM.read(end - 8, &mut restored));
    assert_eq!(restored, entry);
}

#[test]
fn private_futex_hint_survives_a_colliding_wake() {
    static HIGH: super::guest_memory::LinuxPages = super::guest_memory::LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    super::guest_memory::ExtendedPageTable::new().init(&RAM, super::guest_memory_layout::ComponentKind::Process(ProcessGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let mut group = ThreadGroup::new();
    let addr = super::guest_memory::launch_packet_limits::STACK_COPY_START;
    let collision = addr + 256;
    assert_eq!(futex_queue::bucket(addr), futex_queue::bucket(collision));
    let hint = super::shim_local_syscalls::FUTEX_HINTS + usize::from(futex_queue::bucket(addr));
    let published = || {
        let mut byte = [0];
        assert!(RAM.read(hint, &mut byte));
        byte[0]
    };
    assert!(RAM.write(addr, &0u32.to_ne_bytes()));
    let mut regs = GuestRegisters::new();
    regs.gpr[0] = 202;
    regs.gpr[5] = addr as u64;
    regs.gpr[4] = 128;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert!(group.futex_waiting(0));
    assert_eq!(published(), 1);
    regs.gpr[4] = 129;
    regs.gpr[3] = 1;
    regs.gpr[5] = collision as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(0));
    assert_eq!(published(), 1);
    regs.gpr[5] = addr as u64;
    assert_eq!(group.call(&RAM, &mut regs), Some(1));
    assert_eq!(published(), 0);
}
