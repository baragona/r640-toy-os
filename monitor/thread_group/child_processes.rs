// SPDX-License-Identifier: GPL-2.0-only
// Child process table for a Linux process: tracks running and exited children, wait status for reaping, and fatal-signal mapping from exceptions.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(transparent)]
pub(crate) struct ProcessId(pub i32);

// An exited child retains its PID and wait status until the parent reaps it.
#[derive(Clone, Copy, PartialEq, Debug)]
enum ProcessState {
    Running,
    Exited(i32),
}
#[derive(Clone, Copy)]
struct ChildProcess {
    wait_index: usize,
    pid: ProcessId,
    state: ProcessState,
}

#[derive(Clone, Copy)]
pub(crate) enum ProcessTermination {
    Exit(u8),
    Signal(FatalSignal),
}
#[derive(Clone, Copy)]
pub(crate) enum FatalSignal { Interrupt = 2, Quit = 3, IllegalInstruction = 4, Trap = 5, Arithmetic = 8, Killed = 9, SegmentationFault = 11, Terminated = 15 }
impl FatalSignal {
    // Once termination is committed the sender is no longer needed. Keep the
    // fatal signal in its place until the service acknowledges cancellation.
    pub(crate) fn from_drain_code(code: u64) -> Option<Self> {
        use FatalSignal::*;
        [Interrupt, Quit, IllegalInstruction, Trap, Arithmetic, Killed, SegmentationFault, Terminated]
            .into_iter().find(|signal| *signal as u64 == code)
    }

    // Called only after syscall emulation and demand paging declined the exit.
    pub(crate) fn from_unhandled_exit(ring3: bool, reason: u64, info: u64) -> Option<Self> {
        if !ring3 { return None; }
        match reason {
            0 => Self::from_exception(info),
            48 => Some(Self::SegmentationFault), // Unresolved EPT access, never EPT misconfiguration (49).
            _ => None,
        }
    }

    pub(crate) fn from_exception(info: u64) -> Option<Self> {
        // VM-exit interruption information includes the event type. INT3
        // is a software exception. Never interpret an interrupt as a trap.
        const VALID: u64 = 1 << 31;
        const HARDWARE: u64 = 3 << 8;
        const SOFTWARE: u64 = 6 << 8;
        if info & VALID == 0 { return None; }
        match (info & (7 << 8), info as u8) {
            (SOFTWARE, 3) => Some(Self::Trap),
            (HARDWARE, 0 | 16 | 19) => Some(Self::Arithmetic),
            (HARDWARE, 6) => Some(Self::IllegalInstruction),
            (HARDWARE, 12..=14) => Some(Self::SegmentationFault),
            _ => None,
        }
    }
}

// The low 31 bits hold the target PID. The upper 30 bits carry either
// the sender PID or the committed termination signal. A bare PID is SIGKILL.
pub(crate) const SIGNAL_REQUEST: u64 = 1 << 33;
pub(crate) const SIGNAL_DRAIN: u64 = 1 << 31;
pub(crate) const SENDER_SHIFT: u32 = 34;
const SIGNAL_KIND: u64 = 3 << 31;
const CATCHABLE: [FatalSignal; 3] = [
    FatalSignal::Terminated, FatalSignal::Interrupt, FatalSignal::Quit,
];

pub(crate) fn signal_tag(number: u64) -> Option<u64> {
    let index = CATCHABLE.iter().position(|s| *s as u64 == number)?;
    Some(SIGNAL_REQUEST | ((index as u64) << 31))
}

pub(crate) fn pending_signal(word: u64) -> Option<FatalSignal> {
    if word & SIGNAL_REQUEST == 0 { return None; }
    CATCHABLE.get(((word & SIGNAL_KIND) >> 31) as usize).copied()
}

#[test]
fn pending_signals_preserve_both_pid_fields_and_exclude_committed_exits() {
    let pid = i32::MAX as u64;
    let sender = (1u64 << (64 - SENDER_SHIFT)) - 1;
    for number in [2, 3, 15] {
        let word = signal_tag(number).unwrap() | pid | (sender << SENDER_SHIFT);
        assert_eq!(pending_signal(word).unwrap() as u64, number);
        assert_eq!(word & pid, pid);
        assert_eq!(word >> SENDER_SHIFT, sender);
        assert!(pending_signal(pid | SIGNAL_DRAIN | (number << SENDER_SHIFT)).is_none());
    }
    assert!(pending_signal(pid).is_none());
    assert!(signal_tag(9).is_none());
}

pub(crate) struct ChildTable<const N: usize> {
    children: [Option<ChildProcess>; N],
}
impl<const N: usize> ChildTable<N> {
    pub(crate) const fn new() -> Self { Self { children: [None; N] } }

    pub(crate) fn has_capacity(&self) -> bool {
        self.children.iter().any(Option::is_none)
    }

    pub(crate) fn start(&mut self, wait_index: usize, pid: ProcessId) -> Option<()> {
        if wait_index >= N || pid.0 <= 0 || self.contains(pid) || self.running_pid(wait_index).is_some() { return None; }
        let entry = self.children.iter_mut().find(|entry| entry.is_none())?;
        *entry = Some(ChildProcess { wait_index, pid, state: ProcessState::Running });
        Some(())
    }

    pub(crate) fn contains(&self, pid: ProcessId) -> bool {
        self.children.iter().flatten().any(|process| process.pid == pid)
    }

    pub(crate) fn running_pid(&self, wait_index: usize) -> Option<ProcessId> {
        self.children.iter().flatten()
            .find(|process| process.wait_index == wait_index && process.state == ProcessState::Running)
            .map(|process| process.pid)
    }

    pub(crate) fn start_available(&mut self, pid: ProcessId) -> Option<usize> {
        let wait_index = (0..N).find(|&wait_index| self.running_pid(wait_index).is_none())?;
        self.start(wait_index, pid)?;
        Some(wait_index)
    }

    pub(crate) fn exited(&mut self, wait_index: usize, status: u8) -> Option<()> {
        self.terminated(wait_index, ProcessTermination::Exit(status)).map(|_| ())
    }

    pub(crate) fn terminated(&mut self, wait_index: usize, termination: ProcessTermination) -> Option<(i32, i32)> {
        let process = self.children.iter_mut().flatten().find(|c| c.wait_index == wait_index && c.state == ProcessState::Running)?;
        let status = match termination {
            ProcessTermination::Exit(code) => i32::from(code) << 8,
            ProcessTermination::Signal(sig) => sig as i32,
        };
        process.state = ProcessState::Exited(status);
        Some((process.pid.0, status))
    }

    // WNOHANG. Copy the exit status before releasing the PID, so a bad user
    // pointer leaves the child available for a subsequent wait.
    #[cfg(test)]
    pub fn try_wait(&mut self, pid: i32, mut copy_status: impl FnMut(i32) -> bool) -> i64 {
        self.collect(pid, |_, status| copy_status(status))
    }

    pub(crate) fn collect(&mut self, pid: i32, mut copy_status: impl FnMut(i32, i32) -> bool) -> i64 {
        let mut running = false;
        for entry in &mut self.children {
            let Some(process) = *entry else { continue };
            if pid != -1 && process.pid != ProcessId(pid) { continue; }
            match process.state {
                ProcessState::Running => running = true,
                ProcessState::Exited(status) => {
                    if !copy_status(process.pid.0, status) { return -14; }
                    *entry = None;
                    return i64::from(process.pid.0);
                }
            }
        }
        if running { 0 } else { -10 } // ECHILD
    }
}

#[test]
fn wait_distinguishes_running_missing_and_reapable_children() {
    let mut children = ChildTable::<2>::new();
    assert_eq!(children.try_wait(-1, |_| unreachable!()), -10);
    assert_eq!(children.start(0, ProcessId(2)), Some(()));
    assert_eq!(children.start(1, ProcessId(3)), Some(()));
    assert_eq!(children.try_wait(-1, |_| unreachable!()), 0);
    assert_eq!(children.exited(1, 42), Some(()));
    assert_eq!(children.try_wait(2, |_| unreachable!()), 0);
    assert_eq!(children.try_wait(-1, |_| false), -14);
    assert_eq!(children.start(1, ProcessId(4)), None);
    assert_eq!(children.try_wait(-1, |status| status == 42 << 8), 3);
    assert_eq!(children.try_wait(3, |_| unreachable!()), -10);
    assert_eq!(children.start(1, ProcessId(4)), Some(()));
}

#[test]
fn parent_reaps_a_faulted_child_by_signal_and_can_reuse_the_entry() {
    let mut children = ChildTable::<1>::new();
    children.start(0, ProcessId(11)).unwrap();
    let sig = FatalSignal::from_exception(0x8000_0b0d).unwrap();
    children.terminated(0, ProcessTermination::Signal(sig)).unwrap();
    assert_eq!(children.try_wait(11, |status| status == 11), 11);
    children.start(0, ProcessId(12)).unwrap();
    assert_eq!(children.try_wait(12, |_| false), 0);
}

#[test]
fn denied_user_access_is_reapable_but_monitor_faults_are_not_process_signals() {
    let mut children = ChildTable::<1>::new();
    children.start(0, ProcessId(23)).unwrap();
    let signal = FatalSignal::from_unhandled_exit(true, 48, 0).unwrap();
    children.terminated(0, ProcessTermination::Signal(signal)).unwrap();
    assert_eq!(children.try_wait(-1, |status| status == 11), 23);
    children.start(0, ProcessId(24)).unwrap();
    for (ring3, reason) in [(false, 48), (false, 0), (true, 49), (true, 1)] {
        assert!(FatalSignal::from_unhandled_exit(ring3, reason, 0x8000_0b0d).is_none());
    }
}

#[test]
fn killed_child_is_visible_until_wait_collects_its_signal() {
    let mut children = ChildTable::<1>::new();
    children.start(0, ProcessId(19)).unwrap();
    assert!(children.contains(ProcessId(19)));
    children.terminated(0, ProcessTermination::Signal(FatalSignal::Killed)).unwrap();
    assert!(children.contains(ProcessId(19)));
    assert_eq!(children.try_wait(19, |status| status == 9), 19);
    assert!(!children.contains(ProcessId(19)));
}

#[test]
fn exit_preserves_wait_capacity_until_successful_reap() {
    let mut children = ChildTable::<1>::new();
    assert!(children.has_capacity());
    children.start(0, ProcessId(10)).unwrap();
    assert!(!children.has_capacity());
    children.exited(0, 7).unwrap();
    assert!(!children.has_capacity());
    assert_eq!(children.try_wait(10, |_| false), -14);
    assert!(!children.has_capacity());
    assert_eq!(children.try_wait(10, |status| status == 7 << 8), 10);
    assert!(children.has_capacity());
}

#[test]
fn replacing_an_unreaped_child_keeps_both_wait_statuses() {
    let mut children = ChildTable::<2>::new();
    children.start(0, ProcessId(10)).unwrap();
    children.terminated(0, ProcessTermination::Signal(FatalSignal::Killed)).unwrap();
    children.start(0, ProcessId(11)).unwrap();
    assert_eq!(children.running_pid(0), Some(ProcessId(11)));
    assert!(children.contains(ProcessId(10)));
    children.exited(0, 13).unwrap();
    assert_eq!(children.try_wait(11, |status| status == 13 << 8), 11);
    assert_eq!(children.try_wait(10, |status| status == 9), 10);
}

#[test]
fn breakpoint_terminates_the_fork_vm_and_delivers_sigtrap_once() {
    let mut children = ChildTable::<1>::new();
    children.start(0, ProcessId(42)).unwrap();
    let signal = FatalSignal::from_exception(0x8000_0603).unwrap();
    children.terminated(0, ProcessTermination::Signal(signal)).unwrap();
    assert_eq!(children.try_wait(42, |status| status == 5), 42);
    assert_eq!(children.try_wait(42, |_| unreachable!()), -10);
    assert!(children.start(0, ProcessId(43)).is_some());
    for other in [0x0603, 0x8000_0003, 0x8000_060d, 0x8000_0303] {
        assert!(FatalSignal::from_exception(other).is_none());
    }
}

use super::super::rights::VmId;

// A child can outlive its parent's VM assignment. Keep the VM index for
// routing exit reports, but compare both fields for process membership.
pub(crate) struct ParentBinding(core::sync::atomic::AtomicU64);

impl ParentBinding {
    pub(crate) const fn new() -> Self { Self(core::sync::atomic::AtomicU64::new(0)) }

    fn encode(vm: VmId, pid: ProcessId) -> u64 {
        (u64::from(pid.0 as u32) << 32) | (vm.0 as u64 + 1)
    }

    pub(crate) fn claim(&self, vm: VmId, pid: ProcessId) -> bool {
        use core::sync::atomic::Ordering::{AcqRel, Relaxed};
        vm.0 < u32::MAX as usize && self.0.compare_exchange(0, Self::encode(vm, pid), AcqRel, Relaxed).is_ok()
    }

    pub(crate) fn vm(&self) -> Option<VmId> {
        let word = self.0.load(core::sync::atomic::Ordering::Acquire);
        (word as u32).checked_sub(1).map(|vm| VmId(vm as usize))
    }

    pub(crate) fn belongs_to(&self, vm: VmId, pid: ProcessId) -> bool {
        vm.0 < u32::MAX as usize && self.0.load(core::sync::atomic::Ordering::Acquire) == Self::encode(vm, pid)
    }

    pub(crate) fn release(&self) { self.0.store(0, core::sync::atomic::Ordering::Release); }
}

#[test]
fn fork_vm_parent_identity_survives_vm_reuse() {
    let parent = ParentBinding::new();
    assert_eq!(parent.vm(), None);
    assert!(!parent.claim(VmId(usize::MAX), ProcessId(1)));
    assert!(parent.claim(VmId(7), ProcessId(42)));
    assert!(!parent.claim(VmId(7), ProcessId(43)));
    assert_eq!(parent.vm(), Some(VmId(7)));
    assert!(parent.belongs_to(VmId(7), ProcessId(42)));
    assert!(!parent.belongs_to(VmId(7), ProcessId(43)));
    assert!(!parent.belongs_to(VmId(8), ProcessId(42)));
    parent.release();
    assert!(!parent.belongs_to(VmId(7), ProcessId(42)));
    assert!(parent.claim(VmId(0), ProcessId(0)));
    assert_eq!(parent.vm(), Some(VmId(0)));
}
