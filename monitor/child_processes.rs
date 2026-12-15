// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

// An exited child retains its PID and wait status until the parent reaps it.
#[derive(Clone, Copy, PartialEq, Debug)]
enum State {
    Running,
    Exited(i32),
}
#[derive(Clone, Copy)]
struct Child {
    execution_slot: usize,
    pid: i32,
    state: State,
}

#[derive(Clone, Copy)]
pub enum Termination {
    Exit(u8),
    Signal(FatalSignal),
}
#[derive(Clone, Copy)]
pub enum FatalSignal { Interrupt = 2, IllegalInstruction = 4, Arithmetic = 8, Killed = 9, SegmentationFault = 11, Terminated = 15 }
impl FatalSignal {
    pub fn from_exception(vector: u8) -> Option<Self> {
        match vector {
            0 | 16 | 19 => Some(Self::Arithmetic),
            6 => Some(Self::IllegalInstruction),
            12..=14 => Some(Self::SegmentationFault),
            _ => None,
        }
    }
}

pub struct Children<const N: usize> {
    slots: [Option<Child>; N],
}
impl<const N: usize> Children<N> {
    pub const fn new() -> Self { Self { slots: [None; N] } }

    pub fn start(&mut self, slot: usize, pid: i32) -> Option<()> {
        if slot >= N || pid <= 0 || self.contains(pid) || self.running_pid(slot).is_some() { return None; }
        let entry = self.slots.iter_mut().find(|entry| entry.is_none())?;
        *entry = Some(Child { execution_slot: slot, pid, state: State::Running });
        Some(())
    }

    pub fn contains(&self, pid: i32) -> bool {
        self.slots.iter().flatten().any(|child| child.pid == pid)
    }

    pub fn running_pid(&self, slot: usize) -> Option<i32> {
        self.slots.iter().flatten()
            .find(|child| child.execution_slot == slot && child.state == State::Running)
            .map(|child| child.pid)
    }

    pub fn start_available(&mut self, pid: i32) -> Option<usize> {
        let slot = (0..N).find(|&slot| self.running_pid(slot).is_none())?;
        self.start(slot, pid)?;
        Some(slot)
    }

    pub fn exited(&mut self, slot: usize, status: u8) -> Option<()> {
        self.terminated(slot, Termination::Exit(status))
    }

    pub fn terminated(&mut self, slot: usize, termination: Termination) -> Option<()> {
        let child = self.slots.iter_mut().flatten().find(|c| c.execution_slot == slot && c.state == State::Running)?;
        child.state = State::Exited(match termination { Termination::Exit(code) => i32::from(code) << 8, Termination::Signal(sig) => sig as i32 });
        Some(())
    }

    // WNOHANG. Copy the exit status before releasing the PID, so a bad user
    // pointer leaves the child available for a subsequent wait.
    #[cfg(test)]
    pub fn try_wait(&mut self, pid: i32, mut copy_status: impl FnMut(i32) -> bool) -> i64 {
        self.collect(pid, |_, status| copy_status(status))
    }

    pub fn collect(&mut self, pid: i32, mut copy_status: impl FnMut(i32, i32) -> bool) -> i64 {
        let mut running = false;
        for slot in &mut self.slots {
            let Some(child) = *slot else { continue };
            if pid != -1 && child.pid != pid { continue; }
            match child.state {
                State::Running => running = true,
                State::Exited(status) => {
                    if !copy_status(child.pid, status) { return -14; }
                    *slot = None;
                    return i64::from(child.pid);
                }
            }
        }
        if running { 0 } else { -10 } // ECHILD
    }
}

#[test]
fn wait_distinguishes_running_missing_and_reapable_children() {
    let mut children = Children::<2>::new();
    assert_eq!(children.try_wait(-1, |_| unreachable!()), -10);
    assert_eq!(children.start(0, 2), Some(()));
    assert_eq!(children.start(1, 3), Some(()));
    assert_eq!(children.try_wait(-1, |_| unreachable!()), 0);
    assert_eq!(children.exited(1, 42), Some(()));
    assert_eq!(children.try_wait(2, |_| unreachable!()), 0);
    assert_eq!(children.try_wait(-1, |_| false), -14);
    assert_eq!(children.start(1, 4), None);
    assert_eq!(children.try_wait(-1, |status| status == 42 << 8), 3);
    assert_eq!(children.try_wait(3, |_| unreachable!()), -10);
    assert_eq!(children.start(1, 4), Some(()));
}

#[test]
fn parent_reaps_a_faulted_child_by_signal_and_can_reuse_the_slot() {
    let mut children = Children::<1>::new();
    children.start(0, 11).unwrap();
    let sig = FatalSignal::from_exception(13).unwrap();
    children.terminated(0, Termination::Signal(sig)).unwrap();
    assert_eq!(children.try_wait(11, |status| status == 11), 11);
    children.start(0, 12).unwrap();
    assert_eq!(children.try_wait(12, |_| false), 0);
}

#[test]
fn killed_child_is_visible_until_wait_collects_its_signal() {
    let mut children = Children::<1>::new();
    children.start(0, 19).unwrap();
    assert!(children.contains(19));
    children.terminated(0, Termination::Signal(FatalSignal::Killed)).unwrap();
    assert!(children.contains(19));
    assert_eq!(children.try_wait(19, |status| status == 9), 19);
    assert!(!children.contains(19));
}

#[test]
fn replacing_an_unreaped_child_keeps_both_wait_statuses() {
    let mut children = Children::<2>::new();
    children.start(0, 10).unwrap();
    children.terminated(0, Termination::Signal(FatalSignal::Killed)).unwrap();
    children.start(0, 11).unwrap();
    assert_eq!(children.running_pid(0), Some(11));
    assert!(children.contains(10));
    children.exited(0, 13).unwrap();
    assert_eq!(children.try_wait(11, |status| status == 13 << 8), 11);
    assert_eq!(children.try_wait(10, |status| status == 9), 10);
}
