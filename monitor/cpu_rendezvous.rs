#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// CPU rendezvous for revocation: tracks which CPUs may use a VM's translations and lets the monitor close entry and wait for them to leave.
use core::sync::atomic::{
    AtomicUsize,
    Ordering::{AcqRel, Acquire, Release},
};

// The high bit closes admission. Other bits name CPUs which may currently
// use this VM's translations. One atomic word orders entry against revocation.
const CLOSED: usize = 1 << (usize::BITS - 1);
pub(crate) struct CpuRendezvous(AtomicUsize);
pub(crate) struct RendezvousPermit<'a>(&'a AtomicUsize, usize);
impl Drop for RendezvousPermit<'_> {
    fn drop(&mut self) {
        self.0.fetch_and(!self.1, Release);
    }
}
impl CpuRendezvous {
    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }
    pub(crate) fn enter(&self, cpu_index: usize) -> Option<RendezvousPermit<'_>> {
        if cpu_index >= (usize::BITS - 1) as usize {
            return None;
        }
        let bit = 1 << cpu_index;
        self.0
            .fetch_update(AcqRel, Acquire, |old| {
                ((old & (CLOSED | bit)) == 0).then_some(old | bit)
            })
            .ok()?;
        Some(RendezvousPermit(&self.0, bit))
    }
    pub(crate) fn stop(&self, kick: impl FnOnce(usize)) -> RendezvousPermit<'_> {
        let peers = loop {
            if let Ok(bits) = self.0.fetch_update(AcqRel, Acquire, |old| {
                (old & CLOSED == 0).then_some(old | CLOSED)
            }) {
                break bits;
            }
            core::hint::spin_loop();
        };
        let guard = RendezvousPermit(&self.0, CLOSED);
        if peers != 0 {
            kick(peers);
        }
        while self.0.load(Acquire) != CLOSED {
            core::hint::spin_loop();
        }
        guard
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn revocation_waits_for_exit_and_excludes_new_entries() {
        let gate = CpuRendezvous::new();
        let running = gate.enter(1).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                let _closed = gate.stop(|mask| tx.send(mask).unwrap());
                assert!(gate.enter(1).is_none());
            });
            assert_eq!(rx.recv().unwrap(), 2);
            assert!(gate.enter(2).is_none());
            drop(running);
        });
        assert!(gate.enter(2).is_some());
    }
}
