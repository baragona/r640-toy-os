// SPDX-License-Identifier: GPL-2.0-only
// vCPU doorbells: per-vCPU atomic wake/sleep bits so a wakeup racing with wait is never lost.
#![forbid(unsafe_code)]
#[cfg(loom)]
use loom::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(loom))]
use core::sync::atomic::{AtomicU64, Ordering};

// Both bits for a vCPU live in one atomic word so a signal racing with
// wait is either consumed immediately or leaves a wakeup pending.
pub const DOORBELLS_PER_WORD: usize = u32::BITS as usize;
#[repr(align(128))]
pub struct VcpuDoorbells<const BANKS: usize> {
    pub epoch: AtomicU64,
    states: [AtomicU64; BANKS],
}
impl<const BANKS: usize> VcpuDoorbells<BANKS> {
    #[cfg(loom)]
    pub fn new() -> Self {
        Self { epoch: AtomicU64::new(0), states: core::array::from_fn(|_| AtomicU64::new(0)) }
    }
    #[cfg(not(loom))]
    pub const fn new() -> Self {
        Self { epoch: AtomicU64::new(0), states: [const { AtomicU64::new(0) }; BANKS] }
    }
    fn bank_and_bit(&self, id: usize) -> (&AtomicU64, u64) {
        (&self.states[id / DOORBELLS_PER_WORD], 1u64 << (id % DOORBELLS_PER_WORD))
    }
    pub fn sleeping(&self, word_index: usize) -> u32 {
        self.states[word_index].load(Ordering::Acquire) as u32
    }
    pub fn is_sleeping(&self, id: usize) -> bool {
        self.sleeping(id / DOORBELLS_PER_WORD) & (1 << (id % DOORBELLS_PER_WORD)) != 0
    }
    // Idle cores sample epoch before scanning all banks. A waker publishes
    // its state first and then changes the line observed by MONITOR/MWAIT.
    pub fn tick(&self) {
        self.epoch.fetch_add(1, Ordering::Release);
    }
    pub fn ring(&self, id: usize) {
        let (state, bit) = self.bank_and_bit(id);
        let _ = state.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some((v & !bit) | (bit << DOORBELLS_PER_WORD))
        });
        self.tick();
    }
    pub fn wait(&self, id: usize) {
        let (state, bit) = self.bank_and_bit(id);
        let notified = bit << DOORBELLS_PER_WORD;
        let _ = state.fetch_update(Ordering::AcqRel, Ordering::Acquire, |v| {
            Some(if v & notified != 0 { v & !notified } else { v | bit })
        });
    }
    pub fn park_socket(&self, id: usize) {
        let (state, bit) = self.bank_and_bit(id);
        state.fetch_or(bit, Ordering::AcqRel);
    }
    pub fn wake_socket(&self, id: usize) -> bool {
        let (state, bit) = self.bank_and_bit(id);
        let parked = state.fetch_and(!bit, Ordering::AcqRel) & bit != 0;
        if parked { self.tick(); }
        parked
    }
}
