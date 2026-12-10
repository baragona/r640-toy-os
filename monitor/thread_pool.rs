// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

// Each bit represents a backing context that can belong to only one live
// thread. The workload fixes the eligible set when it creates the pool.
pub(super) struct ThreadPool {
    available: AtomicU64,
    draining: AtomicU64,
}

pub(super) struct ThreadLease<'a> {
    pool: &'a ThreadPool,
    index: u32,
}

impl ThreadPool {
    pub(super) const fn new(mask: u64) -> Self {
        Self { available: AtomicU64::new(mask), draining: AtomicU64::new(0) }
    }

    pub(super) fn reclaim(&self, mut drained: impl FnMut(usize) -> bool) {
        let mut pending = self.draining.swap(0, Ordering::AcqRel);
        let mut retry = 0;
        while pending != 0 {
            let index = pending.trailing_zeros();
            let bit = 1 << index;
            pending &= !bit;
            if drained(index as usize) { self.available.fetch_or(bit, Ordering::Release); }
            else { retry |= bit; }
        }
        if retry != 0 { self.draining.fetch_or(retry, Ordering::Release); }
    }

    pub(super) fn acquire(&self) -> Option<ThreadLease<'_>> {
        let previous = self.available.fetch_update(Ordering::Acquire, Ordering::Relaxed, |bits| {
            bits.checked_sub(1).map(|remaining| bits & remaining)
        }).ok()?;
        Some(ThreadLease { pool: self, index: previous.trailing_zeros() })
    }
}

impl ThreadLease<'_> {
    pub(super) fn defer(self) {
        self.pool.draining.fetch_or(1u64 << self.index, Ordering::Release);
        core::mem::forget(self);
    }

    pub(super) fn index(&self) -> usize { self.index as usize }
}

impl Drop for ThreadLease<'_> {
    fn drop(&mut self) {
        self.pool.available.fetch_or(1u64 << self.index, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_context_is_unavailable_until_its_reply_is_drained() {
        let pool = ThreadPool::new(1 << 7);
        pool.acquire().unwrap().defer();
        pool.reclaim(|_| false);
        assert!(pool.acquire().is_none());
        pool.reclaim(|slot| slot == 7);
        let lease = pool.acquire().unwrap();
        assert_eq!(lease.index(), 7);
        assert!(pool.acquire().is_none());
    }

    #[test]
    fn exhaust_and_reuse_during_concurrent_allocation() {
        let mask = 0x1ff << 4;
        let pool = ThreadPool::new(mask);
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..12).map(|_| scope.spawn(|| pool.acquire())).collect();
            let mut live: Vec<_> = handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
            assert_eq!(live.len(), 9);
            assert_eq!(live.iter().fold(0, |bits, lease| bits | (1 << lease.index())), mask);
            assert!(pool.acquire().is_none());
            let released = live.swap_remove(3);
            let index = released.index();
            drop(released);
            let replacement = pool.acquire().unwrap();
            assert_eq!(replacement.index(), index);
            assert!(pool.acquire().is_none());
        });
        assert_eq!(pool.available.load(Ordering::Acquire), mask);
    }
}
