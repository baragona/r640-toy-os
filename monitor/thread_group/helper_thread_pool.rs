// SPDX-License-Identifier: GPL-2.0-only
// Helper thread pool: bitmap allocator of helper vCPUs, each with its own RPC endpoint, with draining before reuse.
#![forbid(unsafe_code)]

use core::sync::atomic::{AtomicU64, Ordering};

const BITS: usize = u64::BITS as usize;
// A pool can span processes. Each helper has one distinct RPC endpoint.
const WORDS: usize = super::super::guest_memory_layout::SOCKET_ENDPOINTS.div_ceil(BITS);

struct ThreadBitmapWord {
    available: AtomicU64,
    draining: AtomicU64,
}

pub(super) struct ThreadPool {
    first: usize,
    endpoints: &'static [usize],
    words: [ThreadBitmapWord; WORDS],
}

enum LeaseReturn { Available, Draining }

#[must_use]
pub(super) struct ThreadLease<'a> {
    pool: &'a ThreadPool,
    on_drop: LeaseReturn,
    index: usize,
}

impl ThreadPool {
    pub(super) const fn range(first: usize, count: usize) -> Self {
        assert!(count <= WORDS * BITS && first.checked_add(count).is_some());
        let mut words = [const { ThreadBitmapWord { available: AtomicU64::new(0), draining: AtomicU64::new(0) } }; WORDS];
        let mut i = 0;
        while i * BITS < count {
            let remaining = count - i * BITS;
            let mask = u64::MAX >> BITS.saturating_sub(remaining);
            words[i].available = AtomicU64::new(mask);
            i += 1;
        }
        Self { first, endpoints: &[], words }
    }

    pub(super) const fn mapped(endpoints: &'static [usize]) -> Self {
        Self { endpoints, ..Self::range(0, endpoints.len()) }
    }

    fn endpoint(&self, ordinal: usize) -> usize {
        if self.endpoints.is_empty() { self.first + ordinal } else { self.endpoints[ordinal] }
    }

    pub(super) fn reclaim(&self, mut drained: impl FnMut(usize) -> bool) {
        for (i, word) in self.words.iter().enumerate() {
            let mut pending = word.draining.swap(0, Ordering::AcqRel);
            let mut retry = 0;
            while pending != 0 {
                let index = pending.trailing_zeros() as usize;
                let bit = 1 << index;
                pending &= !bit;
                if drained(self.endpoint(i * BITS + index)) { word.available.fetch_or(bit, Ordering::Release); }
                else { retry |= bit; }
            }
            if retry != 0 { word.draining.fetch_or(retry, Ordering::Release); }
        }
    }

    pub(super) fn acquire(&self) -> Option<ThreadLease<'_>> {
        self.words.iter().enumerate().find_map(|(i, word)| {
            let previous = word.available.fetch_update(Ordering::Acquire, Ordering::Relaxed, |bits| {
                bits.checked_sub(1).map(|remaining| bits & remaining)
            }).ok()?;
            Some(ThreadLease { pool: self, on_drop: LeaseReturn::Available, index: i * BITS + previous.trailing_zeros() as usize })
        })
    }
}

impl ThreadLease<'_> {
    fn word(&self) -> &ThreadBitmapWord { &self.pool.words[self.index / BITS] }
    fn bit(&self) -> u64 { 1 << (self.index % BITS) }
    pub(super) fn defer(mut self) {
        self.on_drop = LeaseReturn::Draining;
    }

    pub(super) fn ordinal(&self) -> usize { self.index }
    pub(super) fn index(&self) -> usize { self.pool.endpoint(self.index) }
}

impl Drop for ThreadLease<'_> {
    fn drop(&mut self) {
        let target = match self.on_drop {
            LeaseReturn::Available => &self.word().available,
            LeaseReturn::Draining => &self.word().draining,
        };
        target.fetch_or(self.bit(), Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_endpoint_bank_keep_dense_context_indices() {
        let pool = ThreadPool::mapped(&[2, 75, 190]);
        let leases: Vec<_> = (0..3).map(|_| pool.acquire().unwrap()).collect();
        assert_eq!((leases[1].ordinal(), leases[1].index()), (1, 75));
        for lease in leases { lease.defer(); }
        pool.reclaim(|endpoint_index| endpoint_index == 190);
        assert_eq!(pool.acquire().unwrap().ordinal(), 2);
    }

    #[test]
    fn endpoint_index_numbers_are_independent_of_pool_bits() {
        let pool = ThreadPool::range(100, WORDS * BITS);
        let mut leases: Vec<_> = (0..WORDS * BITS).map(|_| pool.acquire().unwrap()).collect();
        assert_eq!(leases[0].index(), 100);
        assert_eq!(leases[63].index(), 163);
        leases.swap_remove(63).defer();
        if WORDS > 1 { leases.swap_remove(63).defer(); }
        assert!(pool.acquire().is_none());
        pool.reclaim(|endpoint_index| endpoint_index == 163);
        let recovered = pool.acquire().unwrap();
        assert_eq!(recovered.index(), 163);
        assert!(pool.acquire().is_none());
        if WORDS > 1 {
            pool.reclaim(|_| true);
            assert_eq!(pool.acquire().unwrap().index(), 100 + WORDS * BITS - 1);
        }
    }

    #[test]
    fn retiring_context_is_unavailable_until_its_reply_is_drained() {
        let pool = ThreadPool::range(7, 1);
        pool.acquire().unwrap().defer();
        pool.reclaim(|_| false);
        assert!(pool.acquire().is_none());
        pool.reclaim(|endpoint_index| endpoint_index == 7);
        let lease = pool.acquire().unwrap();
        assert_eq!(lease.index(), 7);
        assert!(pool.acquire().is_none());
    }

    #[test]
    fn exhaust_and_reuse_during_concurrent_allocation() {
        let mask = 0x1ff << 4;
        let pool = ThreadPool::range(4, 9);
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
        assert_eq!(pool.words[0].available.load(Ordering::Acquire) << 4, mask);
    }
}
