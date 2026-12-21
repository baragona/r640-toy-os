// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Futex wait queue for a Linux VM's threads: hashed buckets, timeouts and
// wake/requeue under the group lock.

#[derive(Clone, Copy)]
pub enum ThreadWait {
    Futex { addr: usize, bits: u32, deadline: Option<(u64, u64)> },
    Sleep { clock: u64, end: u64 },
    Interrupted,
}

impl ThreadWait {
    pub fn deadline(self) -> Option<(u64, u64)> {
        match self {
            Self::Futex { deadline, .. } => deadline,
            Self::Sleep { clock, end } => Some((clock, end)),
            Self::Interrupted => None,
        }
    }

    // Outer None means the clock failed. Inner None keeps the thread asleep.
    pub fn expired(self, millis: impl FnOnce(u64) -> Option<u64>) -> Option<Option<i64>> {
        let result = match self {
            Self::Interrupted => return Some(Some(-4)),
            Self::Sleep { .. } => 0,
            Self::Futex { .. } => -110,
        };
        let Some((clock, end)) = self.deadline() else { return Some(None) };
        Some((millis(clock)? >= end).then_some(result))
    }
}

// The bitmap is private to the group lock. Threads::call publishes a
// conservative byte per bucket before sampling the user word.
pub struct FutexQueue<const N: usize> {
    order: [(u8, u8); N],
    len: usize,
    buckets: u64,
    last_wake: [bool; N],
}

pub const WORD_SHIFT: usize = 2;
pub const PAGE_SHIFT: usize = 12;
pub const BUCKETS: usize = u64::BITS as usize;
pub fn bucket(addr: usize) -> u8 {
    (((addr >> WORD_SHIFT) ^ (addr >> PAGE_SHIFT)) & (BUCKETS - 1)) as u8
}

impl<const N: usize> FutexQueue<N> {
    pub const fn new() -> Self {
        assert!(N <= u8::MAX as usize);
        Self { order: [(0, 0); N], len: 0, buckets: 0, last_wake: [false; N] }
    }

    // Caller holds the same lock from the futex word comparison through
    // registration. A missing slot must never look like a successful wait.
    pub fn apply<T>(&mut self, thread_index: usize, addr: usize, request: super::FutexRequest,
        waiters: &mut [T; N], mut wait: impl FnMut(&mut T) -> &mut Option<ThreadWait>) -> Option<u64> {
        match request {
            super::FutexRequest::Wake { count, bits } => Some(self.wake(addr, count, bits, waiters, wait)),
            super::FutexRequest::Wait { bits, deadline } => {
                let entry = wait(waiters.get_mut(thread_index)?);
                self.enqueue(thread_index, addr);
                *entry = Some(ThreadWait::Futex { addr, bits, deadline });
                Some(0)
            }
        }
    }

    fn enqueue(&mut self, thread_index: usize, addr: usize) {
        let key = bucket(addr);
        // A timed-out or interrupted slot may still be in the queue.
        if let Some(i) = self.order[..self.len].iter().position(|&(n, _)| usize::from(n) == thread_index) {
            let old = self.order[i].1;
            self.order[i..self.len].rotate_left(1);
            // Another waiter may still occupy the old hash bucket.
            if old != key && !self.order[..self.len - 1].iter().any(|&(_, tag)| tag == old) {
                self.buckets &= !(1 << old);
            }
        } else {
            self.len += 1;
        }
        self.order[self.len - 1] = (thread_index as u8, key);
        self.buckets |= 1 << key;
    }

    pub fn occupied(&self, key: u8) -> bool { self.buckets & (1 << key) != 0 }

    // Valid until the next wake under the same group lock. Logical slots
    // map directly to queue entries only for dedicated thread contexts.
    pub fn last_wake(&self) -> impl Iterator<Item = usize> + '_ {
        self.last_wake.iter().enumerate().filter_map(|(i, &woken)| woken.then_some(i))
    }

    pub fn wake<T>(&mut self, addr: usize, max: u32, bits: u32, waiters: &mut [T; N],
        mut wait: impl FnMut(&mut T) -> &mut Option<ThreadWait>) -> u64 {
        let key = bucket(addr);
        self.last_wake.fill(false);
        if max == 0 || self.buckets & (1 << key) == 0 { return 0; }
        let mut remaining = 0;
        let mut woke = 0;
        let mut kept = 0;
        for i in 0..self.len {
            // Avoid touching unrelated thread contexts. Their stale entries
            // can wait for a matching wake or the next enqueue of that slot.
            let (thread_index, tag) = self.order[i];
            if woke < max && tag == key {
                let index = usize::from(thread_index);
                let entry = wait(waiters.get_mut(index).expect("queued thread must belong to this group"));
                let Some(ThreadWait::Futex { addr: target, bits: mask, .. }) = *entry else { continue };
                if target == addr && mask & bits != 0 {
                    *entry = None;
                    *self.last_wake.get_mut(index).expect("wake array has one entry per thread") = true;
                    woke += 1;
                    continue;
                }
            }
            self.order[kept] = (thread_index, tag);
            kept += 1;
            remaining |= 1 << tag;
        }
        self.len = kept;
        self.buckets = remaining;
        u64::from(woke)
    }
}

#[test]
fn futex_filter_skips_absent_addresses_and_preserves_collisions() {
    let mut queue = FutexQueue::<3>::new();
    let a = 4096;
    let b = a + 256;
    assert_eq!(bucket(a), bucket(b));
    queue.enqueue(0, a);
    queue.enqueue(1, b);
    let waiter = |addr| Some(ThreadWait::Futex { addr, bits: 2, deadline: None });
    let mut waiters = [waiter(a), waiter(b), None];
    assert_eq!(queue.wake(a + 4, 1, 2, &mut waiters, |_| panic!("absent address scanned")), 0);
    assert_eq!(queue.wake(a, 1, 1, &mut waiters, |s| s), 0);
    assert_eq!(queue.wake(a, 1, 2, &mut waiters, |s| s), 1);
    assert!(waiters[0].is_none() && waiters[1].is_some());
    assert_eq!(queue.wake(b, 2, 2, &mut waiters, |s| s), 1);
    assert_eq!(queue.wake(a, 1, 2, &mut waiters, |_| panic!("empty queue scanned")), 0);
}

#[test]
fn wait_deadline_uses_selected_clock_and_preserves_errors() {
    let wait = ThreadWait::Futex { addr: 4, bits: 1, deadline: None };
    assert_eq!(wait.expired(|_| panic!()), Some(None));
    let wait = ThreadWait::Futex { addr: 4, bits: 1, deadline: Some((1, 42)) };
    assert_eq!(wait.expired(|_| None), None);
    assert_eq!(wait.expired(|_| Some(41)), Some(None));
    assert_eq!(wait.expired(|clock| Some(clock + 41)), Some(Some(-110)));
}

#[test]
fn wakes_distinguish_threads_in_different_machine_words() {
    let mut queue = FutexQueue::<253>::new();
    let mut waiters = [None; 253];
    for index in [1, 65, 252] {
        waiters[index] = Some(ThreadWait::Futex { addr: 4, bits: 1, deadline: None });
        queue.enqueue(index, 4);
    }
    assert_eq!(queue.wake(4, 2, 1, &mut waiters, |s| s), 2);
    assert!(queue.last_wake().eq([1, 65]));
    assert_eq!(queue.wake(4, 2, 1, &mut waiters, |s| s), 1);
    assert!(queue.last_wake().eq([252]));
}

#[test]
fn partial_wake_only_visits_queued_entries_and_preserves_requeue_order() {
    let mut queue = FutexQueue::<64>::new();
    let mut waiters = [None; 64];
    for thread_index in [7, 42, 3, 63, 7] {
        waiters[thread_index] = Some(ThreadWait::Futex { addr: 4, bits: 1, deadline: None });
        queue.enqueue(thread_index, 4);
    }
    waiters[3] = None; // timeout
    // Stop at the wake quota. The second scan skips the expired slot first.
    for (expected, visits) in [(42, 1), (63, 2), (7, 1)] {
        let mut scanned = 0;
        assert_eq!(queue.wake(4, 1, 1, &mut waiters, |s| { scanned += 1; s }), 1);
        assert_eq!(scanned, visits);
        assert!(queue.last_wake().eq([expected]));
        assert!(waiters[expected].is_none());
    }
}

#[test]
fn wake_skips_unrelated_contexts_after_a_entry_changes_bucket() {
    let mut queue = FutexQueue::<2>::new();
    let mut waiters = [None; 2];
    for (thread_index, addr) in [(0, 4), (1, 4), (0, 8)] {
        waiters[thread_index] = Some(ThreadWait::Futex { addr, bits: 1, deadline: None });
        queue.enqueue(thread_index, addr);
    }
    for addr in [4, 8] {
        assert_eq!(queue.wake(addr, 1, 1, &mut waiters, |wait| {
            assert!(matches!(*wait, Some(ThreadWait::Futex { addr: target, .. }) if target == addr));
            wait
        }), 1);
    }
}

#[test]
fn futex_registration_and_wake_share_the_same_entry() {
    use super::FutexRequest;
    let mut queue = FutexQueue::<1>::new();
    let mut waiters = [None];
    let request = || FutexRequest::Wait { bits: 2, deadline: Some((1, 200)) };
    assert_eq!(queue.apply(1, 4, request(), &mut waiters, |w| w), None);
    assert_eq!(queue.len, 0);
    assert_eq!(queue.apply(0, 4, request(), &mut waiters, |w| w), Some(0));
    assert_eq!(waiters[0].unwrap().expired(|_| Some(199)), Some(None));
    let wake = FutexRequest::Wake { count: 1, bits: 2 };
    assert_eq!(queue.apply(0, 4, wake, &mut waiters, |w| w), Some(1));
    assert!(waiters[0].is_none());
}

#[test]
fn interrupted_waits_need_no_clock_and_stale_wakes_do_not_end_sleep() {
    let mut queue = FutexQueue::<1>::new();
    queue.enqueue(0, 4);
    let mut waiters = [Some(ThreadWait::Sleep { clock: 1, end: 3 })];
    assert_eq!(queue.wake(4, 1, 1, &mut waiters, |w| w), 0);
    assert_eq!(waiters[0].unwrap().expired(|_| Some(3)), Some(Some(0)));
    assert_eq!(ThreadWait::Interrupted.expired(|_| panic!()), Some(Some(-4)));
}

#[test]
fn replacing_waiter_keeps_only_occupied_buckets() {
    let mut queue = FutexQueue::<2>::new();
    let a = 4096;
    let b = a + 4;
    queue.enqueue(0, a);
    queue.enqueue(1, a + 256); // same bucket as a
    queue.enqueue(0, b);
    assert_eq!(queue.buckets, (1 << bucket(a)) | (1 << bucket(b)));
    queue.enqueue(1, b);
    assert_eq!(queue.buckets, 1 << bucket(b));
    assert_eq!(queue.wake(a, 1, 1, &mut [None::<ThreadWait>; 2], |_| panic!("stale bucket scanned")), 0);
}

/// A matching wait needs registration and a second read in the monitor.
/// On wake the fence pairs with registration before consulting the hint.
#[inline]
pub fn private_result(
    flags: u64, expected: u64, mask: u64,
    word: impl FnOnce() -> u32, barrier: impl FnOnce(), hint: impl FnOnce() -> u8,
) -> Option<i64> {
    match flags {
        137 | 138 | 393 if mask & 0xffff_ffff == 0 => None,
        128 | 137 | 393 => (u64::from(word()) != expected & 0xffff_ffff).then_some(-11),
        129 | 138 => {
            barrier();
            (hint() == 0).then_some(0)
        }
        _ => None,
    }
}

#[test]
fn only_unambiguous_private_futex_results_complete_locally() {
    let result = |op, bits, word, hint| private_result(op, 7, bits, || word, || {}, || hint);
    for op in [128, 137, 393] {
        assert_eq!(result(op, 1, 8, 0), Some(-11));
        assert_eq!(result(op, 1, 7, 0), None);
    }
    for op in [129, 138] {
        assert_eq!(result(op, 1, 0, 0), Some(0));
        assert_eq!(result(op, 1, 0, 1), None);
    }
    for op in [0, 1, 137, 138, 393, 394] {
        assert_eq!(result(op, 1 << 32, 8, 0), None);
    }
}
