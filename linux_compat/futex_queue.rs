// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

#[derive(Clone, Copy)]
pub struct Wait {
    pub addr: usize,
    pub bits: u32,
    pub deadline: Option<(u64, u64)>,
    pub timeout_result: i64,
}

impl Wait {
    // Outer None means the clock failed. Inner None keeps the thread asleep.
    pub fn expired(self, millis: impl FnOnce(u64) -> Option<u64>) -> Option<Option<i64>> {
        let Some((clock, end)) = self.deadline else { return Some(None) };
        Some((millis(clock)? >= end).then_some(self.timeout_result))
    }
}

// Registration and wake run under the same thread-group lock. The bitmap
// can prove absence only inside that critical section. It is never a hint
// for bypassing synchronization between a guest and the monitor.
pub struct FutexQueue<const N: usize> {
    order: [(u8, u8); N],
    len: usize,
    buckets: u64,
}

fn bucket(addr: usize) -> u8 {
    (((addr >> 2) ^ (addr >> 12)) & 63) as u8
}

impl<const N: usize> FutexQueue<N> {
    pub const fn new() -> Self {
        assert!(N <= 256);
        Self { order: [(0, 0); N], len: 0, buckets: 0 }
    }

    pub fn enqueue(&mut self, slot: usize, addr: usize) {
        if slot >= N { return; }
        // A timed-out or interrupted slot may still be in the queue.
        if let Some(i) = self.order[..self.len].iter().position(|&(n, _)| usize::from(n) == slot) {
            self.order[i..self.len].rotate_left(1);
        } else {
            self.len += 1;
        }
        let key = bucket(addr);
        self.order[self.len - 1] = (slot as u8, key);
        self.buckets |= 1 << key;
    }

    pub fn wake<T>(&mut self, addr: usize, max: u32, bits: u32, slots: &mut [T; N],
        mut wait: impl FnMut(&mut T) -> &mut Option<Wait>) -> u64 {
        let key = bucket(addr);
        if max == 0 || self.buckets & (1 << key) == 0 { return 0; }
        let mut remaining = 0;
        let mut woke = 0;
        let mut kept = 0;
        for i in 0..self.len {
            // Avoid touching unrelated thread contexts. Their stale entries
            // can wait for a matching wake or the next enqueue of that slot.
            let (slot, tag) = self.order[i];
            if tag == key {
                let entry = wait(&mut slots[usize::from(slot)]);
                let Some(w) = *entry else { continue };
                if w.bits == 0 { continue; }
                if woke < max && w.addr == addr && w.bits & bits != 0 {
                    *entry = None;
                    woke += 1;
                    continue;
                }
            }
            self.order[kept] = (slot, tag);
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
    let waiter = |addr| Some(Wait { addr, bits: 2, deadline: None, timeout_result: -110 });
    let mut slots = [waiter(a), waiter(b), None];
    assert_eq!(queue.wake(a + 4, 1, 2, &mut slots, |_| panic!("absent address scanned")), 0);
    assert_eq!(queue.wake(a, 1, 1, &mut slots, |s| s), 0);
    assert_eq!(queue.wake(a, 1, 2, &mut slots, |s| s), 1);
    assert!(slots[0].is_none() && slots[1].is_some());
    assert_eq!(queue.wake(b, 2, 2, &mut slots, |s| s), 1);
    assert_eq!(queue.wake(a, 1, 2, &mut slots, |_| panic!("empty queue scanned")), 0);
}

#[test]
fn wait_deadline_uses_selected_clock_and_preserves_errors() {
    let mut wait = Wait { addr: 4, bits: 1, deadline: None, timeout_result: -110 };
    assert_eq!(wait.expired(|_| panic!()), Some(None));
    wait.deadline = Some((1, 42));
    assert_eq!(wait.expired(|_| None), None);
    assert_eq!(wait.expired(|_| Some(41)), Some(None));
    assert_eq!(wait.expired(|clock| Some(clock + 41)), Some(Some(-110)));
}

#[test]
fn partial_wake_only_visits_queued_slots_and_preserves_requeue_order() {
    let mut queue = FutexQueue::<64>::new();
    let mut slots = [None; 64];
    for slot in [7, 42, 3, 63, 7] {
        slots[slot] = Some(Wait { addr: 4, bits: 1, deadline: None, timeout_result: -110 });
        queue.enqueue(slot, 4);
    }
    slots[3] = None; // timeout
    for (expected, visits) in [(42, 4), (63, 2), (7, 1)] {
        let mut scanned = 0;
        assert_eq!(queue.wake(4, 1, 1, &mut slots, |s| { scanned += 1; s }), 1);
        assert_eq!(scanned, visits);
        assert!(slots[expected].is_none());
    }
}

#[test]
fn wake_skips_unrelated_contexts_after_a_slot_changes_bucket() {
    let mut queue = FutexQueue::<2>::new();
    let mut slots = [None; 2];
    for (slot, addr) in [(0, 4), (1, 4), (0, 8)] {
        slots[slot] = Some(Wait { addr, bits: 1, deadline: None, timeout_result: -110 });
        queue.enqueue(slot, addr);
    }
    for addr in [4, 8] {
        assert_eq!(queue.wake(addr, 1, 1, &mut slots, |wait| {
            assert_eq!(wait.unwrap().addr, addr);
            wait
        }), 1);
    }
}
