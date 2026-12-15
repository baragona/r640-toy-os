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
    order: [u8; N],
    buckets: u64,
}

fn bucket(addr: usize) -> u64 {
    1 << (((addr >> 2) ^ (addr >> 12)) & 63)
}

impl<const N: usize> FutexQueue<N> {
    pub const fn new() -> Self {
        assert!(N <= 256);
        let mut order = [0; N];
        let mut i = 0;
        while i < N { order[i] = i as u8; i += 1; }
        Self { order, buckets: 0 }
    }

    pub fn enqueue(&mut self, slot: usize, addr: usize) {
        if let Some(i) = self.order.iter().position(|&n| usize::from(n) == slot) {
            self.order[i..].rotate_left(1);
            self.buckets |= bucket(addr);
        }
    }

    // The caller supplies storage only. A partial scan must retain unseen buckets.
    pub fn wake<T>(&mut self, addr: usize, max: u32, bits: u32, slots: &mut [T; N],
        mut wait: impl FnMut(&mut T) -> &mut Option<Wait>) -> u64 {
        if self.buckets & bucket(addr) == 0 { return 0; }
        let mut remaining = 0;
        let mut woke = 0;
        for &slot in &self.order {
            if woke == max { return u64::from(woke); }
            let entry = wait(&mut slots[usize::from(slot)]);
            let Some(w) = *entry else { continue };
            if w.addr == addr && w.bits & bits != 0 {
                *entry = None;
                woke += 1;
            } else if w.bits != 0 {
                remaining |= bucket(w.addr);
            }
        }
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
