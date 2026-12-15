// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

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

    // The callback checks the actual address and bitset, returning the
    // remaining wait address or None after cancellation, timeout or wake.
    // Rebuild the filter only after a full scan. Early return must preserve
    // every unseen wait, including collisions with the last wake.
    pub fn wake(&mut self, addr: usize, max: u32,
        mut visit: impl FnMut(usize) -> (bool, Option<usize>)) -> u64 {
        if self.buckets & bucket(addr) == 0 { return 0; }
        let mut remaining = 0;
        let mut woke = 0;
        for &slot in &self.order {
            if woke == max { return u64::from(woke); }
            let (hit, pending) = visit(usize::from(slot));
            woke += u32::from(hit);
            if let Some(key) = pending { remaining |= bucket(key); }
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
    assert_eq!(queue.wake(a + 4, 1, |_| panic!("absent address scanned")), 0);
    assert_eq!(queue.wake(a, 1, |i| (i == 0, None)), 1);
    assert_eq!(queue.wake(b, 2, |i| (i == 1, None)), 1);
    assert_eq!(queue.wake(a, 1, |_| panic!("empty queue scanned")), 0);
}
