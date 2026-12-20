// SPDX-License-Identifier: GPL-2.0-only
// Per-vCPU counters of syscall and other VM exits, read by diagnostics/syscall_exits.py.
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

// Diagnostic ABI consumed by diagnostics/syscall_exits.py. Monitor memory
// only. Each vCPU owns one page for the boot, even if its process changes.
const NUMBERS: usize = 497;
#[repr(C, align(4096))]
pub(crate) struct ExitProfilePage {
    vm: AtomicU64,
    other: AtomicU64,
    helpers: [AtomicU64; 5],
    cr3: AtomicU64,
    calls: [AtomicU64; NUMBERS],
    expired: AtomicU64,
    futex: [AtomicU64; 6],
}
const _: () = assert!(core::mem::size_of::<ExitProfilePage>() == 4096);

impl ExitProfilePage {
    pub(crate) const fn new() -> Self {
        Self {
            vm: AtomicU64::new(0),
            other: AtomicU64::new(0),
            helpers: [const { AtomicU64::new(0) }; 5],
            cr3: AtomicU64::new(0),
            expired: AtomicU64::new(0),
            futex: [const { AtomicU64::new(0) }; 6],
            calls: [const { AtomicU64::new(0) }; NUMBERS],
        }
    }

    pub(crate) fn bind(&self, vm: usize) { self.vm.store(vm as u64, Relaxed); }

    pub(crate) fn syscall(&self, nr: u64) {
        let counter = self.calls.get(nr as usize).unwrap_or(&self.other);
        Self::increment(counter);
    }

    // Subcounts of syscall 202. A queued wait can still time out later.
    pub(crate) fn futex_result(&self, flags: u64, timed: bool, result: u64) {
        let bucket = match (super::guest_kernel_local_syscalls::futex_op(flags), result as i64) {
            (0 | 9, 0) => usize::from(timed),
            (0 | 9, -11) => 2,
            (1 | 10, 0) => 3,
            (1 | 10, n) if n > 0 => 4,
            _ => 5,
        };
        Self::increment(&self.futex[bucket]);
    }

    pub(crate) fn futex_timeout(&self) { Self::increment(&self.expired); }

    pub(crate) fn control_register(&self, qualification: u64) {
        // Bits 3:0 identify the CR. Bits 5:4 distinguish MOV to/from CR from CLTS/LMSW.
        if qualification & 0xf == 3 && qualification & 0x30 <= 0x10 {
            Self::increment(&self.cr3);
        }
    }

    pub(crate) fn helper(&self, leaf: u64) {
        use super::guest_kernel_local_syscalls::{CLOCK_SAMPLE, CopyOp};
        let index = match CopyOp::decode(leaf) {
            None if leaf == u64::from(CLOCK_SAMPLE) => 0,
            Some(CopyOp::Output) => 1,
            // Slot 2 remains reserved for older exchange-record profiles.
            Some(CopyOp::ExchangeWord) => 3,
            None => 4,
        };
        Self::increment(&self.helpers[index]);
    }

    // The scheduler claim serializes writers even when a vCPU migrates.
    fn increment(counter: &AtomicU64) {
        counter.store(counter.load(Relaxed).wrapping_add(1), Relaxed);
    }
}

#[test]
fn independent_vcpus_count_original_numbers_and_helper_exits_separately() {
    let pages = [ExitProfilePage::new(), ExitProfilePage::new()];
    let p = &pages[0];
    p.bind(4);
    for q in [3, 0x713, 0, 4, 8, 0x23, 0x33] { p.control_register(q); }
    assert_eq!(p.cr3.load(Relaxed), 2);
    assert_eq!(core::mem::offset_of!(ExitProfilePage, cr3), 56);
    for nr in [0, 0, 496, 497, u64::MAX] { p.syscall(nr); }
    p.helper(u64::from(super::guest_kernel_local_syscalls::CLOCK_SAMPLE));
    p.helper(u64::MAX);
    assert_eq!(p.vm.load(Relaxed), 4);
    assert_eq!(p.calls[0].load(Relaxed), 2);
    assert_eq!(p.calls[496].load(Relaxed), 1);
    assert_eq!(p.other.load(Relaxed), 2);
    assert_eq!(p.helpers[0].load(Relaxed), 1);
    assert_eq!(p.helpers[4].load(Relaxed), 1);
    assert_eq!(pages[1].calls[0].load(Relaxed), 0);
    assert_eq!(core::mem::offset_of!(ExitProfilePage, calls), 64);
}

#[test]
fn futex_subcounts_do_not_increment_exit_totals() {
    let page = ExitProfilePage::new();
    for (op, timed, result) in [(128, false, 0), (9 | 384, true, 0),
        (0, false, -11i64 as u64), (129, false, 0), (10, false, 3), (2, false, 0)] {
        page.futex_result(op, timed, result);
    }
    page.futex_timeout();
    assert_eq!(page.expired.load(Relaxed), 1);
    assert_eq!(core::mem::offset_of!(ExitProfilePage, expired), 505 * 8);
    assert_eq!(page.futex.each_ref().map(|v| v.load(Relaxed)), [1; 6]);
    assert_eq!(page.calls[202].load(Relaxed), 0);
    assert_eq!(core::mem::offset_of!(ExitProfilePage, futex), 506 * 8);
}
