// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

// Diagnostic ABI consumed by diagnostics/syscall_exits.py. Monitor memory
// only. Each vCPU owns one page for the boot, even if its process changes.
const NUMBERS: usize = 504;
#[repr(C, align(4096))]
pub struct Page {
    vm: AtomicU64,
    other: AtomicU64,
    helpers: [AtomicU64; 5],
    cr3: AtomicU64,
    calls: [AtomicU64; NUMBERS],
}
const _: () = assert!(core::mem::size_of::<Page>() == 4096);

impl Page {
    pub const fn new() -> Self {
        Self {
            vm: AtomicU64::new(0),
            other: AtomicU64::new(0),
            helpers: [const { AtomicU64::new(0) }; 5],
            cr3: AtomicU64::new(0),
            calls: [const { AtomicU64::new(0) }; NUMBERS],
        }
    }

    pub fn bind(&self, vm: usize) { self.vm.store(vm as u64, Relaxed); }

    pub fn syscall(&self, nr: u64) {
        let counter = self.calls.get(nr as usize).unwrap_or(&self.other);
        Self::increment(counter);
    }

    pub fn control_register(&self, qualification: u64) {
        // Bits 3:0 identify the CR. Bits 5:4 distinguish MOV to/from CR from CLTS/LMSW.
        if qualification & 0xf == 3 && qualification & 0x30 <= 0x10 {
            Self::increment(&self.cr3);
        }
    }

    pub fn helper(&self, leaf: u64) {
        use super::shim_syscalls::{CLOCK_SAMPLE, COPY_OUT, EXCHANGE_RECORD, EXCHANGE_WORD};
        let index = match u32::try_from(leaf).ok() {
            Some(CLOCK_SAMPLE) => 0,
            Some(COPY_OUT) => 1,
            Some(EXCHANGE_RECORD) => 2,
            Some(EXCHANGE_WORD) => 3,
            _ => 4,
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
    let pages = [Page::new(), Page::new()];
    let p = &pages[0];
    p.bind(4);
    for q in [3, 0x713, 0, 4, 8, 0x23, 0x33] { p.control_register(q); }
    assert_eq!(p.cr3.load(Relaxed), 2);
    assert_eq!(core::mem::offset_of!(Page, cr3), 56);
    for nr in [0, 0, 503, 504, u64::MAX] { p.syscall(nr); }
    p.helper(u64::from(super::shim_syscalls::CLOCK_SAMPLE));
    p.helper(u64::MAX);
    assert_eq!(p.vm.load(Relaxed), 4);
    assert_eq!(p.calls[0].load(Relaxed), 2);
    assert_eq!(p.calls[503].load(Relaxed), 1);
    assert_eq!(p.other.load(Relaxed), 2);
    assert_eq!(p.helpers[0].load(Relaxed), 1);
    assert_eq!(p.helpers[4].load(Relaxed), 1);
    assert_eq!(pages[1].calls[0].load(Relaxed), 0);
    assert_eq!(core::mem::offset_of!(Page, calls), 64);
}
