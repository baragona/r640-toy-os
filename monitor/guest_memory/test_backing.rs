// SPDX-License-Identifier: GPL-2.0-only
// Host-test RAM backing: lazily allocated, page-aligned memory standing in for firmware-reserved guest RAM.
// Each host-side VM fixture needs independently owned, page-aligned RAM.
// Allocate it on first use so the aggregate fixtures fit the host linker's reach.
use super::{AtomicU8, MEMORY_BANK_BASE, LINUX_END, PAGE};
use std::sync::OnceLock;

// Keep the following JIT backing page-aligned, as in the firmware image.
#[repr(align(4096))]
pub(super) struct TestBacking(OnceLock<Box<[AtomicU8]>>);

impl TestBacking {
    pub(super) const fn new() -> Self { Self(OnceLock::new()) }
}

impl core::ops::Deref for TestBacking {
    type Target = [AtomicU8];

    fn deref(&self) -> &Self::Target {
        let len = LINUX_END - MEMORY_BANK_BASE;
        let bytes = self.0.get_or_init(|| {
            let mut bytes = Vec::new();
            bytes.resize_with(len + PAGE - 1, || AtomicU8::new(0));
            bytes.into_boxed_slice()
        });
        let start = bytes.as_ptr().align_offset(PAGE);
        &bytes[start..start + len]
    }
}
