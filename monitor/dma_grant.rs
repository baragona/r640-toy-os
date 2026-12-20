#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
use super::guest_memory::PAGE;

// A DMA grant covers contiguous pinned bytes belonging to one VM. The
// constructor lives on Ram, which resolves the complete backing slice.
pub(crate) struct DmaPages<'a> {
    bytes: &'a [core::sync::atomic::AtomicU8],
}
impl super::guest_memory::GuestRam {
    pub(crate) fn dma_pages(&self, guest: usize, len: usize) -> Option<DmaPages<'_>> {
        if len == 0 || len % PAGE != 0 || guest % PAGE != 0 {
            return None;
        }
        let bytes = self.low_bytes(guest, len)?;
        (bytes.as_ptr() as usize % PAGE == 0).then_some(DmaPages { bytes })
    }
}
impl DmaPages<'_> {
    pub(crate) fn frames(&self) -> impl ExactSizeIterator<Item = u64> + '_ {
        self.bytes
            .chunks_exact(PAGE)
            .map(|page| page.as_ptr() as u64)
    }
}
