#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// DMA grant helpers: page-aligned IOMMU table type and conversion of a guest RAM range into host frames for VT-d mapping.
pub const PAGE: usize = 4096;
#[repr(C, align(4096))]
pub struct Table(pub [u64; 512]);
impl Table {
    pub const fn empty() -> Self {
        Self([0; 512])
    }
    pub fn addr(&self) -> u64 {
        self.0.as_ptr() as u64
    }
}

// A DMA grant covers contiguous pinned bytes belonging to one VM. The
// constructor lives on Ram, which resolves the complete backing slice.
pub struct DmaPages<'a> {
    bytes: &'a [core::sync::atomic::AtomicU8],
}
impl super::guest_memory::Ram {
    pub fn dma_pages(&self, guest: usize, len: usize) -> Option<DmaPages<'_>> {
        if len == 0 || len % PAGE != 0 || guest % PAGE != 0 {
            return None;
        }
        let bytes = self.low_bytes(guest, len)?;
        (bytes.as_ptr() as usize % PAGE == 0).then_some(DmaPages { bytes })
    }
}
impl DmaPages<'_> {
    pub fn frames(&self) -> impl ExactSizeIterator<Item = u64> + '_ {
        self.bytes
            .chunks_exact(PAGE)
            .map(|page| page.as_ptr() as u64)
    }
}
