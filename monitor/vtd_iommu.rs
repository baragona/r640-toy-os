#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Intel VT-d IOMMU driver: confines the NIC's DMA to granted guest pages.
// VT-d legacy root/context mode, four-level second-level translation. Configure
// exactly the DRHD covering the NIC. Unmapped pages and interrupt entries fault.
use super::dma_grant::DmaPages;
use super::guest_memory::{PageTable, PAGE};

#[derive(Clone, Copy)]
pub(crate) enum DmaAccess {
    Read,
    Write,
    ReadWrite,
}
const ZERO_LENGTH_READ: u64 = 1 << 22;
pub(crate) fn supports_write_only(regs: &MmioWindow) -> Option<bool> {
    Some(regs.r64(CAP)? & ZERO_LENGTH_READ != 0)
}
use crate::mmio::MmioWindow;
use core::sync::atomic::{fence, AtomicU32, Ordering};

// VT-d legacy-mode register offsets in bytes from the remapping unit base.
const CAP: usize = 0x08;
const ECAP: usize = 0x10;
const GCMD: usize = 0x18;
const GSTS: usize = 0x1c;
const RTADDR: usize = 0x20;
const IQT: usize = 0x88;
const IQA: usize = 0x90;
const IRTA: usize = 0xb8;

fn wait(regs: &MmioWindow, bit: u32, set: bool) -> Option<()> {
    for _ in 0..1_000_000 {
        if (regs.r32(GSTS)? & bit != 0) == set {
            return Some(());
        }
        core::hint::spin_loop();
    }
    None
}
fn cmd(regs: &MmioWindow, value: u32, bit: u32) -> Option<()> {
    regs.w32(GCMD, value)?;
    wait(regs, bit, true)
}
pub(crate) struct DmaDomain {
    root: PageTable,
    context: PageTable,
    l4: PageTable,
    l3: PageTable,
    l2: PageTable,
    l1: PageTable,
    irq: PageTable,
    queue: PageTable,
    complete: AtomicU32,
}
impl DmaDomain {
    pub(crate) const fn new() -> Self {
        Self {
            root: PageTable::empty(),
            context: PageTable::empty(),
            l4: PageTable::empty(),
            l3: PageTable::empty(),
            l2: PageTable::empty(),
            l1: PageTable::empty(),
            irq: PageTable::empty(),
            queue: PageTable::empty(),
            complete: AtomicU32::new(0),
        }
    }
    fn map(
        &mut self,
        bdf: u16,
        base: usize,
        pages: &DmaPages,
        access: &[DmaAccess],
        cap: u64,
    ) -> Option<()> {
        let first = base / PAGE;
        let end = first.checked_add(access.len())?;
        if base % PAGE != 0
            || pages.frames().len() != access.len()
            || end > self.l1.0.len()
            || (cap & ZERO_LENGTH_READ == 0 && access.iter().any(|p| matches!(p, DmaAccess::Write)))
            || self.root.0.iter().any(|entry| *entry != 0)
        {
            return None;
        }
        self.root.0[usize::from(bdf >> 8) * 2] = self.context.addr() | 1;
        let entry = usize::from(bdf & 255) * 2;
        self.context.0[entry] = self.l4.addr() | 1;
        self.context.0[entry + 1] = (1 << 8) | 2;
        self.l4.0[0] = self.l3.addr() | 3;
        self.l3.0[0] = self.l2.addr() | 3;
        self.l2.0[0] = self.l1.addr() | 3;
        for ((leaf, frame), permission) in self.l1.0[first..end]
            .iter_mut()
            .zip(pages.frames())
            .zip(access)
        {
            // Without zero-length read support a DMA write buffer also needs read permission.
            let bits = match permission {
                DmaAccess::Read => 1,
                DmaAccess::Write => 2,
                DmaAccess::ReadWrite => 3,
            };
            *leaf = frame | bits;
        }
        Some(())
    }
    pub(crate) fn install(
        &mut self,
        r: MmioWindow,
        bdf: u16,
        base: usize,
        pages: DmaPages,
        access: &[DmaAccess],
    ) -> Option<()> {
        let cap = r.r64(CAP)?;
        let ecap = r.r64(ECAP)?;
        const SET_ROOT_TABLE: u32 = 1 << 30;
        const FLUSH_WRITE_BUFFER: u32 = 1 << 27;
        const SET_INTERRUPT_TABLE: u32 = 1 << 24;
        const COMPATIBILITY_INTERRUPTS: u32 = 1 << 23;
        const QI: u32 = 1 << 26;
        const TE: u32 = 1 << 31;
        const IR: u32 = 1 << 25;
        if cap & (1 << 10) == 0 || ecap & 0xb != 0xb {
            return None;
        }
        // Do not replace a live firmware DMA/interrupt domain.
        if r.r32(GSTS)? & (QI | TE | IR) != 0 {
            return None;
        }
        self.map(bdf, base, &pages, access, cap)?;
        // Global context-cache, IOTLB and interrupt-entry invalidations, followed
        // by a write-completion descriptor. No requester has bus mastering yet.
        self.queue.0[0] = 0x11;
        self.queue.0[2] = 0x12 | ((cap >> 54) & 1) << 6 | ((cap >> 55) & 1) << 7;
        self.queue.0[4] = 4;
        self.queue.0[6] = (1 << 32) | (1 << 5) | 5;
        self.queue.0[7] = self.complete.as_ptr() as u64;
        fence(Ordering::SeqCst);
        if cap & (1 << 4) != 0 {
            r.w32(GCMD, FLUSH_WRITE_BUFFER)?;
            wait(&r, FLUSH_WRITE_BUFFER, false)?;
        }
        r.w64(RTADDR, self.root.addr())?;
        cmd(&r, SET_ROOT_TABLE, SET_ROOT_TABLE)?;
        r.w64(IQT, 0)?;
        r.w64(IQA, self.queue.addr())?;
        cmd(&r, QI, QI)?;
        r.w64(IRTA, self.irq.addr())?; // two empty interrupt-remapping entries
        cmd(&r, QI | SET_INTERRUPT_TABLE, SET_INTERRUPT_TABLE)?;
        r.w64(IQT, 64)?;
        for _ in 0..1_000_000 {
            if self.complete.load(Ordering::Acquire) == 1 {
                break;
            }
            core::hint::spin_loop();
        }
        if self.complete.load(Ordering::Acquire) != 1 {
            return None;
        }
        cmd(&r, QI | IR, IR)?;
        wait(&r, COMPATIBILITY_INTERRUPTS, false)?; // block compatibility-format interrupts
        cmd(&r, QI | IR | TE, TE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest_memory::{GuestRam, DMA};
    #[test]
    fn only_assigned_requester_and_dma_pages_are_present() {
        static RAM: GuestRam = GuestRam::new();
        let mut domain = DmaDomain::new();
        let bdf = 0x1900;
        let pages = RAM.dma_pages(DMA, 17 * PAGE).unwrap();
        let mut access = [DmaAccess::Read; 17];
        access[0] = DmaAccess::ReadWrite;
        access[1..9].fill(DmaAccess::Write);
        assert!(domain.map(bdf, DMA, &pages, &access[1..], 0).is_none());
        assert!(domain.map(bdf, usize::MAX, &pages, &access, 0).is_none());
        assert!(domain.map(bdf, DMA, &pages, &access, 0).is_none());
        assert!(domain.root.0.iter().all(|e| *e == 0));
        domain
            .map(bdf, DMA, &pages, &access, ZERO_LENGTH_READ)
            .unwrap();
        assert_eq!(domain.root.0.iter().filter(|e| **e != 0).count(), 1);
        assert_eq!(domain.root.0[2 * 0x19], domain.context.addr() | 1);
        for (f, entry) in domain.context.0.chunks_exact(2).enumerate() {
            if f == 0 {
                assert_eq!(entry, &[domain.l4.addr() | 1, 258]);
            } else {
                assert_eq!(entry, &[0, 0]);
            }
        }
        for (i, entry) in domain.l1.0.iter().copied().enumerate() {
            let perms = match (i * PAGE).checked_sub(DMA).map(|off| off / PAGE) {
                Some(0) => 3,
                Some(1..=8) => 2,
                Some(9..=16) => 1,
                _ => 0,
            };
            assert_eq!(
                entry,
                if perms == 0 {
                    0
                } else {
                    RAM.physical(i * PAGE).unwrap() | perms
                }
            );
        }
        assert!(domain.irq.0.iter().all(|entry| *entry == 0));
    }
}
