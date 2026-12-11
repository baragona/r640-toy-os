// SPDX-License-Identifier: GPL-2.0-only
//! Small shared anonymous mappings for prefork workloads. Only fork can copy
//! a frame reference to another address space. No frame has an executable alias.
use super::{AtomicU8, EptLeaf, GuestPage, LeafTable, OwnedPage, Ram, PAGE, STACK_TOP};
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};

const SLOTS: usize = 8;
const FRAMES: usize = if super::super::channel::PREFORK { SLOTS * super::MEMORY_BANKS } else { 0 };
#[repr(C, align(4096))]
pub(super) struct Frame([AtomicU8; PAGE]);
impl Frame { pub(super) fn address(&self) -> u64 { self.0.as_ptr() as u64 } }
static DATA: [Frame; FRAMES] = [const { Frame([const { AtomicU8::new(0) }; PAGE]) }; FRAMES];
static REFERENCES: [AtomicU8; FRAMES] = [const { AtomicU8::new(0) }; FRAMES];

pub(super) struct Mappings {
    pub table: LeafTable,
    // Zero means absent. Live values are one-based frame indexes.
    frames: [AtomicU8; SLOTS],
}
impl Mappings {
    pub const fn empty() -> Self {
        Self { table: LeafTable::empty(), frames: [const { AtomicU8::new(0) }; SLOTS] }
    }
    fn frame(&self, slot: usize) -> Option<usize> {
        usize::from(self.frames.get(slot)?.load(Acquire)).checked_sub(1)
    }
    pub fn bytes(&self, addr: usize, len: usize) -> Option<&'static [AtomicU8]> {
        let offset = addr.checked_sub(STACK_TOP)?;
        let frame = self.frame(offset / PAGE)?;
        let start = offset % PAGE;
        DATA.get(frame)?.0.get(start..start.checked_add(len)?)
    }
    fn protect(&self, ram: &Ram, slot: usize, prot: u8) {
        let page = STACK_TOP + slot * PAGE;
        let pte = match prot { 1 => GuestPage::Read, 3 => GuestPage::Write, _ => GuestPage::Absent };
        let leaf = match (self.frame(slot), prot) {
            (Some(frame), 1 | 3) => OwnedPage::shared_data(&DATA[frame], prot == 3),
            _ => EptLeaf::EMPTY,
        };
        self.table.0[slot].set(leaf);
        ram.word(super::guest_pte_address(page), pte.encode(page));
        ram.1[page / PAGE].store(prot, Relaxed);
        ram.mapping_changed();
    }
    fn install(&self, ram: &Ram, slot: usize, frame: usize, prot: u8) {
        self.frames[slot].store((frame + 1) as u8, Release);
        self.protect(ram, slot, prot);
    }
    fn remove(&self, ram: &Ram, slot: usize) {
        if let Some(frame) = self.frame(slot) {
            self.protect(ram, slot, 0);
            self.frames[slot].store(0, Release);
            REFERENCES[frame].fetch_sub(1, AcqRel);
        }
    }
    pub fn clear(&self, ram: &Ram) {
        for slot in 0..SLOTS { self.remove(ram, slot); }
    }
    pub fn inherit(&self, ram: &Ram, child: &Ram, target: &Self) {
        target.clear(child);
        for slot in 0..SLOTS {
            if let Some(frame) = self.frame(slot) {
                // Both tasks are stopped, and the source mapping holds a reference.
                REFERENCES[frame].fetch_add(1, AcqRel);
                target.install(child, slot, frame, ram.1[STACK_TOP / PAGE + slot].load(Relaxed));
            }
        }
    }
    pub fn allocate(&self, ram: &Ram, len: usize, prot: u64) -> Result<usize, i32> {
        if len == 0 || !matches!(prot, 0 | 1 | 3) { return Err(22); }
        if len > PAGE { return Err(12); }
        let slot = (0..SLOTS).find(|&s| self.frame(s).is_none()).ok_or(12)?;
        let frame = REFERENCES.iter().position(|n| n.compare_exchange(0, 1, AcqRel, Relaxed).is_ok()).ok_or(12)?;
        for byte in &DATA[frame].0 { byte.store(0, Relaxed); }
        self.install(ram, slot, frame, prot as u8);
        Ok(STACK_TOP + slot * PAGE)
    }
    pub fn change(&self, ram: &Ram, addr: usize, len: usize, prot: Option<u8>) -> Result<(), i32> {
        if addr % PAGE != 0 || len == 0 || !matches!(prot, None | Some(0 | 1 | 3)) { return Err(22); }
        let slot = (addr - STACK_TOP) / PAGE;
        if len > PAGE || self.frame(slot).is_none() { return Err(12); }
        match prot { None => self.remove(ram, slot), Some(p) => self.protect(ram, slot, p) }
        Ok(())
    }
}
