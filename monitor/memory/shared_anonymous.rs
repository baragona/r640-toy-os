// SPDX-License-Identifier: GPL-2.0-only
//! Bounded shared anonymous mappings for fork-capable images. Only fork can copy
//! a frame reference to another address space. No frame has an executable alias.
use super::{AtomicU8, EptLeaf, GuestPage, LeafTable, OwnedPage, Ram, PAGE, STACK_TOP};
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};

use super::super::channel;
use core::sync::atomic::AtomicU16;

pub(super) const ENABLED: bool = channel::PREFORK || channel::PEER_FORK;
const SLOTS: usize = channel::budget(option_env!("SHARED_MEMORY_PAGES"), 8, STACK_TOP / PAGE);
const FRAMES: usize = if ENABLED { SLOTS * super::MEMORY_BANKS } else { 0 };
const _: () = assert!(FRAMES <= u16::MAX as usize && super::MEMORY_BANKS <= u8::MAX as usize);

#[repr(C, align(4096))]
struct Pool([[AtomicU8; PAGE]; FRAMES]);
static DATA: Pool = Pool([const { [const { AtomicU8::new(0) }; PAGE] }; FRAMES]);
pub(super) struct Frame(usize);
impl Frame { pub(super) fn address(&self) -> u64 { DATA.0[self.0].as_ptr() as u64 } }
static REFERENCES: [AtomicU8; FRAMES] = [const { AtomicU8::new(0) }; FRAMES];

pub(super) struct Mappings {
    pub table: LeafTable,
    // Zero means absent. Live values are one-based frame indexes.
    frames: [AtomicU16; SLOTS],
}
impl Mappings {
    pub const fn empty() -> Self {
        Self { table: LeafTable::empty(), frames: [const { AtomicU16::new(0) }; SLOTS] }
    }
    fn frame(&self, slot: usize) -> Option<usize> {
        usize::from(self.frames.get(slot)?.load(Acquire)).checked_sub(1)
    }
    pub fn bytes(&self, addr: usize, len: usize) -> Option<&'static [AtomicU8]> {
        let offset = addr.checked_sub(STACK_TOP)?;
        let slot = offset / PAGE;
        let frame = self.frame(slot)?;
        // A slice may span pages only when every page is still mapped to
        // the corresponding contiguous frame. Partial unmap can punch holes.
        let pages = (offset % PAGE).checked_add(len)?.div_ceil(PAGE);
        if !(1..pages).all(|i| self.frame(slot + i) == Some(frame + i)) { return None; }
        let start = frame * PAGE + offset % PAGE;
        DATA.0.as_flattened().get(start..start.checked_add(len)?)
    }
    fn protect(&self, ram: &Ram, slot: usize, prot: u8) {
        let page = STACK_TOP + slot * PAGE;
        let pte = match prot { 1 => GuestPage::Read, 3 => GuestPage::Write, _ => GuestPage::Absent };
        let leaf = match (self.frame(slot), prot) {
            (Some(frame), 1 | 3) => OwnedPage::shared_data(&Frame(frame), prot == 3),
            _ => EptLeaf::EMPTY,
        };
        self.table.0[slot].set(leaf);
        ram.word(super::guest_pte_address(page), pte.encode(page));
        ram.1[page / PAGE].store(prot, Relaxed);
        ram.mapping_changed();
    }
    fn install(&self, ram: &Ram, slot: usize, frame: usize, prot: u8) {
        self.frames[slot].store((frame + 1) as u16, Release);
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
        let pages = len.div_ceil(PAGE);
        if pages > SLOTS { return Err(12); }
        let slot = self.frames.windows(pages)
            .position(|run| run.iter().all(|f| f.load(Acquire) == 0)).ok_or(12)?;
        // Claim the entire run before publishing any translation. Competing
        // allocators can only see reserved frames, never half a mapping.
        for (base, run) in REFERENCES.windows(pages).enumerate() {
            let claimed = run.iter().take_while(|n| n.compare_exchange(0, 1, AcqRel, Relaxed).is_ok()).count();
            if claimed != pages {
                for n in &run[..claimed] { n.store(0, Release); }
                continue;
            }
            for i in 0..pages {
                for byte in &DATA.0[base + i] { byte.store(0, Relaxed); }
                self.install(ram, slot + i, base + i, prot as u8);
            }
            return Ok(STACK_TOP + slot * PAGE);
        }
        Err(12)
    }
    pub fn change(&self, ram: &Ram, addr: usize, len: usize, prot: Option<u8>) -> Result<(), i32> {
        if addr % PAGE != 0 || len == 0 || !matches!(prot, None | Some(0 | 1 | 3)) { return Err(22); }
        let slot = (addr - STACK_TOP) / PAGE;
        let range = slot..slot + len.div_ceil(PAGE);
        if range.end > SLOTS || range.clone().any(|i| self.frame(i).is_none()) { return Err(12); }
        for i in range {
            match prot { None => self.remove(ram, i), Some(p) => self.protect(ram, i, p) }
        }
        Ok(())
    }
}
