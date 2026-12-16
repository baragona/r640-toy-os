// SPDX-License-Identifier: GPL-2.0-only
//! Shared anonymous frames and grants into the local service's tmpfs.
//! Neither backing has an executable alias.
//!
//! SHARED_MEMORY_PAGES bounds each process's mapping window.
//! SHARED_ANON_FRAMES is the system-wide pool for anonymous mappings.
//! File aliases consume window slots without reserving anonymous RAM. Setting
//! SHARED_FILE_PAGES also reserves that many payload pages in each sufficiently
//! large tmpfs. The service tracks open files and pending replies, while the
//! monitor counts live aliases (including inherited ones) on the control pages.
//! A page is reusable only after all three kinds of references have gone.
use super::{AtomicU8, EptLeaf, GuestPage, LeafTable, OwnedPage, Ram, PAGE, STACK_TOP};
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};

use super::super::guest_memory_layout;
use core::sync::atomic::{AtomicBool, AtomicU16};

pub(super) const ENABLED: bool = guest_memory_layout::PREFORK || guest_memory_layout::PEER_FORK || guest_memory_layout::FILE_PAGES != 0;
const SLOTS: usize = guest_memory_layout::SHARED_PAGES;
const PAGES_PER_TABLE: usize = STACK_TOP / PAGE;
pub(super) const TABLES: usize = SLOTS.div_ceil(PAGES_PER_TABLE);
// Preserve the original full-backing default. A smaller explicit pool
// still admits a single full-window request when the pool is empty.
const fn anonymous_frames(slots: usize, banks: usize, budget: Option<&str>) -> usize {
    let full = slots * banks;
    let frames = guest_memory_layout::budget(budget, full, full);
    assert!(frames >= slots);
    frames
}
const FRAMES: usize = if ENABLED {
    anonymous_frames(SLOTS, super::MEMORY_BANKS, option_env!("SHARED_ANON_FRAMES"))
} else { 0 };

#[test]
fn shared_frame_budget_is_independent_of_file_alias_slots() {
    assert_eq!(anonymous_frames(8, 3, None), 24);
    assert_eq!(anonymous_frames(8, 3, Some("")), 24);
    let frames = anonymous_frames(4096, 20, Some("51200"));
    assert_eq!(frames, 51200);
    assert!(frames + 4096 <= u16::MAX as usize);
}

const _: () = assert!(FRAMES + guest_memory_layout::FILE_PAGES <= u16::MAX as usize && super::MEMORY_BANKS <= u8::MAX as usize);

#[repr(C, align(4096))]
struct Pool([[AtomicU8; PAGE]; FRAMES]);
static DATA: Pool = Pool([const { [const { AtomicU8::new(0) }; PAGE] }; FRAMES]);
pub(super) struct Frame(&'static [AtomicU8]);
impl Frame { pub(super) fn address(&self) -> u64 { self.0.as_ptr() as u64 } }
static REFERENCES: [AtomicU16; FRAMES] = [const { AtomicU16::new(0) }; FRAMES];

// The stored index selects either an anonymous frame or a page relative
// to this bank's own grant. A service never supplies a physical address.
fn backing(ram: &Ram, index: usize) -> Option<(&'static [AtomicU8], usize)> {
    if index < FRAMES { return Some((DATA.0.as_flattened(), index)); }
    Some((ram.mailboxes().file_data.wait(|data| *data)?, index - FRAMES))
}
fn references(ram: &Ram, index: usize) -> &AtomicU16 {
    if index < FRAMES { return &REFERENCES[index]; }
    let page = index - FRAMES;
    let slot = page % guest_memory_layout::SOCKET_ENDPOINTS;
    &ram.mailboxes().pages[super::Direction::SocketCall.index() + slot]
        .mapped_files[page / guest_memory_layout::SOCKET_ENDPOINTS]
}

pub(super) struct Mappings {
    pub tables: [LeafTable; TABLES],
    // Zero means absent. Live values are one-based frame indexes.
    frames: [AtomicU16; SLOTS],
    // A read-only file grant stays read-only through PROT_NONE and fork.
    read_only: [AtomicBool; SLOTS],
}
impl Mappings {
    pub const fn empty() -> Self {
        Self {
            tables: [const { LeafTable::empty() }; TABLES],
            frames: [const { AtomicU16::new(0) }; SLOTS],
            read_only: [const { AtomicBool::new(false) }; SLOTS],
        }
    }
    fn frame(&self, slot: usize) -> Option<usize> {
        usize::from(self.frames.get(slot)?.load(Acquire)).checked_sub(1)
    }
    pub fn bytes(&self, ram: &Ram, addr: usize, len: usize) -> Option<&'static [AtomicU8]> {
        let offset = addr.checked_sub(ram.shared_range().start)?;
        let slot = offset / PAGE;
        let frame = self.frame(slot)?;
        // A slice may span pages only when every page is still mapped to
        // the corresponding contiguous frame. Partial unmap can punch holes.
        let pages = (offset % PAGE).checked_add(len)?.div_ceil(PAGE);
        if !(1..pages).all(|i| self.frame(slot + i) == Some(frame + i)) { return None; }
        let (data, index) = backing(ram, frame)?;
        let start = index * PAGE + offset % PAGE;
        data.get(start..start.checked_add(len)?)
    }
    fn protect(&self, ram: &Ram, slot: usize, prot: u8) {
        let page = ram.shared_range().start + slot * PAGE;
        let pte = match prot { 1 => GuestPage::Read, 3 => GuestPage::Write, _ => GuestPage::Absent };
        let leaf = match (self.bytes(ram, page, PAGE), prot) {
            (Some(bytes), 1 | 3) => OwnedPage::shared_data(&Frame(bytes), prot == 3),
            _ => EptLeaf::EMPTY,
        };
        self.tables[slot / PAGES_PER_TABLE].0[slot % PAGES_PER_TABLE].set(leaf);
        ram.word(super::guest_pte_address(page), pte.encode(page));
        ram.1[page / PAGE].store(prot, Relaxed);
        ram.mapping_changed();
    }
    fn install(&self, ram: &Ram, slot: usize, frame: usize, prot: u8, read_only: bool) {
        self.read_only[slot].store(read_only, Relaxed);
        self.frames[slot].store((frame + 1) as u16, Release);
        self.protect(ram, slot, prot);
    }
    fn remove(&self, ram: &Ram, slot: usize) {
        if let Some(frame) = self.frame(slot) {
            self.protect(ram, slot, 0);
            self.frames[slot].store(0, Release);
            references(ram, frame).fetch_sub(1, AcqRel);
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
                references(ram, frame).fetch_add(1, AcqRel);
                target.install(child, slot, frame, ram.1[ram.shared_range().start / PAGE + slot].load(Relaxed), self.read_only[slot].load(Relaxed));
            }
        }
    }
    fn vacant(&self, pages: usize) -> Result<usize, i32> {
        if pages == 0 || pages > SLOTS { return Err(12); }
        self.frames.windows(pages)
            .position(|run| run.iter().all(|f| f.load(Acquire) == 0)).ok_or(12)
    }
    pub fn map_file(&self, ram: &Ram, first: usize, len: usize, prot: u8) -> Result<usize, i32> {
        if !matches!(prot, 1 | 3) { return Err(22); }
        let pages = len.div_ceil(PAGE);
        let end = first.checked_add(pages).ok_or(22)?;
        let data = ram.mailboxes().file_data.wait(|data| *data).ok_or(19)?;
        if len == 0 || end > data.len() / PAGE { return Err(22); }
        let slot = self.vacant(pages)?;
        for i in 0..pages {
            let frame = FRAMES + first + i;
            references(ram, frame).fetch_add(1, AcqRel);
            self.install(ram, slot + i, frame, prot, prot == 1);
        }
        Ok(ram.shared_range().start + slot * PAGE)
    }
    pub fn allocate(&self, ram: &Ram, len: usize, prot: u64) -> Result<usize, i32> {
        if len == 0 || !matches!(prot, 0 | 1 | 3) { return Err(22); }
        let pages = len.div_ceil(PAGE);
        let slot = self.vacant(pages)?;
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
                self.install(ram, slot + i, base + i, prot as u8, false);
            }
            return Ok(ram.shared_range().start + slot * PAGE);
        }
        Err(12)
    }
    pub fn change(&self, ram: &Ram, addr: usize, len: usize, prot: Option<u8>) -> Result<(), i32> {
        if addr % PAGE != 0 || len == 0 || !matches!(prot, None | Some(0 | 1 | 3)) { return Err(22); }
        let slot = (addr - ram.shared_range().start) / PAGE;
        let range = slot..slot + len.div_ceil(PAGE);
        if range.end > SLOTS || range.clone().any(|i| self.frame(i).is_none()) { return Err(12); }
        if prot == Some(3) && range.clone().any(|i| self.read_only[i].load(Relaxed)) { return Err(13); }
        for i in range {
            match prot { None => self.remove(ram, i), Some(p) => self.protect(ram, i, p) }
        }
        Ok(())
    }
}
