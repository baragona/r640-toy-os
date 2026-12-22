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
use crate::guest_memory_layout::LAUNCH;
use super::{GuestPhysAddr, GuestVirtAddr, AtomicU8, EptLeaf, GuestPage, EptLeafTable, HostFrame, GuestRam, PAGE, STACK_TOP};
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};

use super::super::guest_memory_layout;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize};

pub(super) const ENABLED: bool = guest_memory_layout::LAUNCH.auxiliary.has_fork_group() || guest_memory_layout::LAUNCH.has_fork_pool() || guest_memory_layout::FILE_PAGES != 0;
// One leaf table fills the existing gap below the image without taking
// private heap space. Larger requests borrow whole tables from the heap.
// Initialization checks the actual image and per-process memory grant.
pub(crate) const FRAME_COUNT: usize = LAUNCH.shared_memory_pages.resolve(
    guest_memory_layout::DEFAULT_SHARED_MEMORY_PAGES, super::HeapBudget::FULL.0 / PAGE,
);
const PAGES_PER_TABLE: usize = STACK_TOP / PAGE;
pub(super) const TABLES: usize = FRAME_COUNT.div_ceil(PAGES_PER_TABLE);
// Preserve the original full-backing default. A smaller explicit pool
// still admits a single full-window request when the pool is empty.
const fn anonymous_frames(pages_per_table: usize, banks: usize, budget: Option<&str>) -> usize {
    let full = pages_per_table * banks;
    let frames = guest_memory_layout::budget(budget, full, full);
    assert!(frames >= pages_per_table);
    frames
}
const FRAMES: usize = if ENABLED {
    anonymous_frames(FRAME_COUNT, super::PAGE_POOLS, LAUNCH.shared_anon_frames)
} else { 0 };

#[test]
fn shared_frame_budget_is_independent_of_file_alias_entries() {
    assert_eq!(anonymous_frames(8, 3, None), 24);
    assert_eq!(anonymous_frames(8, 3, Some("")), 24);
    let frames = anonymous_frames(4096, 20, Some("51200"));
    assert_eq!(frames, 51200);
    assert!(frames + 4096 <= u16::MAX as usize);
    let frames = anonymous_frames(32768, 3, None);
    assert_eq!(frames, 98304);
    static WINDOW: SharedPageMappings = SharedPageMappings::empty();
    assert_eq!(WINDOW.frame(0), None);
    WINDOW.frames[0].store(frames, Release);
    assert_eq!(WINDOW.frame(0), Some(frames - 1));
}

// Every mapping in every process may alias the same file page.
const _: () = assert!(super::PAGE_POOLS * FRAME_COUNT <= u32::MAX as usize);

#[repr(C, align(4096))]
struct FramePool([[AtomicU8; PAGE]; FRAMES]);
static DATA: FramePool = FramePool([const { [const { AtomicU8::new(0) }; PAGE] }; FRAMES]);
pub(super) struct SharedFrame(&'static [AtomicU8]);
impl SharedFrame { pub(super) fn address(&self) -> u64 { self.0.as_ptr() as u64 } }
static REFERENCES: [AtomicU32; FRAMES] = [const { AtomicU32::new(0) }; FRAMES];

// The stored index selects either an anonymous frame or a page relative
// to this bank's own grant. A service never supplies a physical address.
fn backing(ram: &GuestRam, index: usize) -> Option<(&'static [AtomicU8], usize)> {
    if index < FRAMES { return Some((DATA.0.as_flattened(), index)); }
    Some((ram.rpc_endpoints().file_data.wait(|data| *data)?, index - FRAMES))
}
fn references(ram: &GuestRam, index: usize) -> &AtomicU32 {
    if index < FRAMES { return &REFERENCES[index]; }
    let page = index - FRAMES;
    let endpoint_index = page % guest_memory_layout::SOCKET_ENDPOINTS;
    &ram.rpc_endpoints().pages[super::RpcDirection::SocketCall.index() + endpoint_index]
        .mapped_files()[page / guest_memory_layout::SOCKET_ENDPOINTS]
}

pub(super) struct SharedPageMappings {
    pub tables: [EptLeafTable; TABLES],
    // Zero means absent. Live values are one-based frame indexes.
    frames: [AtomicUsize; FRAME_COUNT],
    // A read-only file grant stays read-only through PROT_NONE and fork.
    read_only: [AtomicBool; FRAME_COUNT],
}
impl SharedPageMappings {
    pub(crate) const fn empty() -> Self {
        Self {
            tables: [const { EptLeafTable::empty() }; TABLES],
            frames: [const { AtomicUsize::new(0) }; FRAME_COUNT],
            read_only: [const { AtomicBool::new(false) }; FRAME_COUNT],
        }
    }
    fn frame(&self, page_index: usize) -> Option<usize> {
        self.frames.get(page_index)?.load(Acquire).checked_sub(1)
    }
    pub(crate) fn bytes(&self, ram: &GuestRam, addr: usize, len: usize) -> Option<&'static [AtomicU8]> {
        let offset = addr.checked_sub(ram.shared_range().start)?;
        let page_index = offset / PAGE;
        let frame = self.frame(page_index)?;
        // A slice may span pages only when every page is still mapped to
        // the corresponding contiguous frame. Partial unmap can punch holes.
        let pages = (offset % PAGE).checked_add(len)?.div_ceil(PAGE);
        if !(1..pages).all(|i| self.frame(page_index + i) == Some(frame + i)) { return None; }
        let (data, index) = backing(ram, frame)?;
        let start = index * PAGE + offset % PAGE;
        data.get(start..start.checked_add(len)?)
    }
    fn protect(&self, ram: &GuestRam, page_index: usize, prot: u8) {
        let page = ram.shared_range().start + page_index * PAGE;
        let pte = match prot { 1 => GuestPage::Read, 3 => GuestPage::Write, _ => GuestPage::Absent };
        let leaf = match (self.bytes(ram, page, PAGE), prot) {
            (Some(bytes), 1 | 3) => HostFrame::shared_data(&SharedFrame(bytes), prot == 3),
            _ => EptLeaf::EMPTY,
        };
        self.tables[page_index / PAGES_PER_TABLE].0[page_index % PAGES_PER_TABLE].set(leaf);
        ram.word(super::guest_pte_address(GuestVirtAddr(page)), pte.encode(GuestPhysAddr(page)));
        ram.1[page / PAGE].store(prot, Relaxed);
        ram.mapping_changed();
    }
    fn install(&self, ram: &GuestRam, page_index: usize, frame: usize, prot: u8, read_only: bool) {
        self.read_only[page_index].store(read_only, Relaxed);
        self.frames[page_index].store(frame + 1, Release);
        self.protect(ram, page_index, prot);
    }
    fn remove(&self, ram: &GuestRam, page_index: usize) {
        if let Some(frame) = self.frame(page_index) {
            self.protect(ram, page_index, 0);
            self.frames[page_index].store(0, Release);
            references(ram, frame).fetch_sub(1, AcqRel);
        }
    }
    pub(crate) fn clear(&self, ram: &GuestRam) {
        for page_index in 0..FRAME_COUNT { self.remove(ram, page_index); }
    }
    pub(crate) fn inherit(&self, ram: &GuestRam, destination_ram: &GuestRam, target: &Self) {
        target.clear(destination_ram);
        for page_index in 0..FRAME_COUNT {
            if let Some(frame) = self.frame(page_index) {
                // Both tasks are stopped, and the source mapping holds a reference.
                references(ram, frame).fetch_add(1, AcqRel);
                target.install(destination_ram, page_index, frame, ram.1[ram.shared_range().start / PAGE + page_index].load(Relaxed), self.read_only[page_index].load(Relaxed));
            }
        }
    }
    fn vacant(&self, pages: usize) -> Result<usize, i32> {
        if pages == 0 || pages > FRAME_COUNT { return Err(12); }
        self.frames.windows(pages)
            .position(|run| run.iter().all(|f| f.load(Acquire) == 0)).ok_or(12)
    }
    pub(crate) fn map_file(&self, ram: &GuestRam, first: usize, len: usize, prot: u8) -> Result<usize, i32> {
        if !matches!(prot, 1 | 3) { return Err(22); }
        let pages = len.div_ceil(PAGE);
        let end = first.checked_add(pages).ok_or(22)?;
        let data = ram.rpc_endpoints().file_data.wait(|data| *data).ok_or(19)?;
        if len == 0 || end > data.len() / PAGE { return Err(22); }
        let page_index = self.vacant(pages)?;
        for i in 0..pages {
            let frame = FRAMES + first + i;
            references(ram, frame).fetch_add(1, AcqRel);
            self.install(ram, page_index + i, frame, prot, prot == 1);
        }
        Ok(ram.shared_range().start + page_index * PAGE)
    }
    pub(crate) fn allocate(&self, ram: &GuestRam, len: usize, prot: u64) -> Result<usize, i32> {
        if len == 0 || !matches!(prot, 0 | 1 | 3) { return Err(22); }
        let pages = len.div_ceil(PAGE);
        let page_index = self.vacant(pages)?;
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
                self.install(ram, page_index + i, base + i, prot as u8, false);
            }
            return Ok(ram.shared_range().start + page_index * PAGE);
        }
        Err(12)
    }
    fn page_range(&self, ram: &GuestRam, addr: usize, len: usize) -> Result<core::ops::Range<usize>, i32> {
        if addr % PAGE != 0 || len == 0 { return Err(22); }
        let first = addr.checked_sub(ram.shared_range().start).ok_or(12)? / PAGE;
        let end = first.checked_add(len.div_ceil(PAGE)).ok_or(12)?;
        if end > FRAME_COUNT { return Err(12); }
        Ok(first..end)
    }

    pub(super) fn mapped_pages(&self, ram: &GuestRam, addr: usize, len: usize) -> Result<core::ops::Range<usize>, i32> {
        let range = self.page_range(ram, addr, len)?;
        if range.clone().any(|i| self.frame(i).is_none()) { return Err(12); }
        Ok(range)
    }

    pub(crate) fn change(&self, ram: &GuestRam, addr: usize, len: usize, prot: Option<u8>) -> Result<(), i32> {
        if !matches!(prot, None | Some(0 | 1 | 3)) { return Err(22); }
        // munmap skips holes. Protection changes still require a fully mapped range.
        let Some(prot) = prot else {
            for i in self.page_range(ram, addr, len)? { self.remove(ram, i); }
            return Ok(());
        };
        let range = self.mapped_pages(ram, addr, len)?;
        if prot == 3 && range.clone().any(|i| self.read_only[i].load(Relaxed)) { return Err(13); }
        for i in range {
            self.protect(ram, i, prot);
        }
        Ok(())
    }
}
