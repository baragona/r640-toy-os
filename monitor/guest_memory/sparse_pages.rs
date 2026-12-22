// SPDX-License-Identifier: GPL-2.0-only
//! Sparse private data above the first PML4 slot. Only the monitor's records
//! determine the backing used for syscall copies, never a guest page walk.
use crate::guest_memory_layout::LAUNCH;
#[cfg(test)]
use crate::guest_memory_layout::LaunchGrants;
use super::{GuestPhysAddr, GuestVirtAddr, GuestPage, HostFrame, PAGE, GuestRam, Relaxed, reservations::AddressReservations, guest_page_tables};

pub(super) use super::reservations::START;
pub(super) const HIDDEN: u8 = 32;
// Each nonempty run owns at least one heap page. Reserve metadata for
// one run per 32 pages by default, or up to one per page for fragmented heaps.
const MAX_RUNS: usize = super::HeapBudget::FULL.0 / PAGE;
const RUNS: usize = LAUNCH.sparse_runs.resolve(MAX_RUNS / 32, MAX_RUNS);
// A scattered run can touch two partial tables at each level, plus
// one per complete span. Every table also consumes a private heap page.
const TABLES: usize = {
    let mut count = 0;
    let mut level = 0;
    while level < LEVELS.len() {
        let shift = LEVELS[level];
        SparseTableRecord::check_level(shift);
        let touched = 2 * RUNS + (super::HeapBudget::FULL.0 >> shift);
        let prefixes = super::reservations::END >> shift;
        count += if touched < prefixes { touched } else { prefixes };
        level += 1;
    }
    if count < MAX_RUNS { count } else { MAX_RUNS }
};
const ENOMEM: i32 = 12;
// The low permission bits stay clear so the backing frame is never a user alias.
const STAGING: u8 = HIDDEN | (3 << 6);
pub(super) const PUBLISHED: u8 = HIDDEN | (1 << 6) | 16;
const LINK: u64 = 0x27;
const LEVELS: [usize; 3] = [39, 30, 21];

// Only the virtual start can exceed 32 bits. Backing and length are
// bounded by the private heap. Page alignment leaves two bits for policy.
#[derive(Clone, Copy)]
struct PageRun {
    start: usize,
    bytes: u32,
    frame_and_policy: u32,
}

impl PageRun {
    // The address-space lock covers the entire commit. Track rollback in
    // the aligned frame itself so larger heaps never grow the monitor stack.
    const PENDING: u32 = 2;
    const AUTO_FLIP: u32 = 1;
    const EMPTY: Self = Self { start: 0, bytes: 0, frame_and_policy: 0 };

    // Construct only after allocating the backing or trimming an existing run.
    fn new(start: usize, end: usize, frame: usize, auto_flip: bool) -> Self {
        debug_assert!(start < end && end - start <= super::LINUX_END);
        debug_assert!(frame.is_multiple_of(PAGE) && frame <= super::LINUX_END - (end - start));
        Self {
            start,
            bytes: (end - start) as u32,
            frame_and_policy: frame as u32 | if auto_flip { Self::AUTO_FLIP } else { 0 },
        }
    }

    fn frame(self) -> usize { (self.frame_and_policy & !(Self::AUTO_FLIP | Self::PENDING)) as usize }
    fn auto_flip(self) -> bool { self.frame_and_policy & Self::AUTO_FLIP != 0 }
    fn end(self) -> usize { self.start + self.bytes as usize }
    fn suffix(self, start: usize) -> Self {
        Self::new(start, self.end(), self.frame() + (start - self.start), self.auto_flip())
    }
    fn contains(self, address: usize) -> bool { self.start <= address && address < self.end() }
}

#[derive(Clone, Copy)]
struct SparseTableRecord(usize);

// Both packed records store the frame below bit 32. The table level
// occupies the page offset and the virtual prefix occupies the upper word.
const FRAME_MASK: usize = u32::MAX as usize;
const _: () = {
    assert!(super::LINUX_END <= FRAME_MASK);
    assert!(PAGE.is_power_of_two());
};

// A lower-half address has at most 26 prefix bits. The aligned guest
// frame fits in the low 32 bits, with the level in its unused low bits.
impl SparseTableRecord {
    const fn check_level(shift: usize) {
        assert!(shift < PAGE);
        assert!((super::reservations::END - 1) >> shift <= usize::MAX >> u32::BITS);
    }

    fn new(prefix: usize, shift: usize, frame: usize) -> Self {
        debug_assert!(frame < super::LINUX_END && frame.is_multiple_of(PAGE));
        Self((prefix << u32::BITS) | frame | shift)
    }
    fn shift(self) -> usize { self.0 & (PAGE - 1) }
    fn prefix(self) -> usize { self.0 >> u32::BITS }
    fn frame(self) -> usize { self.0 & FRAME_MASK & !(PAGE - 1) }
}

pub(super) struct SparsePages {
    pub ranges: AddressReservations,
    // Only these private data ranges can acquire new RW pages on user faults.
    demand: AddressReservations,
    // One lazy code reservation per address space, bounded by the same
    // physical frame and mapping budgets as ordinary sparse commitments.
    code: Option<(usize, usize)>,
    table_count: usize,
    tables: [SparseTableRecord; TABLES],
    runs: [PageRun; RUNS],
}

impl SparsePages {
    pub(crate) const EMPTY: Self = Self {
        ranges: AddressReservations::EMPTY,
        demand: AddressReservations::EMPTY,
        code: None,
        table_count: 0,
        tables: [SparseTableRecord(0); TABLES],
        runs: [PageRun::EMPTY; RUNS],
    };

    pub(super) fn inherit(&mut self, source: &Self) {
        self.ranges = source.ranges;
        self.demand = source.demand;
        self.code = source.code;
        self.table_count = source.table_count;
        self.tables.split_at_mut(self.table_count).0.copy_from_slice(source.tables());
        self.runs.copy_from_slice(&source.runs);
    }

    pub(super) fn reset(&mut self) {
        self.ranges = AddressReservations::EMPTY;
        self.demand = AddressReservations::EMPTY;
        self.code = None;
        self.table_count = 0;
        self.runs.fill(PageRun::EMPTY);
    }

    fn tables(&self) -> &[SparseTableRecord] {
        self.tables.split_at(self.table_count).0
    }

    fn table(&self, addr: usize, shift: usize) -> Option<usize> {
        self.tables().iter().find(|t| t.shift() == shift && t.prefix() == addr >> shift).map(|t| t.frame())
    }

    fn entry(&self, addr: usize, shift: usize) -> Option<usize> {
        let base = if shift == 39 { guest_page_tables::PROCESS_ROOT } else { self.table(addr, shift + 9)? };
        Some(base + ((addr >> shift) & 511) * 8)
    }

    pub(crate) fn translate(&self, ram: &GuestRam, addr: usize, len: usize, access: u8) -> Option<usize> {
        let run = self.runs.iter().find(|r| r.contains(addr))?;
        if addr.checked_add(len)? > run.end() { return None; }
        let frame = run.frame() + (addr - run.start);
        let last = (frame + len.saturating_sub(1)) / PAGE;
        (frame / PAGE..=last).all(|i| {
            let flags = ram.1[i].load(Relaxed);
            let permissions = if flags == PUBLISHED { 5 } else { flags >> 6 };
            flags & HIDDEN != 0 && permissions & access == access
        }).then_some(frame)
    }

    // Validate the entire interval before copying. A short final run or a
    // read-only page must never leave a partially written syscall result.
    pub(crate) fn permits(&self, ram: &GuestRam, start: usize, len: usize, access: u8) -> bool {
        let Some(end) = start.checked_add(len) else { return false };
        let mut addr = start;
        while addr < end {
            let Some(run) = self.runs.iter().find(|r| r.contains(addr)) else { return false };
            let next = end.min(run.end());
            if self.translate(ram, addr, next - addr, access).is_none() { return false; }
            addr = next;
        }
        true
    }

    // Allocate every missing level and the data in a single transaction.
    // The ordinary allocator zeroes the frames and leaves the low PTEs absent.
    fn allocate(&mut self, ram: &GuestRam, start: usize, end: usize, auto_flip: bool) -> Result<usize, i32> {
        let index = self.runs.iter().position(|r| r.frame() == 0).ok_or(ENOMEM)?;
        let mut missing = 0;
        let free = TABLES.saturating_sub(self.table_count);
        for shift in LEVELS {
            for prefix in start >> shift..=(end - 1) >> shift {
                if self.table(prefix << shift, shift).is_none() {
                    missing += 1;
                    if missing > free { return Err(ENOMEM); }
                }
            }
        }
        let bytes = end - start + missing * PAGE;
        let mut frame = ram.map_anonymous(bytes, 0)?;
        for i in frame / PAGE..(frame + bytes) / PAGE { ram.1[i].store(HIDDEN, Relaxed); }
        for shift in LEVELS {
            for prefix in start >> shift..=(end - 1) >> shift {
                let addr = prefix << shift;
                if self.table(addr, shift).is_some() { continue; }
                let entry = self.entry(addr, shift).ok_or(ENOMEM)?;
                *self.tables.get_mut(self.table_count).ok_or(ENOMEM)? =
                    SparseTableRecord::new(prefix, shift, frame);
                self.table_count = self.table_count.saturating_add(1);
                ram.word(entry, frame as u64 | LINK);
                frame += PAGE;
            }
        }
        self.runs[index] = PageRun::new(start, end, frame, auto_flip);
        Ok(index)
    }

    fn in_code(&self, addr: usize) -> bool {
        self.code.is_some_and(|(start, end)| (start..end).contains(&addr))
    }

    // These transitions run with every vCPU of the process stopped. Change
    // both EPT views before exposing the new translation to the guest.
    fn flip(&self, ram: &GuestRam, addr: usize, frame: usize, publish: bool) -> Option<()> {
        let entry = self.entry(addr, 12)?;
        let page = HostFrame::ram(ram, GuestPhysAddr(frame))?;
        if ram.file_views()?.protect(frame, page, publish) { ram.mapping_changed(); }
        let (pte, state) = if publish { (GuestPage::FileExec, PUBLISHED) }
            else { (GuestPage::Write, STAGING) };
        ram.word(entry, pte.encode(GuestPhysAddr(frame)));
        ram.1[frame / PAGE].store(state, Relaxed);
        Some(())
    }

    fn publish(&self, ram: &GuestRam, physical: usize) -> Option<()> {
        let frame = physical & !(PAGE - 1);
        if ram.1.get(frame / PAGE)?.load(Relaxed) != STAGING { return None; }
        let run = self.runs.iter().find(|r| frame >= r.frame() && frame - r.frame() < r.end() - r.start)?;
        let addr = run.start + (frame - run.frame());
        (run.auto_flip() && self.in_code(addr)).then_some(())?;
        self.flip(ram, addr, frame, true)
    }

    fn fault(&mut self, ram: &GuestRam, address: usize, error: u32) -> Option<()> {
        let addr = address & !(PAGE - 1);
        if !self.in_code(addr) {
            // Never convert a protection fault, an instruction fetch or an
            // explicitly protected resident page into a writable mapping.
            if !matches!(error, 4 | 6) || !self.demand.overlaps(addr, addr.checked_add(PAGE)?)
                || self.runs.iter().any(|r| r.contains(addr)) { return None; }
            return self.change(ram, addr, PAGE, Some(3)).ok();
        }
        const USER_WRITE_PROTECTION: u32 = 7;
        if error == USER_WRITE_PROTECTION {
            self.runs.iter().find(|r| r.auto_flip() && r.contains(addr))?;
            let frame = self.translate(ram, addr, PAGE, 4)?;
            return self.flip(ram, addr, frame, false);
        }
        // Non-present user read, write or instruction fetch. A first fetch
        // still has to pass through the ordinary EPT publication transition.
        if !matches!(error, 4 | 6 | 20) || self.runs.iter().any(|r| r.contains(addr)) { return None; }
        self.allocate(ram, addr, addr + PAGE, true).ok()?;
        let frame = self.translate(ram, addr, PAGE, 0)?;
        self.flip(ram, addr, frame, false)
    }

    pub(crate) fn change(&mut self, ram: &GuestRam, start: usize, size: usize, prot: Option<u8>) -> Result<(), i32> {
        let page = match prot {
            None | Some(0) => GuestPage::Absent,
            Some(1) => GuestPage::Read,
            Some(3 | 7) => GuestPage::Write,
            Some(5) => GuestPage::FileExec,
            _ => return Err(22),
        };
        let mut ranges = self.ranges;
        ranges.change(start, size, prot.map(|_| 0))?;
        let end = (start + size).next_multiple_of(PAGE);
        let overlaps = |r: &PageRun| r.start < end && start < r.end();
        let demand = if matches!(prot, None | Some(0)) {
            self.demand.excluding(start, end)?
        } else {
            self.demand
        };
        if prot == Some(7) {
            if demand.overlaps(start, end) { return Err(22); }
            if !ram.has_file_views() { return Err(22); }
            if self.code == Some((start, end)) { return Ok(()); }
            if self.code.is_some() || self.runs.iter().any(overlaps) { return Err(ENOMEM); }
            self.code = Some((start, end));
            return Ok(());
        }
        let revoke = self.code.is_some_and(|(a, b)| a < end && start < b);
        // An explicitly protected subrange uses mprotect for both
        // transitions. A fault must never silently override RW or RX.
        if revoke && matches!(prot, Some(3 | 5)) {
            if !self.in_code(start) || !self.in_code(end - 1) { return Err(22); }
            // Explicit transitions cannot claim fault-managed pages. Check the
            // entire range before allocating gaps or changing any permissions.
            if self.runs.iter().any(|r| overlaps(r) && r.auto_flip()) { return Err(ENOMEM); }
            if prot == Some(3) {
                self.commit_gaps(ram, start, end)?;
            } else if !self.permits(ram, start, end - start, 0) {
                return Err(ENOMEM);
            }
            for run in self.runs.iter().filter(|r| overlaps(r)) {
                for addr in (start.max(run.start)..end.min(run.end())).step_by(PAGE) {
                    self.flip(ram, addr, run.frame() + (addr - run.start), prot == Some(5)).ok_or(ENOMEM)?;
                }
            }
            return Ok(());
        }
        if prot == Some(5) { return Err(22); }
        if revoke && (self.code != Some((start, end)) || !matches!(prot, None | Some(0))) {
            return Err(22);
        }
        let split = if prot.is_none() { self.plan_split(start, end)? } else { None };
        if prot.is_some_and(|p| p != 0) {
            self.commit_gaps(ram, start, end)?;
        }
        for run in self.runs.iter().copied().filter(overlaps) {
            for addr in (start.max(run.start)..end.min(run.end())).step_by(PAGE) {
                let frame = run.frame() + (addr - run.start);
                if revoke { ram.revoke_file_exec(frame); }
                ram.word(self.entry(addr, 12).ok_or(ENOMEM)?, page.encode(GuestPhysAddr(frame)));
                ram.1[frame / PAGE].store(prot.map_or(0, |p| HIDDEN | (p << 6)), Relaxed);
            }
        }
        if prot.is_none() {
            for run in self.runs.iter_mut().filter(|r| overlaps(r)) {
                if run.start < start {
                    *run = PageRun::new(run.start, start, run.frame(), run.auto_flip());
                } else if end < run.end() {
                    *run = run.suffix(end);
                } else {
                    *run = PageRun::EMPTY;
                }
            }
            if let Some((index, suffix)) = split { self.runs[index] = suffix; }
            self.release_empty_tables(ram, start, end);
        }
        if revoke { self.code = None; }
        self.demand = demand;
        self.ranges = ranges;
        Ok(())
    }

    // A contiguous hole can split at most one non-overlapping run.
    // Reserve its suffix record before clearing any PTE or releasing frames.
    fn plan_split(&self, start: usize, end: usize) -> Result<Option<(usize, PageRun)>, i32> {
        let Some(run) = self.runs.iter().find(|r| r.start < start && end < r.end()) else {
            return Ok(None);
        };
        let index = self.runs.iter().position(|r| r.frame() == 0).ok_or(ENOMEM)?;
        Ok(Some((index, run.suffix(end))))
    }

    // Ordinary mprotect may span existing runs and untouched holes.
    // Publish permissions only after every hole has backing.
    fn commit_gaps(&mut self, ram: &GuestRam, start: usize, end: usize) -> Result<(), i32> {
        let mut cursor = start;
        while cursor < end {
            if let Some(run) = self.runs.iter().find(|r| r.contains(cursor)) {
                cursor = run.end();
                continue;
            }
            let next = self.runs.iter().filter(|r| r.start > cursor)
                .map(|r| r.start).min().unwrap_or(end).min(end);
            // Ordinary data can span physical holes. Keep code allocations
            // contiguous and preserve the same rollback for every new run.
            let mut next = next;
            let allocation = self.allocate(ram, cursor, next, false).or_else(|error| {
                if self.in_code(cursor) { return Err(error); }
                let [_, _, free, largest] = ram.allocation_stats();
                if next - cursor > free { return Err(error); }
                // Retry once with the largest available block, reserving
                // room for the missing levels on this first page's path.
                let missing = LEVELS.into_iter().filter(|&shift| self.table(cursor, shift).is_none()).count();
                let available = largest.saturating_sub(missing * PAGE);
                let boundary = (cursor | (super::STACK_TOP - 1)) + 1;
                let bytes = available.min(boundary - cursor);
                if bytes == 0 || bytes >= next - cursor { return Err(error); }
                next = cursor + bytes;
                self.allocate(ram, cursor, next, false)
            });
            match allocation {
                Ok(index) => self.runs[index].frame_and_policy |= PageRun::PENDING,
                Err(error) => {
                    for run in &mut self.runs {
                        if run.frame_and_policy & PageRun::PENDING == 0 { continue; }
                        for offset in (0..run.end() - run.start).step_by(PAGE) {
                            ram.1[(run.frame() + offset) / PAGE].store(0, Relaxed);
                        }
                        *run = PageRun::EMPTY;
                    }
                    self.release_empty_tables(ram, start, end);
                    return Err(error);
                }
            }
            cursor = next;
        }
        for run in &mut self.runs { run.frame_and_policy &= !PageRun::PENDING; }
        Ok(())
    }

    // The address space is stopped. Unlink children before freeing parents.
    // Check committed runs, since PROT_NONE leaves have no present PTE.
    fn release_empty_tables(&mut self, ram: &GuestRam, start: usize, end: usize) {
        for shift in LEVELS.into_iter().rev() {
            // Scan backwards so a moved record has already been considered.
            for i in (0..self.table_count).rev() {
                let table = self.tables[i];
                if table.shift() != shift { continue; }
                let base = table.prefix() << shift;
                let limit = base + (1 << shift);
                if base >= end || start >= limit { continue; }
                if self.runs.iter().any(|r| r.start < limit && r.end() > base) { continue; }
                let Some(parent) = self.entry(base, shift) else { continue; };
                ram.word(parent, 0);
                self.table_count = self.table_count.saturating_sub(1);
                self.tables.swap(i, self.table_count);
                ram.1[table.frame() / PAGE].store(0, Relaxed);
            }
        }
    }

    // DONTNEED preserves protections. Untouched holes already read as zero
    // on first commitment, so work is bounded by resident data.
    pub(crate) fn discard(&self, ram: &GuestRam, start: usize, end: usize) -> Result<(), i32> {
        let mut ranges = self.ranges;
        ranges.change(start, end - start, Some(0))?;
        // Preflight explicit RX mappings before changing any adjacent data.
        // Only automatically published pages can return to staging here.
        if self.code.is_some_and(|(a, b)| a < end && start < b) {
            for run in self.runs.iter().filter(|run| !run.auto_flip()) {
                for addr in (start.max(run.start)..end.min(run.end())).step_by(PAGE) {
                    let frame = run.frame() + (addr - run.start);
                    if ram.1[frame / PAGE].load(Relaxed) == PUBLISHED { return Err(13); }
                }
            }
        }
        for run in &self.runs {
            let first = start.max(run.start);
            let last = end.min(run.end());
            if first >= last { continue; }
            let frame = run.frame() + (first - run.start);
            // The exclusive syscall route has stopped sibling vCPUs. Revoke
            // execution and advance the EPT generation before clearing bytes.
            if run.auto_flip() {
                for addr in (first..last).step_by(PAGE) {
                    let backing = frame + (addr - first);
                    if ram.1[backing / PAGE].load(Relaxed) == PUBLISHED {
                        self.flip(ram, addr, backing, false).ok_or(ENOMEM)?;
                    }
                }
            }
            let limit = frame.checked_add(last - first).ok_or(ENOMEM)?;
            ram.clear_private_heap(frame, limit).ok_or(ENOMEM)?;
        }
        Ok(())
    }

    // Validate every link against monitor records before inspecting its target.
    // This also covers a process whose guest kernel has not populated its low root yet.
    pub(crate) fn check_tables(&self, ram: &GuestRam) {
        for table in self.tables() {
            let base = table.prefix() << table.shift();
            assert!(base >= START && table.frame() < ram.heap_end());
            assert_eq!(ram.1[table.frame() / PAGE].load(Relaxed), HIDDEN);
            assert_eq!(ram.table_word(super::guest_pte_address(GuestVirtAddr(table.frame()))), 0);
            let parent = self.entry(base, table.shift()).unwrap();
            assert_eq!(ram.table_word(parent), table.frame() as u64 | LINK);
            let shift = table.shift() - 9;
            for page_index in 0..512 {
                let address = base + (page_index << shift);
                let expected = if shift != 12 {
                    self.table(address, shift).map_or(0, |frame| frame as u64 | LINK)
                } else if let Some(run) = self.runs.iter().find(|run| run.contains(address)) {
                    let frame = run.frame() + (address - run.start);
                    assert!(frame < ram.heap_end());
                    assert_eq!(ram.table_word(super::guest_pte_address(GuestVirtAddr(frame))), 0);
                    let flags = ram.1[frame / PAGE].load(Relaxed);
                    if let Some(views) = ram.file_views() {
                        let leaf = (frame / PAGE) % 512;
                        let table_index = frame / super::STACK_TOP;
                        let exec = if flags == PUBLISHED { ram.physical(frame).unwrap() | super::WB | 5 }
                            else { 0 };
                        assert_eq!(views.exec[table_index].0[leaf].get().bits(), exec);
                    }
                    if flags == PUBLISHED {
                        assert!(self.in_code(address) && ram.has_file_views());
                        GuestPage::FileExec.encode(GuestPhysAddr(frame))
                    } else {
                        assert_eq!(flags & 0x3f, HIDDEN);
                        match flags >> 6 {
                            0 => 0,
                            1 => GuestPage::Read.encode(GuestPhysAddr(frame)),
                            3 => GuestPage::Write.encode(GuestPhysAddr(frame)),
                            _ => panic!("invalid sparse page permissions"),
                        }
                    }
                } else { 0 };
                assert_eq!(ram.table_word(table.frame() + page_index * 8), expected);
            }
        }
    }

    pub(crate) fn root_link(&self, page_index: usize) -> u64 {
        self.table(page_index << 39, 39).map_or(0, |frame| frame as u64 | LINK)
    }
}

impl GuestRam {
    // Only retry if there are enough free frames for the full mapping.
    // Page tables count against the same grant and may still cause ENOMEM.
    pub(crate) fn fragmented_buffer(&self, len: usize) -> Result<usize, i32> {
        if self.allocation_stats()[2] < len { return Err(ENOMEM); }
        self.11.wait(|s| {
            let previous = s.ranges;
            let base = s.ranges.reserve(START, len)?;
            if let Err(error) = s.change(self, base, len, Some(3)) {
                s.ranges = previous;
                return Err(error);
            }
            Ok(base)
        })
    }

    // Commit the allocator header up front. A failed reservation or first
    // commitment must leave both address space and physical budget unchanged.
    pub(crate) fn demand_buffer(&self, len: usize) -> Result<usize, i32> {
        self.11.wait(|s| {
            let mut ranges = s.ranges;
            let mut demand = s.demand;
            let base = ranges.reserve(START, len)?;
            if demand.reserve(base, len)? != base { return Err(ENOMEM); }
            let previous = s.ranges;
            s.ranges = ranges;
            if let Err(err) = s.change(self, base, PAGE, Some(3)) {
                s.ranges = previous;
                return Err(err);
            }
            s.demand = demand;
            Ok(base)
        })
    }

    pub(crate) fn sparse_page_fault(&self, addr: usize, error: u32) -> bool {
        addr >= START && self.11.wait(|s| s.fault(self, addr, error).is_some())
    }

    pub(crate) fn sparse_fetch(&self, frame: usize) -> bool {
        self.11.wait(|s| s.publish(self, frame).is_some())
    }
}

#[test]
fn sparse_commit_uses_only_the_private_heap() {
    use super::{ExtendedPageTable, HeapBudget, LinuxPages, DomainKind, guest_pte_address};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(4).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let base = RAM.reserve_address_space(START, 32 << 30).unwrap();
    let addr = base + PAGE;
    let floor = RAM.program_break(0);
    assert_eq!(RAM.change_anonymous(addr, 2 * PAGE, Some(3)), Err(ENOMEM));
    assert!(!RAM.user_range(addr, 1, true));
    RAM.change_anonymous(addr, PAGE, Some(3)).unwrap();
    assert!(RAM.user_range(addr, PAGE, true));
    assert!(!RAM.user_range(addr, PAGE + 1, true));
    assert!(!RAM.executable_address(addr as u64));
    assert!(RAM.write(addr, b"data"));
    assert_eq!(RAM.program_break(floor + PAGE), floor);
    for p in (floor..floor + 4 * PAGE).step_by(PAGE) {
        assert!(!RAM.user_range(p, PAGE, false));
        assert!(RAM.replace_anonymous(p, PAGE, 3).is_err());
        let mut low = [0;8];
        assert!(RAM.read(guest_pte_address(GuestVirtAddr(p)), &mut low));
        assert_eq!(low, [0;8]);
    }
    let mut entry = guest_page_tables::PROCESS_ROOT;
    for shift in [39,30,21,12] {
        let mut bytes = [0;8];
        assert!(RAM.read(entry + ((addr >> shift) & 511) * 8, &mut bytes));
        let word = u64::from_le_bytes(bytes) as usize;
        assert_eq!(word & 4095, if shift == 12 { 0x67 } else { 0x27 });
        entry = word & !4095;
        assert!((floor..floor + 4 * PAGE).contains(&entry));
    }
    assert_eq!(RAM.physical(entry), RAM.physical(addr));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    let pte = RAM.11.wait(|s| s.entry(addr, 12)).unwrap();
    RAM.word(pte, GuestPage::Write.encode(GuestPhysAddr(floor)));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
        ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION)))).is_err());
    RAM.word(pte, GuestPage::Write.encode(GuestPhysAddr(entry)));
    RAM.change_anonymous(addr, PAGE, Some(0)).unwrap();
    assert!(!RAM.user_range(addr, 1, false));
    RAM.read_only(addr, PAGE).unwrap();
    assert!(RAM.user_range(addr, PAGE, false));
    assert!(!RAM.user_range(addr, PAGE, true));
    let mut data = [0;4];
    assert!(RAM.read(addr, &mut data));
    assert_eq!(&data, b"data");
    assert!(RAM.discard(base, (32 << 30) + PAGE).is_err());
    assert!(RAM.read(addr, &mut data));
    assert_eq!(&data, b"data");
    assert!(RAM.replace_anonymous(base, (32 << 30) + PAGE, 0).is_err());
    assert!(RAM.read(addr, &mut data));
    assert_eq!(&data, b"data");
    assert_eq!(RAM.replace_anonymous(addr, PAGE, 0), Ok(addr));
    assert!(!RAM.user_range(addr, 1, false));
    RAM.change_anonymous(addr, PAGE, Some(3)).unwrap();
    assert!(RAM.read(addr, &mut data));
    assert_eq!(data, [0; 4]);
    assert!(RAM.write(addr, b"data"));
    RAM.read_only(addr, PAGE).unwrap();
    RAM.discard(base, 32 << 30).unwrap();
    assert!(RAM.read(addr, &mut data));
    assert_eq!(data, [0; 4]);
    assert!(!RAM.user_range(addr, 1, true));
    assert!(!RAM.user_range(base, 1, false));
    RAM.change_anonymous(addr, PAGE, None).unwrap();
    assert!(RAM.physical(addr).is_none());
    assert!(RAM.map_anonymous(PAGE, 3).is_ok());

}

#[test]
fn sparse_commit_spans_more_than_64_leaf_tables() {
    use super::{ExtendedPageTable, HeapBudget, LinuxPages, DomainKind};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    const STRIDE: usize = 1 << 21;
    const COUNT: usize = if RUNS < 65 { RUNS } else { 65 };
    RAM.set_heap_budget(HeapBudget::pages(160).unwrap());
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let base = RAM.reserve_address_space(START, COUNT * STRIDE).unwrap();
    for i in 0..COUNT {
        let addr = base + i * STRIDE;
        assert_eq!(RAM.change_anonymous(addr, PAGE, Some(3)), Ok(()), "leaf {i}");
        assert!(RAM.write(addr, &[i as u8]));
        assert!(!RAM.user_range(addr + PAGE, PAGE, false));
    }
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    for i in 0..COUNT {
        let addr = base + i * STRIDE;
        let mut byte = [0];
        assert!(RAM.read(addr, &mut byte));
        assert_eq!(byte[0], i as u8);
        RAM.change_anonymous(addr, PAGE, None).unwrap();
        // Release the untouched gap too, keeping the reservation contiguous.
        RAM.change_anonymous(addr + PAGE, STRIDE - PAGE, None).unwrap();
    }
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn failed_gap_commit_returns_only_new_frames() {
    use super::{ExtendedPageTable, HeapBudget, LinuxPages, DomainKind};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    // Three table frames and two data frames. The second gap cannot fit.
    RAM.set_heap_budget(HeapBudget::pages(5).unwrap());
    let domain = DomainKind::Process(LaunchGrants::APPLICATION);
    ept.init(&RAM, domain, crate::TEST_PROGRAM).unwrap();
    let base = RAM.reserve_address_space(START, 3 * PAGE).unwrap();
    RAM.change_anonymous(base + PAGE, PAGE, Some(3)).unwrap();
    assert!(RAM.write(base + PAGE, b"keep"));
    let free = RAM.allocation_stats()[2];
    assert_eq!(RAM.change_anonymous(base, 3 * PAGE, Some(3)), Err(ENOMEM));
    assert_eq!(RAM.allocation_stats()[2], free);
    assert!(!RAM.user_range(base, PAGE, false));
    assert!(!RAM.user_range(base + 2 * PAGE, PAGE, false));
    let mut data = [0; 4];
    assert!(RAM.read(base + PAGE, &mut data));
    assert_eq!(&data, b"keep");
    RAM.change_anonymous(base, PAGE, Some(3)).unwrap();
    ept.check_isolation(&RAM, domain);
}

#[test]
fn sparse_commit_budget_is_reusable() {
    use super::{ExtendedPageTable, HeapBudget, LinuxPages, DomainKind};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    let mut data = [0; 4];
    // At full metadata capacity the heap itself runs out first. Restrict
    // that case to one leaf table and fund exactly its data and ancestors.
    let pages = RUNS + 1;
    let tables: usize = LEVELS.iter().map(|shift| (pages * PAGE).div_ceil(1 << shift)).sum();
    let (runs, budget) = match HeapBudget::pages((pages + tables) as u32) {
        Some(budget) if tables <= TABLES => (RUNS, budget),
        _ => {
            let data = (1usize << LEVELS[2]) / PAGE - 1;
            (data, HeapBudget::pages((data + LEVELS.len()) as u32).unwrap())
        }
    };
    RAM.set_heap_budget(budget);
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    let region = RAM.reserve_address_space(START, (runs + 1) * PAGE).unwrap();
    for i in 0..runs {
        RAM.change_anonymous(region + i * PAGE, PAGE, Some(3)).unwrap();
    }
    let next = region + runs * PAGE;
    assert!(RAM.write(region, b"keep"));
    if runs == RUNS { assert!(RAM.allocation_stats()[2] >= PAGE); }
    assert_eq!(RAM.change_anonymous(next, PAGE, Some(3)), Err(ENOMEM));
    assert!(!RAM.user_range(next, PAGE, false));
    assert!(RAM.read(region, &mut data));
    assert_eq!(data, *b"keep");
    RAM.change_anonymous(region, PAGE, None).unwrap();
    RAM.change_anonymous(next, PAGE, Some(3)).unwrap();
    assert!(!RAM.user_range(region, PAGE, false));
    assert!(RAM.read(next, &mut data));
    assert_eq!(data, [0; 4]);
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn sparse_commit_code_changes_one_page_at_a_time_and_revokes_on_unmap() {
    use super::{ExtendedPageTable, HeapBudget, LinuxPages, DomainKind, LINUX_END};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(5).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    if !RAM.has_file_views() { return; }
    let size = 512 << 20;
    let base = RAM.reserve_address_space(START, size).unwrap();
    assert!(!RAM.sparse_page_fault(base, 6));
    RAM.change_anonymous(base, size, Some(7)).unwrap();
    RAM.discard(base, size).unwrap();
    assert!(!RAM.sparse_page_fault(base + size, 6));
    assert!(!RAM.sparse_page_fault(base, 7));
    assert!(RAM.sparse_page_fault(base + 1, 6));
    let frame = RAM.11.wait(|s| s.translate(&RAM, base, PAGE, 2)).unwrap();
    assert!(!RAM.user_range(frame, 1, false));
    assert!(RAM.user_range(base, 1, true));
    assert!(!RAM.executable_address(base as u64));
    assert!(RAM.write(base, b"code"));
    assert!(RAM.sparse_page_fault(base + PAGE, 4));
    assert!(!RAM.sparse_page_fault(base + 2 * PAGE, 6));
    let before = RAM.ept_generation();
    assert!(RAM.sparse_fetch(frame + 2));
    assert!(RAM.ept_generation() > before);
    assert_eq!(ept.permissions(frame), 1);
    assert_eq!(ept.permissions(frame + LINUX_END), 5);
    assert!(RAM.executable_address(base as u64));
    assert!(!RAM.write(base, b"patch"));
    assert!(RAM.write(base + PAGE, b"data"));
    let generation = RAM.ept_generation();
    RAM.discard(base, PAGE).unwrap();
    assert!(RAM.ept_generation() > generation);
    assert_eq!(ept.permissions(frame + LINUX_END), 0);
    assert_eq!(ept.permissions(frame), 3);
    assert!(!RAM.executable_address(base as u64));
    let mut cleared = [1; 4];
    assert!(RAM.read(base, &mut cleared));
    assert_eq!(cleared, [0; 4]);
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    assert!(RAM.write(base, b"code"));
    assert!(RAM.sparse_fetch(frame));
    let mut bytes = [0; 4];
    assert!(RAM.read(base + PAGE, &mut bytes));
    assert_eq!(&bytes, b"data");
    RAM.discard(base + PAGE, PAGE).unwrap();
    assert!(RAM.read(base + PAGE, &mut bytes));
    assert_eq!(bytes, [0; 4]);
    assert!(!RAM.user_range(base, 1, true));
    assert!(RAM.user_range(base + PAGE, 1, true));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    assert!(RAM.sparse_page_fault(base, 7));
    assert_eq!(ept.permissions(frame + LINUX_END), 0);
    assert_eq!(ept.permissions(frame), 3);
    assert!(RAM.user_range(base, 1, true));
    assert!(RAM.sparse_fetch(frame));
    RAM.change_anonymous(base, size, None).unwrap();
    assert_eq!(ept.permissions(frame + LINUX_END), 0);
    assert!(!RAM.sparse_page_fault(base, 6));
    assert!(!RAM.sparse_fetch(frame));
    let base = RAM.reserve_address_space(START, size).unwrap();
    let builtins = base + PAGE;
    assert_eq!(RAM.change_anonymous(builtins, PAGE, Some(5)), Err(22));
    RAM.change_anonymous(base, size, Some(7)).unwrap();
    RAM.change_anonymous(builtins, PAGE, Some(3)).unwrap();
    let code = RAM.11.wait(|s| s.translate(&RAM, builtins, PAGE, 2)).unwrap();
    assert!(RAM.write(builtins, b"code"));
    assert!(!RAM.sparse_fetch(code));
    RAM.change_anonymous(builtins, PAGE, Some(5)).unwrap();
    assert!(RAM.sparse_page_fault(base, 6));
    assert!(RAM.write(base, b"keep"));
    assert_eq!(RAM.discard(base, size), Err(13));
    assert!(RAM.read(base, &mut bytes));
    assert_eq!(&bytes, b"keep");
    assert!(RAM.read(builtins, &mut bytes));
    assert_eq!(&bytes, b"code");
    assert!(!RAM.sparse_page_fault(builtins, 7));
    assert!(!RAM.write(builtins, b"patch"));
    assert!(RAM.executable_address(builtins as u64));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    RAM.change_anonymous(builtins, PAGE, Some(3)).unwrap();
    assert!(!RAM.executable_address(builtins as u64));
    assert_eq!(RAM.change_anonymous(base, 2 * PAGE, Some(5)), Err(ENOMEM));
    assert!(RAM.user_range(base, PAGE, true));
    assert!(RAM.user_range(builtins, PAGE, true));
    assert!(RAM.write(builtins, b"patch"));
    RAM.change_anonymous(base, size, None).unwrap();
    // Allocate in reverse order so virtual neighbors have independent runs.
    let base = RAM.reserve_address_space(START, size).unwrap();
    RAM.change_anonymous(base, size, Some(7)).unwrap();
    RAM.change_anonymous(base + PAGE, PAGE, Some(3)).unwrap();
    assert!(RAM.write(base + PAGE, b"keep"));
    assert_eq!(RAM.change_anonymous(base, 2 * PAGE, Some(5)), Err(ENOMEM));
    assert!(RAM.user_range(base + PAGE, PAGE, true));
    RAM.change_anonymous(base, 2 * PAGE, Some(3)).unwrap();
    assert!(RAM.read(base + PAGE, &mut bytes));
    assert_eq!(&bytes, b"keep");
    assert_eq!(RAM.change_anonymous(base, 3 * PAGE, Some(3)), Err(ENOMEM));
    RAM.change_anonymous(base, 2 * PAGE, Some(5)).unwrap();
    for addr in [base, base + PAGE] {
        assert!(RAM.executable_address(addr as u64));
        assert!(!RAM.write(addr, b"patch"));
    }
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
    RAM.change_anonymous(base, 2 * PAGE, Some(3)).unwrap();
    for addr in [base, base + PAGE] {
        assert!(!RAM.executable_address(addr as u64));
        assert!(RAM.write(addr, b"patch"));
    }
    RAM.change_anonymous(base, size, None).unwrap();
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn sparse_unmap_returns_table_frames_to_the_private_heap() {
    use super::{ExtendedPageTable, HeapBudget, LinuxPages, DomainKind};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    // Two data frames share three paging structures. A protected page
    // still owns its path even when its leaf entry looks empty.
    RAM.set_heap_budget(HeapBudget::pages(5).unwrap());
    let mut ept = ExtendedPageTable::new();
    ept.init(&RAM, DomainKind::Process(LaunchGrants::APPLICATION), crate::TEST_PROGRAM).unwrap();
    for i in 0..3 {
        let a = RAM.reserve_address_space(START + (i << 30), 2 * PAGE).unwrap();
        let b = a + PAGE;
        RAM.change_anonymous(a, PAGE, Some(3)).unwrap();
        RAM.change_anonymous(b, PAGE, Some(3)).unwrap();
        assert!(RAM.write(b, b"x"));
        RAM.change_anonymous(b, PAGE, Some(0)).unwrap();
        RAM.change_anonymous(a, PAGE, None).unwrap();
        RAM.change_anonymous(b, PAGE, Some(3)).unwrap();
        let mut data = [0];
        assert!(RAM.read(b, &mut data));
        assert_eq!(data, *b"x");
        RAM.change_anonymous(b, PAGE, None).unwrap();
        assert_eq!(RAM.11.wait(|s| s.root_link(a >> 39)), 0);
    }
    // A three-page change has two holes but only one free frame. A failed
    // commitment must restore the budget and preserve the middle page.
    let a = RAM.reserve_address_space(START, 3 * PAGE).unwrap();
    let b = a + PAGE;
    RAM.change_anonymous(b, PAGE, Some(3)).unwrap();
    assert!(RAM.write(b, b"y"));
    RAM.change_anonymous(b, PAGE, Some(1)).unwrap();
    assert_eq!(RAM.change_anonymous(a, 3 * PAGE, Some(3)), Err(ENOMEM));
    assert!(!RAM.user_range(a, 1, false));
    assert!(!RAM.user_range(b, 1, true));
    RAM.change_anonymous(a, 2 * PAGE, Some(3)).unwrap();
    RAM.change_anonymous(a, 2 * PAGE, Some(1)).unwrap();
    let mut data = [1];
    assert!(RAM.read(a, &mut data));
    assert_eq!(data, [0]);
    assert!(RAM.read(b, &mut data));
    assert_eq!(data, *b"y");
    assert!(!RAM.user_range(a, 1, true));
    assert!(!RAM.user_range(b, 1, true));
    ept.check_isolation(&RAM, DomainKind::Process(LaunchGrants::APPLICATION));
}

#[test]
fn sparse_partial_unmap_preserves_neighbors_and_recycles_frames() {
    use super::{ExtendedPageTable, HeapBudget, LinuxPages, DomainKind};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(8).unwrap());
    let mut ept = ExtendedPageTable::new();
    let process = DomainKind::Process(LaunchGrants::APPLICATION);
    ept.init(&RAM, process, crate::TEST_PROGRAM).unwrap();
    let base = RAM.reserve_address_space(START, 5 * PAGE).unwrap();
    RAM.change_anonymous(base, 5 * PAGE, Some(3)).unwrap();
    for i in 0..5 {
        assert!(RAM.write(base + i * PAGE, &[i as u8 + 1]));
    }
    let middle = base + 2 * PAGE;
    RAM.change_anonymous(middle, PAGE, None).unwrap();
    assert!(!RAM.user_range(middle, 1, false));
    assert_eq!(RAM.allocation_stats()[2], PAGE);
    ept.check_isolation(&RAM, process);
    assert_eq!(RAM.reserve_address_space(middle, PAGE), Ok(middle));
    RAM.change_anonymous(middle, PAGE, Some(3)).unwrap();
    RAM.change_anonymous(base, PAGE, None).unwrap();
    RAM.change_anonymous(base + 4 * PAGE, PAGE, None).unwrap();
    for (i, expected) in [(1, 2), (2, 0), (3, 4)] {
        let mut byte = [9];
        assert!(RAM.read(base + i * PAGE, &mut byte));
        assert_eq!(byte, [expected]);
        RAM.change_anonymous(base + i * PAGE, PAGE, None).unwrap();
    }
    assert_eq!(RAM.allocation_stats()[2], 8 * PAGE);
    ept.check_isolation(&RAM, process);
}

#[test]
fn sparse_metadata_covers_high_addresses_and_full_heap_offsets() {
    // A full record budget must fit even when every page is committed separately.
    assert_eq!(MAX_RUNS * PAGE, super::HeapBudget::FULL.0);
    let end = super::reservations::END;
    for shift in LEVELS {
        let prefix = (end - 1) >> shift;
        let record = SparseTableRecord::new(prefix, shift, super::LINUX_END - PAGE);
        assert_eq!(record.prefix(), prefix);
        assert_eq!(record.shift(), shift);
        assert_eq!(record.frame(), super::LINUX_END - PAGE);
    }
    let frame = super::LINUX_END - 2 * PAGE;
    for auto_flip in [false, true] {
        let mut run = PageRun::new(end - 2 * PAGE, end, frame, auto_flip);
        run.frame_and_policy |= PageRun::PENDING;
        assert_eq!(run.frame(), frame);
        assert_eq!(run.auto_flip(), auto_flip);
        let tail = run.suffix(end - PAGE);
        assert_eq!(tail.start, end - PAGE);
        assert_eq!(tail.end(), end);
        assert_eq!(tail.frame(), frame + PAGE);
        assert_eq!(tail.auto_flip(), auto_flip);
    }
}

#[test]
fn scattered_commits_have_room_for_independent_page_table_paths() {
    use super::{DomainKind, ExtendedPageTable, HeapBudget, LinuxPages};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let mut ept = ExtendedPageTable::new();
    let process = DomainKind::Process(LaunchGrants::APPLICATION);
    // Each page in a distinct root entry needs all three lower levels.
    let stride = 1usize << LEVELS[0];
    let count = RUNS.min(super::reservations::END / stride - 1);
    RAM.set_heap_budget(HeapBudget::pages((count * (LEVELS.len() + 1)) as u32).unwrap());
    ept.init(&RAM, process, crate::TEST_PROGRAM).unwrap();
    for _ in 0..2 {
        let base = RAM.reserve_address_space(START, count * stride).unwrap();
        for i in 0..count {
            let addr = base + i * stride;
            assert_eq!(RAM.change_anonymous(addr, PAGE, Some(3)), Ok(()), "root entry {i}");
            assert!(RAM.write(addr, &[i as u8]));
        }
        for i in 0..count {
            let mut byte = [0];
            assert!(RAM.read(base + i * stride, &mut byte));
            assert_eq!(byte, [i as u8]);
        }
        RAM.change_anonymous(base, count * stride, None).unwrap();
        assert_eq!(RAM.allocation_stats()[2], count * (LEVELS.len() + 1) * PAGE);
    }
}
