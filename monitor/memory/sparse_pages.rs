// SPDX-License-Identifier: GPL-2.0-only
//! Sparse private data above the first PML4 slot. Only the monitor's records
//! determine the backing used for syscall copies, never a guest page walk.
use super::{GuestPage, PAGE, Ram, Relaxed, reservations::Reservations, shim_paging};

pub(super) const START: usize = 1 << 39;
pub(super) const HIDDEN: u8 = 32;
// Each independent commitment needs one run, regardless of byte size.
// This metadata budget never increases the process's physical heap grant.
const RUNS: usize = super::super::channel::budget(option_env!("SPARSE_RUNS"), 128, 512);
const ENOMEM: i32 = 12;
const LINK: u64 = 0x27;
const LEVELS: [usize; 3] = [39, 30, 21];

#[derive(Clone, Copy)]
struct Run {
    start: usize,
    end: usize,
    frame: usize,
}
impl Run {
    const EMPTY: Self = Self { start: 0, end: 0, frame: 0 };
    fn contains(self, address: usize) -> bool { self.start <= address && address < self.end }
}

#[derive(Clone, Copy)]
struct Table { shift: usize, prefix: usize, frame: usize }

#[derive(Clone, Copy)]
pub(super) struct Sparse {
    pub ranges: Reservations,
    tables: [Table; 64],
    runs: [Run; RUNS],
}

impl Sparse {
    pub const EMPTY: Self = Self {
        ranges: Reservations::EMPTY,
        tables: [Table { shift: 0, prefix: 0, frame: 0 }; 64],
        runs: [Run::EMPTY; RUNS],
    };

    fn table(&self, addr: usize, shift: usize) -> Option<usize> {
        self.tables.iter().find(|t| t.shift == shift && t.prefix == addr >> shift).map(|t| t.frame)
    }

    fn entry(&self, addr: usize, shift: usize) -> Option<usize> {
        let base = if shift == 39 { shim_paging::PROCESS_ROOT } else { self.table(addr, shift + 9)? };
        Some(base + ((addr >> shift) & 511) * 8)
    }

    pub fn translate(&self, ram: &Ram, addr: usize, len: usize, access: u8) -> Option<usize> {
        let run = self.runs.iter().find(|r| r.contains(addr))?;
        if addr.checked_add(len)? > run.end { return None; }
        let frame = run.frame + (addr - run.start);
        let last = (frame + len.saturating_sub(1)) / PAGE;
        (frame / PAGE..=last).all(|i| {
            let flags = ram.1[i].load(Relaxed);
            flags & HIDDEN != 0 && (flags >> 6) & access == access
        }).then_some(frame)
    }

    // Allocate every missing level and the data in a single transaction.
    // The ordinary allocator zeroes the frames and leaves the low PTEs absent.
    fn allocate(&mut self, ram: &Ram, start: usize, end: usize) -> Result<(), i32> {
        let index = self.runs.iter().position(|r| r.frame == 0).ok_or(ENOMEM)?;
        let mut missing = 0;
        let free = self.tables.iter().filter(|t| t.frame == 0).count();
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
                *self.tables.iter_mut().find(|t| t.frame == 0).ok_or(ENOMEM)? =
                    Table { shift, prefix, frame };
                ram.word(entry, frame as u64 | LINK);
                frame += PAGE;
            }
        }
        self.runs[index] = Run { start, end, frame };
        Ok(())
    }

    pub fn change(&mut self, ram: &Ram, start: usize, size: usize, prot: Option<u8>) -> Result<(), i32> {
        let page = match prot {
            None | Some(0) => GuestPage::Absent,
            Some(1) => GuestPage::Read,
            Some(3) => GuestPage::Write,
            _ => return Err(22),
        };
        let mut ranges = self.ranges;
        ranges.change(start, size, prot.map(|_| 0))?;
        let end = (start + size).next_multiple_of(PAGE);
        let overlaps = |r: &Run| r.start < end && start < r.end;
        if prot.is_none() && self.runs.iter().filter(|r| overlaps(r)).any(|r| r.start < start || r.end > end) {
            return Err(ENOMEM);
        }
        if prot.is_some_and(|p| p != 0) {
            if !self.runs.iter().any(overlaps) {
                self.allocate(ram, start, end)?;
            } else if !self.runs.iter().any(|r| r.contains(start) && end <= r.end) {
                return Err(ENOMEM);
            }
        }
        for run in self.runs.iter().copied().filter(overlaps) {
            for addr in (start.max(run.start)..end.min(run.end)).step_by(PAGE) {
                let frame = run.frame + (addr - run.start);
                ram.word(self.entry(addr, 12).ok_or(ENOMEM)?, page.encode(frame));
                ram.1[frame / PAGE].store(prot.map_or(0, |p| HIDDEN | (p << 6)), Relaxed);
            }
        }
        if prot.is_none() {
            for run in &mut self.runs { if overlaps(run) { *run = Run::EMPTY; } }
        }
        self.ranges = ranges;
        Ok(())
    }

    // DONTNEED preserves protections. Untouched holes already read as zero
    // on first commitment, so work is bounded by resident data.
    pub fn discard(&self, ram: &Ram, start: usize, end: usize) -> Result<(), i32> {
        let mut ranges = self.ranges;
        ranges.change(start, end - start, Some(0))?;
        for run in &self.runs {
            let first = start.max(run.start);
            let last = end.min(run.end);
            if first >= last { continue; }
            let frame = run.frame + (first - run.start);
            for byte in ram.backing(frame, last - first).ok_or(ENOMEM)? {
                byte.store(0, Relaxed);
            }
        }
        Ok(())
    }

    // Validate every link against monitor records before inspecting its target.
    // This also covers a process whose shim has not populated its low root yet.
    pub fn check_tables(&self, ram: &Ram) {
        for table in self.tables.iter().filter(|t| t.frame != 0) {
            let base = table.prefix << table.shift;
            assert!(base >= START && table.frame < ram.heap_end());
            assert_eq!(ram.1[table.frame / PAGE].load(Relaxed), HIDDEN);
            assert_eq!(ram.table_word(super::guest_pte_address(table.frame)), 0);
            let parent = self.entry(base, table.shift).unwrap();
            assert_eq!(ram.table_word(parent), table.frame as u64 | LINK);
            let shift = table.shift - 9;
            for slot in 0..512 {
                let address = base + (slot << shift);
                let expected = if shift != 12 {
                    self.table(address, shift).map_or(0, |frame| frame as u64 | LINK)
                } else if let Some(run) = self.runs.iter().find(|run| run.contains(address)) {
                    let frame = run.frame + (address - run.start);
                    assert!(frame < ram.heap_end());
                    assert_eq!(ram.table_word(super::guest_pte_address(frame)), 0);
                    let flags = ram.1[frame / PAGE].load(Relaxed);
                    assert_eq!(flags & 0x3f, HIDDEN);
                    match flags >> 6 {
                        0 => 0,
                        1 => GuestPage::Read.encode(frame),
                        3 => GuestPage::Write.encode(frame),
                        _ => panic!("invalid sparse page permissions"),
                    }
                } else { 0 };
                assert_eq!(ram.table_word(table.frame + slot * 8), expected);
            }
        }
    }

    pub fn root_link(&self, slot: usize) -> u64 {
        self.table(slot << 39, 39).map_or(0, |frame| frame as u64 | LINK)
    }
}

#[test]
fn sparse_commit_uses_only_the_private_heap() {
    use super::{Ept, HeapBudget, LinuxPages, Role, guest_pte_address};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: Ram = Ram::with_linux_pages(&HIGH);
    RAM.set_heap_budget(HeapBudget::pages(4).unwrap());
    let mut ept = Ept::new();
    ept.init(&RAM, Role::Linux, include_bytes!(env!("LINUX_HTTPD"))).unwrap();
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
        assert!(RAM.read(guest_pte_address(p), &mut low));
        assert_eq!(low, [0;8]);
    }
    let mut entry = shim_paging::PROCESS_ROOT;
    for shift in [39,30,21,12] {
        let mut bytes = [0;8];
        assert!(RAM.read(entry + ((addr >> shift) & 511) * 8, &mut bytes));
        let word = u64::from_le_bytes(bytes) as usize;
        assert_eq!(word & 4095, if shift == 12 { 0x67 } else { 0x27 });
        entry = word & !4095;
        assert!((floor..floor + 4 * PAGE).contains(&entry));
    }
    assert_eq!(RAM.physical(entry), RAM.physical(addr));
    ept.check_isolation(&RAM, Role::Linux);
    let pte = RAM.11.wait(|s| s.entry(addr, 12)).unwrap();
    RAM.word(pte, GuestPage::Write.encode(floor));
    assert!(std::panic::catch_unwind(std::panic::AssertUnwindSafe(||
        ept.check_isolation(&RAM, Role::Linux))).is_err());
    RAM.word(pte, GuestPage::Write.encode(entry));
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
    RAM.discard(base, 32 << 30).unwrap();
    assert!(RAM.read(addr, &mut data));
    assert_eq!(data, [0; 4]);
    assert!(!RAM.user_range(addr, 1, true));
    assert!(!RAM.user_range(base, 1, false));
    RAM.change_anonymous(addr, PAGE, None).unwrap();
    assert!(RAM.backing(addr, 1).is_none());
    assert!(RAM.map_anonymous(PAGE, 3).is_ok());

}

#[test]
fn sparse_commit_budget_is_reusable() {
    use super::{Ept, HeapBudget, LinuxPages, Role};
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: Ram = Ram::with_linux_pages(&HIGH);
    let mut ept = Ept::new();
    let mut data = [0; 4];
    // Leave spare heap pages so only the run budget limits these commitments.
    RAM.set_heap_budget(HeapBudget::pages((RUNS + 16) as u32).unwrap());
    ept.init(&RAM, Role::Linux, include_bytes!(env!("LINUX_HTTPD"))).unwrap();
    let region = RAM.reserve_address_space(START, (RUNS + 1) * PAGE).unwrap();
    for i in 0..RUNS {
        RAM.change_anonymous(region + i * PAGE, PAGE, Some(3)).unwrap();
    }
    let next = region + RUNS * PAGE;
    assert!(RAM.write(region, b"keep"));
    assert_eq!(RAM.change_anonymous(next, PAGE, Some(3)), Err(ENOMEM));
    assert!(!RAM.user_range(next, PAGE, false));
    assert!(RAM.read(region, &mut data));
    assert_eq!(data, *b"keep");
    RAM.change_anonymous(region, PAGE, None).unwrap();
    RAM.change_anonymous(next, PAGE, Some(3)).unwrap();
    assert!(!RAM.user_range(region, PAGE, false));
    assert!(RAM.read(next, &mut data));
    assert_eq!(data, [0; 4]);
    ept.check_isolation(&RAM, Role::Linux);
}
