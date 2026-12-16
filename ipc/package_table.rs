// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Per-process descriptor tables for package (image) files, packed into the
// service's reply pages; handles, shared descriptions and close-on-exec flags.
use super::*;

pub const PACKAGE_FD: u64 = 24;
pub(crate) const PACKAGE_SLOTS: usize = 8;
// The final handle is reserved for stdin redirected from an image file.
const PACKAGE_HANDLES: usize = PACKAGE_SLOTS + 1;
// Fork copies handles and shares descriptions. Spread both across the
// service's existing reply pages. No extra mappings or writers are needed.
const TABLES_PER_PAGE: usize = PROCESS_TABLES.div_ceil(SOCKET_ENDPOINTS);
const PACKAGE_DESCRIPTIONS: usize = budget(option_env!("PACKAGE_DESCRIPTIONS"),
    PACKAGE_SLOTS * PROCESS_TABLES, PACKAGE_SLOTS * PROCESS_TABLES);
const DESCRIPTIONS_PER_PAGE: usize = PACKAGE_DESCRIPTIONS.div_ceil(SOCKET_ENDPOINTS);
const _: () = assert!(PACKAGE_DESCRIPTIONS >= PACKAGE_SLOTS);
// One atomic slot publishes the one-based description and descriptor flag
// together. Zero is vacant. Only the service mutates flags, the monitor
// copies the whole slot at fork and reads the description for mmap.
const CLOSE_ON_EXEC: u16 = 1 << 15;
const _: () = assert!(PACKAGE_DESCRIPTIONS < CLOSE_ON_EXEC as usize);
fn description(handle: u16) -> Option<usize> {
    (handle & !CLOSE_ON_EXEC).checked_sub(1).map(usize::from)
}

// Each live handle or queued descriptor owns one reference. A service
// queues at most one batch per event object, indexed by its u128 mask.
const _: () = assert!(PACKAGE_HANDLES * PROCESS_TABLES + (u128::BITS as usize + 1) * RIGHTS_LIMIT < u16::MAX as usize);
pub(super) struct PackageShard {
    handles: [[AtomicU32; PACKAGE_HANDLES]; TABLES_PER_PAGE],
    descriptions: [AtomicU64; DESCRIPTIONS_PER_PAGE],
    references: [AtomicU16; DESCRIPTIONS_PER_PAGE],
}
impl PackageShard {
    pub(super) const fn new() -> Self {
        Self {
            handles: [const { [const { AtomicU32::new(0) }; PACKAGE_HANDLES] }; TABLES_PER_PAGE],
            descriptions: [const { AtomicU64::new(0) }; DESCRIPTIONS_PER_PAGE],
            references: [const { AtomicU16::new(0) }; DESCRIPTIONS_PER_PAGE],
        }
    }
}

#[derive(Clone, Copy)]
pub struct PackageSlots<'a>(&'a [Page]);

#[derive(Clone, Copy)]
pub struct PackageTable<'a> {
    pool: PackageSlots<'a>,
    handles: &'a [AtomicU32; PACKAGE_HANDLES],
}
impl<'a> PackageSlots<'a> {
    pub fn replies(pages: &'a [Page]) -> Self { Self(pages) }

    #[cfg(test)]
    pub fn test_pages() -> Vec<Page> {
        (0..SOCKET_ENDPOINTS).map(|_| Page::empty()).collect()
    }

    pub fn table(self, process: usize) -> Option<PackageTable<'a>> {
        if process >= PROCESS_TABLES { return None; }
        let page = self.0.get(process / TABLES_PER_PAGE)?;
        Some(PackageTable { pool: self, handles: &page.packages.handles[process % TABLES_PER_PAGE] })
    }

    fn entry(self, index: usize) -> Option<(&'a AtomicU64, &'a AtomicU16)> {
        if index >= PACKAGE_DESCRIPTIONS { return None; }
        let shard = &self.0.get(index / DESCRIPTIONS_PER_PAGE)?.packages;
        let slot = index % DESCRIPTIONS_PER_PAGE;
        Some((&shard.descriptions[slot], &shard.references[slot]))
    }
    /// Called with the single-threaded parent stopped and the child unpublished.
    pub fn inherit(&self, parent: usize, child: usize) -> Option<()> {
        if parent == child { return None; }
        let parent = self.table(parent)?;
        let child = self.table(child)?;
        for (source, target) in parent.handles.iter().zip(child.handles) {
            child.release(target);
            let id = source.load(Acquire);
            if let Some(index) = description(id as u16) {
                self.entry(index)?.1.fetch_add(1, Relaxed);
                target.store(id, Release);
            }
        }
        Some(())
    }
}
impl PackageTable<'_> {
    // A nonzero upper half names a sparse dup target. The fd and the
    // description are sampled together, even during concurrent lookup.
    fn handle(&self, fd: u64) -> Option<(&AtomicU32, u32)> {
        let index = if fd == 0 { PACKAGE_SLOTS } else {
            usize::try_from(fd.checked_sub(PACKAGE_FD)?).ok()?
        };
        if fd == 0 || index < PACKAGE_SLOTS {
            let slot = &self.handles[index];
            let word = slot.load(Acquire);
            return (word >> 16 == 0).then_some((slot, word));
        }
        self.handles[..PACKAGE_SLOTS].iter().find_map(|slot| {
            let word = slot.load(Acquire);
            (u64::from(word >> 16) == fd).then_some((slot, word))
        })
    }
    pub fn descriptor_numbers(&self) -> [u64; PACKAGE_SLOTS] {
        core::array::from_fn(|i| match self.handles[i].load(Acquire) >> 16 {
            0 => PACKAGE_FD + i as u64,
            alias => u64::from(alias),
        })
    }
    pub fn duplicate_high(&self, source: u64, target: u64, cloexec: bool) -> Option<i64> {
        if target < PACKAGE_FD + PACKAGE_SLOTS as u64 || target > u16::MAX as u64 { return None; }
        let id = self.hold_package(source)?;
        let dest = self.handle(target).map(|(slot, _)| slot)
            .or_else(|| self.handles[..PACKAGE_SLOTS].iter().find(|slot| slot.load(Acquire) == 0));
        let Some(dest) = dest else { self.drop_package(id); return Some(-24); };
        let word = ((target as u32) << 16) | u32::from(id | if cloexec { CLOSE_ON_EXEC } else { 0 });
        let old = dest.swap(word, core::sync::atomic::Ordering::AcqRel);
        self.drop_package(old as u16);
        Some(target as i64)
    }
    // The service holds the same description and cursor while SCM_RIGHTS
    // is queued. A receiver gets a fresh descriptor in its own table.
    pub fn hold_package(&self, fd: u64) -> Option<u16> {
        let id = self.handle(fd)?.1 as u16 & !CLOSE_ON_EXEC;
        self.pool.entry(description(id)?)?.1.fetch_add(1, Relaxed);
        Some(id)
    }
    pub fn install_package(&self, id: u16, cloexec: bool) -> Option<u64> {
        let handle = id | if cloexec { CLOSE_ON_EXEC } else { 0 };
        let slot = self.handles[..PACKAGE_SLOTS].iter().position(|s|
            s.compare_exchange(0, u32::from(handle), Release, Relaxed).is_ok())?;
        Some(PACKAGE_FD + slot as u64)
    }
    pub fn drop_package(&self, id: u16) {
        if let Some((_, refs)) = description(id).and_then(|i| self.pool.entry(i)) {
            refs.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
        }
    }
    // Only the serial file service installs or replaces a redirection.
    pub fn redirect_stdin(&self, fd: u64) -> Option<()> {
        let id = self.hold_package(fd)?;
        self.close(0);
        self.handles[PACKAGE_SLOTS].store(u32::from(id), Release);
        Some(())
    }
    pub fn close_all(&self) {
        for handle in self.handles { self.release(handle); }
    }
    fn slot(&self, fd: u64) -> Option<&AtomicU64> {
        Some(self.pool.entry(description(self.handle(fd)?.1 as u16)?)?.0)
    }
    pub fn cloexec(&self, fd: u64) -> Option<bool> {
        let handle = self.handle(fd)?.1 as u16;
        description(handle).map(|_| handle & CLOSE_ON_EXEC != 0)
    }
    pub fn set_cloexec(&self, fd: u64, enabled: bool) -> Option<()> {
        let (slot, old) = self.handle(fd)?;
        description(old as u16)?;
        let new = (old & !u32::from(CLOSE_ON_EXEC)) | if enabled { u32::from(CLOSE_ON_EXEC) } else { 0 };
        slot.compare_exchange(old, new, Release, Relaxed).ok().map(|_| ())
    }
    pub fn open(&self, index: u64, cloexec: bool) -> Option<u64> {
        let tag = u64::from(u32::try_from(index.checked_add(1)?).ok()?) << 32;
        let (id, (record, refs)) = (0..PACKAGE_DESCRIPTIONS).find_map(|id| {
            let entry = self.pool.entry(id)?;
            entry.1.compare_exchange(0, 1, core::sync::atomic::Ordering::AcqRel, Relaxed).ok()?;
            Some((id, entry))
        })?;
        record.store(tag, Release);
        let fd = self.install_package(id as u16 + 1, cloexec);
        if fd.is_none() { refs.store(0, Release); }
        fd
    }
    pub fn close(&self, fd: u64) -> bool {
        let Some((slot, _)) = self.handle(fd) else { return false; };
        self.release(slot)
    }
    fn release(&self, slot: &AtomicU32) -> bool {
        let Some(id) = description(slot.swap(0, core::sync::atomic::Ordering::AcqRel) as u16) else { return false; };
        let Some((_, refs)) = self.pool.entry(id) else { return false; };
        refs.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
        true
    }
    pub fn lookup(&self, fd: u64) -> Option<(usize, u32)> {
        let word = self.slot(fd)?.load(Acquire);
        Some((((word >> 32).checked_sub(1)?) as usize, word as u32))
    }
    pub fn advance(&self, fd: u64, index: usize, pos: u32, count: usize) -> Option<()> {
        let end = pos.checked_add(u32::try_from(count).ok()?)?;
        self.reposition(fd, index, pos, end)
    }
    pub fn reposition(&self, fd: u64, index: usize, pos: u32, end: u32) -> Option<()> {
        let tag = u64::from(u32::try_from(index.checked_add(1)?).ok()?) << 32;
        self.slot(fd)?.compare_exchange(tag | u64::from(pos), tag | u64::from(end),
            core::sync::atomic::Ordering::AcqRel, Relaxed).ok()?;
        Some(())
    }
}

#[test]
fn package_inheritance_across_reply_pages_preserves_one_cursor() {
    let pages = PackageSlots::test_pages();
    let pool = PackageSlots::replies(&pages);
    let parent = pool.table(0).unwrap();
    let last = PROCESS_TABLES - 1;
    assert!(last >= TABLES_PER_PAGE);
    let child = pool.table(last).unwrap();
    let fd = parent.open(17, false).unwrap();
    pool.inherit(0, last).unwrap();
    child.advance(fd, 17, 0, 9).unwrap();
    assert_eq!(parent.lookup(fd), Some((17, 9)));
    assert!(parent.close(fd));
    assert_eq!(child.lookup(fd), Some((17, 9)));
    assert!(child.close(fd));
    assert!(pool.table(PROCESS_TABLES).is_none());
    assert!(pool.entry(PACKAGE_DESCRIPTIONS).is_none());
    assert!(PackageSlots::replies(&pages[..1]).table(last).is_none());
}

#[test]
fn shared_package_budget_reuses_only_released_descriptions() {
    let pages = PackageSlots::test_pages();
    let pool = PackageSlots::replies(&pages);
    for n in 0..PACKAGE_DESCRIPTIONS {
        let table = pool.table(n / PACKAGE_SLOTS).unwrap();
        assert_eq!(table.open(n as u64, false), Some(PACKAGE_FD + (n % PACKAGE_SLOTS) as u64));
    }
    let last = pool.table(PROCESS_TABLES - 1).unwrap();
    assert_eq!(last.open(0, false), None);
    let first = pool.table(0).unwrap();
    assert!(first.close(PACKAGE_FD));
    assert_eq!(first.open(99, false), Some(PACKAGE_FD));
    assert_eq!(first.lookup(PACKAGE_FD), Some((99, 0)));
    assert_eq!(first.lookup(PACKAGE_FD + 1), Some((1, 0)));
}
