// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Per-process descriptor tables for package (image) files, packed into the
// service's reply pages; handles, shared descriptions and close-on-exec flags.
use super::*;

// Description zero never names an image file. Mark its number as occupied
// so open and SCM_RIGHTS skip it while the event table owns the descriptor.
const EVENT_HANDLE: u32 = 1 << 15;
const _: () = assert!(CLOSE_ON_EXEC == 1 << 15);

fn description(handle: u16) -> Option<usize> {
    (handle & !CLOSE_ON_EXEC).checked_sub(1).map(usize::from)
}

#[derive(Clone, Copy)]
pub struct PackageDescriptorPool<'a>(&'a [RpcPage]);

#[derive(Clone, Copy)]
pub struct PackageTable<'a> {
    pool: PackageDescriptorPool<'a>,
    handles: &'a [AtomicU32; PACKAGE_HANDLES],
}
impl<'a> PackageDescriptorPool<'a> {
    pub fn replies(pages: &'a [RpcPage]) -> Self { Self(pages) }

    #[cfg(test)]
    pub fn test_pages() -> Vec<RpcPage> {
        (0..SOCKET_ENDPOINTS).map(|_| RpcPage::empty()).collect()
    }

    // Tables and descriptions are independently packed, sometimes one per page.
    fn locate(self, index: usize, per_page: usize) -> Option<(&'a RpcPage, usize)> {
        let page = self.0.get(index.checked_div(per_page)?)?;
        Some((page, index % per_page))
    }

    pub fn table(self, process: usize) -> Option<PackageTable<'a>> {
        if process >= PROCESS_TABLES { return None; }
        let (page, offset) = self.locate(process, TABLES_PER_PAGE)?;
        let words = page.direction_words.get(DESCRIPTIONS_PER_PAGE..)?;
        let (tables, _) = words.as_chunks::<PACKAGE_HANDLES>();
        Some(PackageTable { pool: self, handles: tables.get(offset)? })
    }

    fn entry(self, index: usize) -> Option<(&'a AtomicU64, &'a AtomicU32)> {
        if index >= PACKAGE_DESCRIPTIONS { return None; }
        let (page, offset) = self.locate(index, DESCRIPTIONS_PER_PAGE)?;
        Some((page.package_descriptions.get(offset)?, page.direction_words.get(offset)?))
    }
    /// Called with the single-threaded parent stopped and the child unpublished.
    pub fn inherit(&self, parent: usize, child_table: usize) -> Option<()> {
        if parent == child_table { return None; }
        let parent = self.table(parent)?;
        let child_table = self.table(child_table)?;
        for (source, target) in parent.handles.iter().zip(child_table.handles) {
            child_table.release(target);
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
        let index = if fd == 0 { PACKAGE_HANDLE_COUNT } else {
            usize::try_from(fd.checked_sub(PACKAGE_FD)?).ok()?
        };
        if fd == 0 || index < PACKAGE_HANDLE_COUNT {
            let handle_word = &self.handles[index];
            let word = handle_word.load(Acquire);
            return (word >> 16 == 0).then_some((handle_word, word));
        }
        self.handles[..PACKAGE_HANDLE_COUNT].iter().find_map(|handle_word| {
            let word = handle_word.load(Acquire);
            (u64::from(word >> 16) == fd).then_some((handle_word, word))
        })
    }
    pub fn descriptor_numbers(&self) -> [u64; PACKAGE_HANDLE_COUNT] {
        core::array::from_fn(|i| match self.handles[i].load(Acquire) >> 16 {
            0 => PACKAGE_FD + i as u64,
            alias => u64::from(alias),
        })
    }
    // The file service serializes descriptor replacement. A sparse alias
    // may occupy the storage for an otherwise unused direct descriptor.
    fn duplicate_target(&self, target: u16) -> Option<(&AtomicU32, u32)> {
        let handles = &self.handles[..PACKAGE_HANDLE_COUNT];
        let index = usize::from(target.checked_sub(u16::try_from(PACKAGE_FD).ok()?)?);
        if let Some(dest) = handles.get(index) {
            let alias = dest.load(Acquire);
            if alias >> 16 != 0 {
                // Move the alias without dropping its reference.
                handles.iter().find(|entry| entry.compare_exchange(0, alias, Release, Relaxed).is_ok())?;
                dest.store(0, Release);
            }
            return Some((dest, 0));
        }
        let dest = self.handle(u64::from(target)).map(|(entry, _)| entry)
            .or_else(|| handles.iter().find(|entry| entry.load(Acquire) == 0))?;
        Some((dest, u32::from(target) << 16))
    }

    // The service serializes replacement with open and descriptor passing.
    // A sparse image alias in the same storage must survive the replacement.
    pub fn reserve_event(&self, fd: u64) -> Option<()> {
        let index = usize::try_from(fd.checked_sub(PACKAGE_FD)?).ok()?;
        if index >= PACKAGE_HANDLE_COUNT { return None; }
        let (dest, _) = self.duplicate_target(u16::try_from(fd).ok()?)?;
        let old = dest.swap(EVENT_HANDLE, core::sync::atomic::Ordering::AcqRel);
        self.drop_package(u16::try_from(old).ok()?);
        Some(())
    }

    pub fn release_event(&self, fd: u64) {
        // An image dup2 may already have replaced the event.
        if let Some((dest, EVENT_HANDLE)) = self.handle(fd) {
            // Replacement is serialized by the service.
            dest.store(0, Release);
        }
    }

    pub fn duplicate_at(&self, source: u64, target: u64, cloexec: bool) -> Option<i64> {
        if target < PACKAGE_FD { return None; }
        let target = u16::try_from(target).ok()?;
        let id = self.hold_package(source)?;
        let Some((dest, tag)) = self.duplicate_target(target) else {
            self.drop_package(id);
            return Some(-24);
        };
        let word = tag | u32::from(id | if cloexec { CLOSE_ON_EXEC } else { 0 });
        let old = dest.swap(word, core::sync::atomic::Ordering::AcqRel);
        self.drop_package(old as u16);
        Some(i64::from(target))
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
        let handle_index = self.handles[..PACKAGE_HANDLE_COUNT].iter().position(|s|
            s.compare_exchange(0, u32::from(handle), Release, Relaxed).is_ok())?;
        Some(PACKAGE_FD + handle_index as u64)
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
        self.handles[PACKAGE_HANDLE_COUNT].store(u32::from(id), Release);
        Some(())
    }
    pub fn close_all(&self) {
        for handle in self.handles { self.release(handle); }
    }
    fn description_word(&self, fd: u64) -> Option<&AtomicU64> {
        Some(self.pool.entry(description(self.handle(fd)?.1 as u16)?)?.0)
    }
    pub fn cloexec(&self, fd: u64) -> Option<bool> {
        let handle = self.handle(fd)?.1 as u16;
        description(handle).map(|_| handle & CLOSE_ON_EXEC != 0)
    }
    pub fn set_cloexec(&self, fd: u64, enabled: bool) -> Option<()> {
        let (handle_word, old) = self.handle(fd)?;
        description(old as u16)?;
        let new = (old & !u32::from(CLOSE_ON_EXEC)) | if enabled { u32::from(CLOSE_ON_EXEC) } else { 0 };
        handle_word.compare_exchange(old, new, Release, Relaxed).ok().map(|_| ())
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
        let Some((handle_word, _)) = self.handle(fd) else { return false; };
        self.release(handle_word)
    }
    fn release(&self, handle_word: &AtomicU32) -> bool {
        let Some(id) = description(handle_word.swap(0, core::sync::atomic::Ordering::AcqRel) as u16) else { return false; };
        let Some((_, refs)) = self.pool.entry(id) else { return false; };
        refs.fetch_sub(1, core::sync::atomic::Ordering::AcqRel);
        true
    }
    pub fn lookup(&self, fd: u64) -> Option<(usize, u32)> {
        let word = self.description_word(fd)?.load(Acquire);
        Some((((word >> 32).checked_sub(1)?) as usize, word as u32))
    }
    pub fn advance(&self, fd: u64, index: usize, pos: u32, count: usize) -> Option<()> {
        let end = pos.checked_add(u32::try_from(count).ok()?)?;
        self.reposition(fd, index, pos, end)
    }
    pub fn reposition(&self, fd: u64, index: usize, pos: u32, end: u32) -> Option<()> {
        let tag = u64::from(u32::try_from(index.checked_add(1)?).ok()?) << 32;
        self.description_word(fd)?.compare_exchange(tag | u64::from(pos), tag | u64::from(end),
            core::sync::atomic::Ordering::AcqRel, Relaxed).ok()?;
        Some(())
    }
}

#[test]
fn package_inheritance_across_reply_pages_preserves_one_cursor() {
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let parent = pool.table(0).unwrap();
    let last = PROCESS_TABLES - 1;
    assert!(last >= TABLES_PER_PAGE);
    let child_table = pool.table(last).unwrap();
    let fd = parent.open(17, false).unwrap();
    pool.inherit(0, last).unwrap();
    child_table.advance(fd, 17, 0, 9).unwrap();
    assert_eq!(parent.lookup(fd), Some((17, 9)));
    assert!(parent.close(fd));
    assert_eq!(child_table.lookup(fd), Some((17, 9)));
    assert!(child_table.close(fd));
    assert!(pool.table(PROCESS_TABLES).is_none());
    assert!(pool.entry(PACKAGE_DESCRIPTIONS).is_none());
    assert!(PackageDescriptorPool::replies(&pages[..1]).table(last).is_none());
}

#[test]
fn shared_package_budget_reuses_only_released_descriptions() {
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    for n in 0..PACKAGE_DESCRIPTIONS {
        let table = pool.table(n / PACKAGE_HANDLE_COUNT).unwrap();
        assert_eq!(table.open(n as u64, false), Some(PACKAGE_FD + (n % PACKAGE_HANDLE_COUNT) as u64));
    }
    let last = pool.table(PROCESS_TABLES - 1).unwrap();
    assert_eq!(last.open(0, false), None);
    let first = pool.table(0).unwrap();
    assert!(first.close(PACKAGE_FD));
    assert_eq!(first.open(99, false), Some(PACKAGE_FD));
    assert_eq!(first.lookup(PACKAGE_FD), Some((99, 0)));
    assert_eq!(first.lookup(PACKAGE_FD + 1), Some((1, 0)));
}

#[test]
fn package_page_lookup_handles_single_and_packed_entries() {
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    for (index, per_page, expected_page, expected_offset) in [
        (0, 1, 0, 0),
        (1, 1, 1, 0),
        (2, 3, 0, 2),
        (3, 3, 1, 0),
        (4, 3, 1, 1),
    ] {
        let (page, offset) = pool.locate(index, per_page).unwrap();
        assert!(core::ptr::eq(page, &pages[expected_page]));
        assert_eq!(offset, expected_offset);
    }
    assert!(pool.locate(pages.len(), 1).is_none());
    assert!(pool.locate(0, 0).is_none());
}

#[test]
fn one_process_can_use_the_available_image_descriptor_budget() {
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let parent = pool.table(0).unwrap();
    let count = PACKAGE_DESCRIPTIONS.min(EVENT_DESCRIPTORS);
    for index in 0..count {
        assert_eq!(parent.open(index as u64, false), Some(PACKAGE_FD + index as u64));
    }
    assert_eq!(parent.open(0, false), None);
    pool.inherit(0, 1).unwrap();
    let last = PACKAGE_FD + count as u64 - 1;
    assert!(parent.close(last));
    assert_eq!(pool.table(1).unwrap().lookup(last), Some((count - 1, 0)));
}

#[test]
fn direct_replacement_preserves_an_unrelated_sparse_alias() {
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let table = pool.table(0).unwrap();
    let source = table.open(7, false).unwrap();
    let high = PACKAGE_FD + PACKAGE_HANDLE_COUNT as u64;
    let direct = source + 1;
    assert_eq!(table.duplicate_at(source, high, true), Some(high as i64));
    assert_eq!(table.duplicate_at(source, direct, false), Some(direct as i64));
    assert!(table.close(source));
    table.advance(direct, 7, 0, 4).unwrap();
    assert_eq!(table.lookup(high), Some((7, 4)));
    assert_eq!(table.cloexec(high), Some(true));
    assert!(table.close(high));
    assert_eq!(table.lookup(direct), Some((7, 4)));
    assert!(table.close(direct));
}

#[test]
fn socket_frames_preserve_call_pins_and_reply_descriptors() {
    let call = RpcPage::empty();
    let replies = PackageDescriptorPool::test_pages();
    let rpc = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &call, peer: &replies[0] };
    let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: rpc.peer, peer: rpc.own };
    let table = PackageDescriptorPool::replies(&replies).table(0).unwrap();
    let fd = table.open(17, true).unwrap();
    for pin in rpc.socket_control().mapped_files() {
        pin.store(7, Release);
    }
    assert!(rpc.send(&[1; 32 + SOCKET_PAYLOAD]));
    assert!(service.send(&[2; 8 + SOCKET_PAYLOAD]));
    let mut bytes = [0; RPC_FRAME_BYTES];
    assert_eq!(service.receive(&mut bytes), ReceiveResult::Message(32 + SOCKET_PAYLOAD));
    assert_eq!(rpc.receive(&mut bytes), ReceiveResult::Message(8 + SOCKET_PAYLOAD));
    assert!(service.socket_control().mapped_files().iter().all(|pin| pin.load(Acquire) == 7));
    call.reset_retired();
    assert!(service.socket_control().mapped_files().iter().all(|pin| pin.load(Acquire) == 0));
    assert_eq!(table.lookup(fd), Some((17, 0)));
    assert_eq!(table.cloexec(fd), Some(true));
    replies[0].reset_retired();
    assert_eq!(table.lookup(fd), None);
}
