// SPDX-License-Identifier: GPL-2.0-only
// SCM_RIGHTS: queues descriptors passed over local Unix sockets until the receiver installs them in its own table.
//! Pending SCM_RIGHTS references are local to this service. No descriptor
//! number from the sender is used as a receiver slot.
use super::{EventDescriptors, EventObject, MessageDelivery, OBJECTS};
use crate::{open_files::OpenFiles, shared_memory_mappings::guest_memory_layout::{PackageTable, RIGHTS_LIMIT}};

#[derive(Clone, Copy, PartialEq)]
enum DescriptorPoolKind { Socket, File, Package }

#[derive(Clone, Copy, PartialEq)]
struct HeldDescriptor { pool: DescriptorPoolKind, id: u16 }

#[derive(Clone, Copy)]
pub(super) struct DescriptorBatch([Option<HeldDescriptor>; RIGHTS_LIMIT]);
impl DescriptorBatch {
    const EMPTY: Self = Self([None; RIGHTS_LIMIT]);
}

const WORD_BITS: usize = usize::BITS as usize;
const WORDS: usize = OBJECTS.div_ceil(WORD_BITS);

pub(super) struct DescriptorQueues {
    packets: [DescriptorBatch; OBJECTS],
    discarded: [usize; WORDS],
}
impl DescriptorQueues {
    pub(super) const EMPTY: Self = Self { packets: [DescriptorBatch::EMPTY; OBJECTS], discarded: [0; WORDS] };

    pub(super) fn discard(&mut self, index: usize) {
        if self.packets[index].0[0].is_some() {
            self.discarded[index / WORD_BITS] |= 1 << (index % WORD_BITS);
        }
    }

    fn pop_discarded(&mut self) -> Option<DescriptorBatch> {
        let (word_index, bits) = self.discarded.iter_mut().enumerate().find(|(_, bits)| **bits != 0)?;
        let index = word_index * WORD_BITS + bits.trailing_zeros() as usize;
        *bits &= *bits - 1;
        Some(core::mem::replace(&mut self.packets[index], DescriptorBatch::EMPTY))
    }
}

// A queued reference is consumed exactly once, including failed sends,
// short control buffers and receivers with no free descriptors.
trait TransferPool {
    fn pool(&self) -> DescriptorPoolKind;
    fn hold(&mut self, fd: u64, receiver: usize) -> Result<Option<u16>, i64>;
    fn install_held(&mut self, id: u16, cloexec: bool) -> Option<u64>;
    fn release_held(&mut self, id: u16);

    fn finish(&mut self, id: u16, install: Option<bool>) -> Option<u64> {
        let fd = install.and_then(|cloexec| self.install_held(id, cloexec));
        if fd.is_none() { self.release_held(id); }
        fd
    }
}

impl TransferPool for EventDescriptors<'_> {
    fn pool(&self) -> DescriptorPoolKind { DescriptorPoolKind::Socket }
    fn hold(&mut self, fd: u64, receiver: usize) -> Result<Option<u16>, i64> {
        let Some(i) = self.index(fd) else { return Ok(None); };
        // Keep the socket graph one edge deep, including aliases.
        if i == receiver || self.rights.packets[i].0[0].is_some()
            || self.rights.packets.iter().any(|q| q.0.contains(&Some(HeldDescriptor { pool: self.pool(), id: receiver as u16 })))
            || !matches!(self.entry(fd).map(|d| &d.object), Some(EventObject::LocalStream { .. }))
        { return Err(-95); }
        let refs = &mut self.objects[i].as_mut().unwrap().references;
        *refs = refs.checked_add(1).ok_or(-24i64)?;
        Ok(Some(i as u16))
    }
    fn install_held(&mut self, id: u16, cloexec: bool) -> Option<u64> { self.install(id, cloexec) }
    fn release_held(&mut self, id: u16) { self.release(id.into()); }
}

impl TransferPool for OpenFiles {
    fn pool(&self) -> DescriptorPoolKind { DescriptorPoolKind::File }
    fn hold(&mut self, fd: u64, _: usize) -> Result<Option<u16>, i64> {
        Ok(self.hold_file(fd))
    }
    fn install_held(&mut self, id: u16, cloexec: bool) -> Option<u64> { self.install_file(id, cloexec) }
    fn release_held(&mut self, id: u16) { self.drop_file(id); }
}

impl TransferPool for PackageTable<'_> {
    fn pool(&self) -> DescriptorPoolKind { DescriptorPoolKind::Package }
    fn hold(&mut self, fd: u64, _: usize) -> Result<Option<u16>, i64> {
        Ok(self.hold_package(fd))
    }
    fn install_held(&mut self, id: u16, cloexec: bool) -> Option<u64> { self.install_package(id, cloexec) }
    fn release_held(&mut self, id: u16) { self.drop_package(id); }
}

impl EventDescriptors<'_> {
    // One registry determines both lookup order and the recipient of
    // install/release. Only the service constructs these handles.
    fn transfer_pools<'a>(&'a mut self, files: &'a mut OpenFiles, packages: &'a mut PackageTable<'_>)
        -> [&'a mut dyn TransferPool; 3] {
        [self, packages, files]
    }

    fn finish_right(&mut self, files: &mut OpenFiles, mut packages: PackageTable<'_>,
        right: HeldDescriptor, install: Option<bool>) -> Option<u64> {
        self.transfer_pools(files, &mut packages).into_iter()
            .find(|pool| pool.pool() == right.pool)?.finish(right.id, install)
    }

    // Closing the last alias (including at exec) can discard a packet.
    // Drain before the next service request, while all three pools are available.
    pub(crate) fn discard_rights(&mut self, files: &mut OpenFiles, packages: PackageTable<'_>) {
        while let Some(batch) = self.rights.pop_discarded() {
            for right in batch.0.into_iter().flatten() { self.finish_right(files, packages, right, None); }
        }
    }

    pub(crate) fn send_rights(&mut self, files: &mut OpenFiles, mut packages: PackageTable<'_>, fd: u64,
        input: &[u8], sender: u32, rights: &[u8]) -> i64 {
        if rights.is_empty() || rights.len() % 4 != 0 || rights.len() > RIGHTS_LIMIT * 4 { return -22; }
        let Some(EventObject::LocalStream { peer: Some(to), delivery, .. }) =
            self.entry(fd).map(|d| &d.object) else { return -95; };
        let to = *to;
        if *delivery == MessageDelivery::Stream {
            // Keep one batch at the head of the byte queue. Backpressure
            // avoids attaching it to bytes from an earlier plain write.
            if input.is_empty() { return 0; }
            if !matches!(self.objects[to].as_ref().map(|d| &d.object),
                Some(EventObject::LocalStream { buffer: Some(i), .. }) if self.streams[*i].reader().available() == Ok(0)) { return -11; }
        }
        if self.rights.packets[to].0[0].is_some() { return -11; }
        let mut batch = DescriptorBatch::EMPTY;
        let held = batch.0.iter_mut().zip(rights.as_chunks::<4>().0).try_for_each(|(destination, bytes)| {
            let source = u64::from(u32::from_le_bytes(*bytes));
            for pool in self.transfer_pools(files, &mut packages) {
                if let Some(id) = pool.hold(source, to)? {
                    *destination = Some(HeldDescriptor { pool: pool.pool(), id });
                    return Ok(());
                }
            }
            Err(-9i64)
        });
        let result = held.map_or_else(|errno| errno, |()| self.write_from(fd, input, sender));
        if result >= 0 { self.rights.packets[to] = batch; }
        else {
            for right in batch.0.into_iter().flatten() { self.finish_right(files, packages, right, None); }
        }
        result
    }

    pub(crate) fn take_rights(&mut self, files: &mut OpenFiles, packages: PackageTable<'_>, fd: u64,
        cloexec: bool, output: &mut [i32]) -> (usize, bool) {
        let Some(i) = self.index(fd) else { return (0, false); };
        let batch = core::mem::replace(&mut self.rights.packets[i], DescriptorBatch::EMPTY);
        let mut used = 0;
        let mut truncated = false;
        for right in batch.0.into_iter().flatten() {
            let install = (!truncated && used < output.len()).then_some(cloexec);
            let number = self.finish_right(files, packages, right, install);
            if let Some(number) = number {
                output[used] = number as i32;
                used += 1;
            } else {
                truncated = true;
            }
        }
        (used, truncated)
    }
}

#[test]
fn mixed_rights_preserve_order_offsets_and_unlinked_data() {
    let mut e = EventDescriptors::new();
    let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let sender = pool.table(0).unwrap();
    let receiver = pool.table(1).unwrap();
    let mut files = OpenFiles::new();
    let [tx, rx] = e.socket_pair(5).unwrap().map(|fd| fd as u64);
    e.inherit(crate::open_descriptions::DescriptorFork::new(0, 1).unwrap()).unwrap();
    let [a, b] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    let file = files.create_temp((-100i64) as u64, b"/tmp/batch", 0x42, 0o600).unwrap() as u64;
    assert_eq!(files.write(file, b"abc"), Ok(3));
    assert_eq!(files.seek(file, 1, 0), 1);
    assert_eq!(files.unlink(b"/tmp/batch"), 0);
    let package = sender.open(9, false).unwrap();
    sender.advance(package, 9, 0, 3).unwrap();
    let words = [a, file, package, file, u64::MAX].map(|n| (n as u32).to_le_bytes()).concat();
    assert_eq!(e.send_rights(&mut files, sender, tx, b"x", 9, &words), -9);
    assert_eq!(e.read(rx, &mut [0]), -11);
    assert_eq!(e.send_rights(&mut files, sender, tx, b"x", 9, &words[..16]), 1);
    assert_eq!(files.close(file), 0);
    assert!(sender.close(package));
    assert_eq!(e.close(a), 0);
    e.select_process(1).unwrap();
    files.select_process(1).unwrap();
    let mut received = [-1; 4];
    assert_eq!(e.take_rights(&mut files, receiver, rx, false, &mut received), (4, false));
    let [socket, first, image, second] = received.map(|n| n as u64);
    assert_eq!(e.read(rx, &mut [0]), 1);
    assert_eq!(receiver.lookup(image), Some((9, 3)));
    assert_ne!(first, second);
    let mut buf = [0];
    assert_eq!(files.read(first, &mut buf), Ok(1));
    assert_eq!(buf, *b"b");
    assert_eq!(files.read(second, &mut buf), Ok(1));
    assert_eq!(buf, *b"c");
    assert_eq!(e.close(socket), 0);
    e.select_process(0).unwrap();
    assert_eq!(e.read(b, &mut buf), 0);
}

#[test]
fn stream_rights_belong_to_the_first_byte_of_the_send() {
    let mut e = EventDescriptors::new();
    let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let packages = pool.table(0).unwrap();
    let mut files = OpenFiles::new();
    let [tx, rx] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    let [a, b] = e.socket_pair(1).unwrap();
    let rights = a.to_le_bytes();
    assert_eq!(e.write_from(tx, b"a", 1), 1);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"bc", 1, &rights), -11);
    let mut received = [-1];
    assert_eq!(e.take_rights(&mut files, packages, rx, false, &mut received), (0, false));
    assert_eq!(e.read(rx, &mut [0]), 1);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"bc", 1, &rights), 2);
    assert_eq!(e.close(a as u64), 0);
    assert_eq!(e.take_rights(&mut files, packages, rx, true, &mut received), (1, false));
    let mut byte = [0];
    assert_eq!(e.read(rx, &mut byte), 1);
    assert_eq!(byte, *b"b");
    assert_eq!(e.take_rights(&mut files, packages, rx, true, &mut received), (0, false));
    assert_eq!(e.read(rx, &mut byte), 1);
    assert_eq!(byte, *b"c");
    assert_eq!(e.write_from(received[0] as u64, b"z", 1), 1);
    assert_eq!(e.read(b as u64, &mut byte), 1);
    assert_eq!(byte, *b"z");
}

#[test]
fn discard_releases_every_queued_batch_once_across_the_object_pool() {
    let mut queues = DescriptorQueues::EMPTY;
    for i in (0..OBJECTS).rev() {
        queues.packets[i].0[0] = Some(HeldDescriptor { pool: DescriptorPoolKind::Socket, id: i as u16 });
        queues.discard(i);
        queues.discard(i);
    }
    for i in 0..OBJECTS {
        assert!(queues.pop_discarded().unwrap().0[0] == Some(HeldDescriptor { pool: DescriptorPoolKind::Socket, id: i as u16 }));
        assert!(queues.packets[i].0[0].is_none());
    }
    assert!(queues.pop_discarded().is_none());
}

#[test]
fn passed_image_handles_fill_the_budget_without_displacing_sockets() {
    use crate::shared_memory_mappings::guest_memory_layout::{
        PackageDescriptorPool, EVENT_DESCRIPTORS, PACKAGE_FD, PROCESS_TABLES,
    };
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let sender = pool.table(0).unwrap();
    let receiver = pool.table(1).unwrap();
    let mut events = EventDescriptors::new();
    let mut files = OpenFiles::new();
    let [tx, rx] = events.socket_pair(5).unwrap().map(|fd| fd as u64);
    events.inherit(crate::open_descriptions::DescriptorFork::new(0, 1).unwrap()).unwrap();
    let fill_pool = || {
        let mut count = 0;
        for process in 0..PROCESS_TABLES {
            let table = pool.table(process).unwrap();
            while table.open(count, false).is_some() { count += 1; }
        }
        count as usize
    };
    let budget = fill_pool();
    for process in 0..PROCESS_TABLES {
        let table = pool.table(process).unwrap();
        for fd in table.descriptor_numbers() { table.close(fd); }
    }
    let capacity = budget.min(EVENT_DESCRIPTORS);
    let source = sender.open(42, false).unwrap();
    let rights = (source as u32).to_le_bytes();
    let mut received = [-1];
    for index in 0..=capacity {
        events.select_process(0).unwrap();
        assert_eq!(events.send_rights(&mut files, sender, tx, b"x", 1, &rights), 1);
        events.select_process(1).unwrap();
        let result = events.take_rights(&mut files, receiver, rx, true, &mut received);
        assert_eq!(events.read(rx, &mut [0]), 1);
        if index == capacity {
            assert_eq!(result, (0, true));
            break;
        }
        assert_eq!(result, (1, false));
        let fd = received[0] as u64;
        assert_eq!(fd, PACKAGE_FD + index as u64);
        assert!(fd < tx && fd < rx);
        assert_eq!(receiver.cloexec(fd), Some(true));
    }
    assert!(sender.close(source));
    let last = PACKAGE_FD + capacity as u64 - 1;
    assert_eq!(receiver.lookup(last), Some((42, 0)));
    for fd in PACKAGE_FD..=last {
        assert!(receiver.close(fd));
    }
    // A truncated transfer must release its queued reference too.
    assert_eq!(fill_pool(), budget);
}
