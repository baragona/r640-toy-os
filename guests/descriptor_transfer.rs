// SPDX-License-Identifier: GPL-2.0-only
//! Pending SCM_RIGHTS references are local to this service. No descriptor
//! number from the sender is used as a receiver slot.
use super::{Events, Object, Delivery, Slot, BASE, N};
use crate::{files::Files, link::channel::{PackageTable, RIGHTS_LIMIT}};

#[derive(Clone, Copy, PartialEq)]
enum Right { Socket(u8), File(u16), Package(u16) }

#[derive(Clone, Copy)]
pub(super) struct Batch([Option<Right>; RIGHTS_LIMIT]);
impl Batch {
    const EMPTY: Self = Self([None; RIGHTS_LIMIT]);
}

pub(super) struct Queues {
    packets: [Batch; N],
    discarded: u128,
}
impl Queues {
    pub(super) const EMPTY: Self = Self { packets: [Batch::EMPTY; N], discarded: 0 };

    pub(super) fn discard(&mut self, index: usize) {
        if self.packets[index].0[0].is_some() { self.discarded |= 1 << index; }
    }
}

impl Events<'_> {
    fn drop_right(&mut self, files: &mut Files, packages: PackageTable<'_>, right: Right) {
        match right {
            Right::Socket(i) => self.release(i as usize),
            Right::File(id) => files.drop_file(id),
            Right::Package(id) => packages.drop_package(id),
        }
    }

    // Closing the last alias (including at exec) can discard a packet.
    // Drain before the next service request, while all three pools are available.
    pub fn discard_rights(&mut self, files: &mut Files, packages: PackageTable<'_>) {
        while self.rights.discarded != 0 {
            let i = self.rights.discarded.trailing_zeros() as usize;
            self.rights.discarded &= self.rights.discarded - 1;
            let batch = core::mem::replace(&mut self.rights.packets[i], Batch::EMPTY);
            for right in batch.0.into_iter().flatten() { self.drop_right(files, packages, right); }
        }
    }

    pub fn send_rights(&mut self, files: &mut Files, packages: PackageTable<'_>, fd: u64,
        input: &[u8], sender: u32, rights: &[u8]) -> i64 {
        if rights.is_empty() || rights.len() % 4 != 0 || rights.len() > RIGHTS_LIMIT * 4 { return -22; }
        let Some(Object::LocalStream { peer: Some(to), delivery, .. }) =
            self.entry(fd).map(|d| &d.object) else { return -95; };
        let to = *to;
        if *delivery == Delivery::Stream { return -95; }
        if self.rights.packets[to].0[0].is_some() { return -11; }
        let mut batch = Batch::EMPTY;
        let result = 'hold: {
            for (slot, bytes) in batch.0.iter_mut().zip(rights.as_chunks::<4>().0) {
                let source = u64::from(u32::from_le_bytes(*bytes));
                *slot = Some(if let Some(i) = self.index(source) {
                    // Keep the socket graph one edge deep, including aliases.
                    if i == to || self.rights.packets[i].0[0].is_some()
                        || self.rights.packets.iter().any(|q| q.0.contains(&Some(Right::Socket(to as u8))))
                        || !matches!(self.entry(source).map(|d| &d.object), Some(Object::LocalStream { .. }))
                    { break 'hold -95; }
                    self.objects[i].as_mut().unwrap().references += 1;
                    Right::Socket(i as u8)
                } else if let Some(id) = packages.hold_package(source) {
                    Right::Package(id)
                } else if let Some(id) = files.hold_file(source) {
                    Right::File(id)
                } else { break 'hold -9; });
            }
            self.write_from(fd, input, sender)
        };
        if result >= 0 { self.rights.packets[to] = batch; }
        else {
            for right in batch.0.into_iter().flatten() { self.drop_right(files, packages, right); }
        }
        result
    }

    pub fn take_rights(&mut self, files: &mut Files, packages: PackageTable<'_>, fd: u64,
        cloexec: bool, output: &mut [i32]) -> (usize, bool) {
        let Some(i) = self.index(fd) else { return (0, false); };
        let batch = core::mem::replace(&mut self.rights.packets[i], Batch::EMPTY);
        let mut used = 0;
        let mut truncated = false;
        for right in batch.0.into_iter().flatten() {
            let number = if truncated || used == output.len() { None } else { match right {
                Right::Socket(index) => {
                    let target = BASE as usize + index as usize;
                    let slot = &mut self.handles[self.process][target];
                    if slot.is_some() { None } else {
                        *slot = Some(Slot { description: index, cloexec });
                        Some(target as u64)
                    }
                }
                Right::Package(id) => packages.install_package(id, cloexec),
                Right::File(id) => files.install_file(id, cloexec),
            }};
            if let Some(number) = number {
                output[used] = number as i32;
                used += 1;
            } else {
                self.drop_right(files, packages, right);
                truncated = true;
            }
        }
        (used, truncated)
    }
}

#[test]
fn mixed_rights_preserve_order_offsets_and_unlinked_data() {
    let mut e = Events::new();
    let pool = crate::link::channel::PackageSlots::new();
    let sender = pool.table(0).unwrap();
    let receiver = pool.table(1).unwrap();
    let mut files = Files::new();
    let [tx, rx] = e.socket_pair(5).unwrap().map(|fd| fd as u64);
    e.inherit(crate::descriptors::Fork::new(0, 1).unwrap()).unwrap();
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
