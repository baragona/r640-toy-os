// SPDX-License-Identifier: GPL-2.0-only
// Open descriptions: per-process descriptor slot tables shared by every object pool, with fork and close-on-exec handling.
#![forbid(unsafe_code)]

use crate::shared_memory_mappings::guest_memory_layout::{PackageTable, PROCESS_TABLES};

// Fork copies slots, not the open descriptions they refer to. Each object
// pool keeps its own compact index width and last-close cleanup.
#[derive(Clone, Copy)]
pub(crate) struct DescriptorEntry<Index> {
    pub description: Index,
    pub cloexec: bool,
}

pub(crate) type DescriptorTables<Index, const N: usize> = [[Option<DescriptorEntry<Index>>; N]; PROCESS_TABLES];

// Handle ownership is process-local. Each pool releases its own description
// (including last-close side effects), but all use the same selection rule.
pub(crate) enum DescriptorClose { All, OnExec }

pub(crate) trait DescriptorPool {
    fn descriptors(&self) -> impl Iterator<Item = u64> + 'static;
    fn descriptor_flag(&self, fd: u64) -> Option<bool>;
    fn release_descriptor(&mut self, fd: u64);

    fn close_descriptors(&mut self, mode: DescriptorClose) {
        for fd in self.descriptors() {
            if self.descriptor_flag(fd).is_some_and(|cloexec| matches!(mode, DescriptorClose::All) || cloexec) {
                self.release_descriptor(fd);
            }
        }
    }
}

impl DescriptorPool for PackageTable<'_> {
    fn descriptors(&self) -> impl Iterator<Item = u64> + 'static { self.descriptor_numbers().into_iter() }
    fn descriptor_flag(&self, fd: u64) -> Option<bool> { self.cloexec(fd) }
    fn release_descriptor(&mut self, fd: u64) { self.close(fd); }
}

impl<T, const N: usize> DescriptorPool for [Option<DescriptorEntry<T>>; N] {
    fn descriptors(&self) -> impl Iterator<Item = u64> + 'static { 0..N as u64 }
    fn descriptor_flag(&self, fd: u64) -> Option<bool> {
        self.get(fd as usize)?.as_ref().map(|descriptor| descriptor.cloexec)
    }
    fn release_descriptor(&mut self, fd: u64) { if let Some(descriptor) = self.get_mut(fd as usize) { *descriptor = None; } }
}

// Validate both ends before releasing anything from the destination.
#[derive(Clone, Copy)]
pub(crate) struct DescriptorFork {
    parent: usize,
    child_table: usize,
}

impl DescriptorFork {
    pub(crate) fn new(parent: usize, child_table: usize) -> Option<Self> {
        (parent != child_table && parent < PROCESS_TABLES && child_table < PROCESS_TABLES)
            .then_some(Self { parent, child_table })
    }

    pub(crate) fn child_table(self) -> usize { self.child_table }

    pub(crate) fn copy<T: Copy>(self, tables: &mut [T; PROCESS_TABLES]) {
        tables[self.child_table] = tables[self.parent];
    }
}

#[test]
fn invalid_fork_cannot_replace_a_live_table() {
    assert!(DescriptorFork::new(0, 0).is_none());
    assert!(DescriptorFork::new(PROCESS_TABLES, 0).is_none());
    assert!(DescriptorFork::new(0, PROCESS_TABLES).is_none());
}

#[test]
fn exec_releases_only_marked_child_handles() {
    use crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool;
    if PROCESS_TABLES < 2 { return; }
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let parent = pool.table(0).unwrap();
    let mut child_table = pool.table(1).unwrap();
    let kept = parent.open(2, false).unwrap();
    let dropped = parent.open(3, true).unwrap();
    pool.inherit(0, 1).unwrap();
    let mut aliases: DescriptorTables<u8, 2> = [[None; 2]; PROCESS_TABLES];
    aliases[0] = [
        Some(DescriptorEntry { description: 1, cloexec: false }),
        Some(DescriptorEntry { description: 2, cloexec: true }),
    ];
    DescriptorFork::new(0, 1).unwrap().copy(&mut aliases);

    child_table.close_descriptors(DescriptorClose::OnExec);
    aliases[1].close_descriptors(DescriptorClose::OnExec);
    assert_eq!(child_table.lookup(kept), Some((2, 0)));
    assert_eq!(child_table.lookup(dropped), None);
    assert_eq!(parent.lookup(dropped), Some((3, 0)));
    assert_eq!(child_table.open(4, false), Some(dropped));
    assert_eq!(child_table.cloexec(dropped), Some(false));
    assert_eq!(aliases[1][0].unwrap().description, 1);
    assert!(aliases[1][1].is_none());
    assert!(aliases[0][1].is_some());
}

#[test]
fn high_image_alias_is_inherited_and_closed_by_number() {
    let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let parent = pool.table(0).unwrap();
    let mut child_table = pool.table(1).unwrap();
    let source = parent.open(3, false).unwrap();
    let high = crate::descriptor_layout::SOCKET_END + 25;
    assert_eq!(parent.duplicate_at(source, high, true), Some(high as i64));
    assert_eq!(parent.duplicate_at(source, u64::MAX, true), None);
    pool.inherit(0, 1).unwrap();
    assert!(parent.close(source));
    assert_eq!(child_table.lookup(high), Some((3, 0)));
    child_table.advance(high, 3, 0, 12).unwrap();
    child_table.close_descriptors(DescriptorClose::OnExec);
    assert_eq!(child_table.lookup(high), None);
    assert_eq!(child_table.lookup(source), Some((3, 12)));
    assert_eq!(parent.lookup(high), Some((3, 12)));
}
