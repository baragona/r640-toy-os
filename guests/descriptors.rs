// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use crate::link::channel::PROCESS_TABLES;

// Fork copies slots, not the open descriptions they refer to. Each object
// pool keeps its own compact index width and last-close cleanup.
#[derive(Clone, Copy)]
pub struct Slot<Index> {
    pub description: Index,
    pub cloexec: bool,
}

pub type Tables<Index, const N: usize> = [[Option<Slot<Index>>; N]; PROCESS_TABLES];

// Validate both ends before releasing anything from the destination.
#[derive(Clone, Copy)]
pub struct Fork {
    parent: usize,
    child: usize,
}

impl Fork {
    pub fn new(parent: usize, child: usize) -> Option<Self> {
        (parent != child && parent < PROCESS_TABLES && child < PROCESS_TABLES)
            .then_some(Self { parent, child })
    }

    pub fn child(self) -> usize { self.child }

    pub fn copy<T: Copy>(self, tables: &mut [T; PROCESS_TABLES]) {
        tables[self.child] = tables[self.parent];
    }
}

#[test]
fn invalid_fork_cannot_replace_a_live_table() {
    assert!(Fork::new(0, 0).is_none());
    assert!(Fork::new(PROCESS_TABLES, 0).is_none());
    assert!(Fork::new(0, PROCESS_TABLES).is_none());
}
