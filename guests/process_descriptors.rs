// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use super::{Stream, SOCK_CLOEXEC};
use crate::link::channel::PackageTable;
use crate::{events::Events, files::Files};
use crate::descriptors::{Close, DescriptorPool, Slot};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Backing { Console, Event, Package, File }

#[derive(Clone, Copy)]
pub(super) struct Standard {
    pub(super) backing: Backing,
    pub(super) flags: u64,
}

#[derive(Clone, Copy)]
pub(super) struct DescriptorTable {
    pub(super) console_aliases: [Option<Slot<u64>>; 8],
    pub(super) stdio: [Option<Standard>; 3],
    // None means absent. Some records FD_CLOEXEC for this process.
    pub(super) listener: Option<bool>,
    pub(super) streams: [Option<bool>; super::STREAM_COUNT],
}

impl DescriptorTable {
    pub(super) const INITIAL: Self = Self {
        console_aliases: [None; 8],
        stdio: [Some(Standard { backing: Backing::Console, flags: 0 }); 3],
        listener: None,
        streams: [None; super::STREAM_COUNT],
    };

    pub(super) fn close_on_exec(&mut self, mut packages: PackageTable<'_>, files: &mut Files,
        events: &mut Events<'_>) {
        self.console_aliases.close_descriptors(Close::OnExec);
        for flag in &mut self.streams {
            if *flag == Some(true) { *flag = None; }
        }
        for fd in 0..self.stdio.len() {
            if self.stdio[fd].is_some_and(|slot| slot.flags & SOCK_CLOEXEC != 0) {
                self.replace_standard(fd as u64, None, packages, files, events);
            }
        }
        packages.close_descriptors(Close::OnExec);
    }

    // Each pool installs its replacement first, releasing any previous
    // handle in that pool. Only a different old pool still needs cleanup.
    pub(super) fn replace_standard(&mut self, fd: u64, next: Option<Standard>,
        packages: PackageTable<'_>, files: &mut Files,
        events: &mut Events<'_>) {
        let old = core::mem::replace(&mut self.stdio[fd as usize], next);
        let Some(old) = old else { return; };
        if next.is_some_and(|new| new.backing == old.backing) { return; }
        match old.backing {
            Backing::Console => {}
            Backing::Package => { packages.close(fd); }
            Backing::File => { files.close(fd); }
            Backing::Event => { events.close(fd); }
        }
    }

    pub(super) fn stream<'s>(&self, streams: &'s [Stream], fd: u64) -> Option<&'s Stream> {
        let index = streams.iter().position(|s| s.fd == fd && s.client.is_some())?;
        streams.get(index).filter(|s| self.owns(index) && s.client.is_some())
    }

    pub(super) fn owns(&self, index: usize) -> bool {
        self.streams.get(index).is_some_and(Option::is_some)
    }
}
