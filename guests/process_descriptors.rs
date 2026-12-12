// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

use super::{Stream, CLIENT, SOCK_CLOEXEC};
use crate::link::channel::{PackageTable, PACKAGE_FD, PACKAGE_SLOTS};
use crate::{events::Events, files::Files};
use crate::descriptors::Slot;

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
    package_cloexec: [bool; PACKAGE_SLOTS],
    // None means absent. Some records FD_CLOEXEC for this process.
    pub(super) listener: Option<bool>,
    pub(super) streams: [Option<bool>; 3],
}

impl DescriptorTable {
    pub(super) const INITIAL: Self = Self {
        console_aliases: [None; 8],
        stdio: [Some(Standard { backing: Backing::Console, flags: 0 }); 3],
        package_cloexec: [false; PACKAGE_SLOTS],
        listener: None,
        streams: [None; 3],
    };

    pub(super) fn package_flag(&mut self, fd: u64) -> Option<&mut bool> {
        self.package_cloexec.get_mut(fd.checked_sub(PACKAGE_FD)? as usize)
    }

    pub(super) fn close_on_exec(&mut self, packages: PackageTable<'_>, files: &mut Files,
        events: &mut Events<'_>) {
        for alias in &mut self.console_aliases {
            if alias.is_some_and(|slot| slot.cloexec) { *alias = None; }
        }
        for flag in &mut self.streams {
            if *flag == Some(true) { *flag = None; }
        }
        for fd in 0..self.stdio.len() {
            if self.stdio[fd].is_some_and(|slot| slot.flags & SOCK_CLOEXEC != 0) {
                self.replace_standard(fd as u64, None, packages, files, events);
            }
        }
        for (index, flag) in self.package_cloexec.iter_mut().enumerate() {
            if core::mem::take(flag) { packages.close(PACKAGE_FD + index as u64); }
        }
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
        let index = fd.checked_sub(CLIENT)? as usize;
        streams.get(index).filter(|s| self.owns(index) && s.client.is_some())
    }

    pub(super) fn owns(&self, index: usize) -> bool {
        self.streams.get(index).is_some_and(Option::is_some)
    }
}
