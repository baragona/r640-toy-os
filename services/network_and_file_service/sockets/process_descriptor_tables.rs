// SPDX-License-Identifier: GPL-2.0-only
// Process descriptor tables: per-process standard streams, console aliases and listener slots for the socket layer.
#![forbid(unsafe_code)]

use crate::shared_memory_mappings::guest_memory_layout::PackageTable;
use crate::{event_loop_descriptors::EventDescriptors, open_files::OpenFiles};
use super::{SocketStream, SOCK_CLOEXEC, CONSOLE_ALIAS_BASE};
use crate::open_descriptions::{DescriptorClose, DescriptorPool, DescriptorEntry};
const ALIASES: usize = (crate::open_files::FILE_FD - CONSOLE_ALIAS_BASE) as usize;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum DescriptorBacking { Console, Event, Package, File }

#[derive(Clone, Copy)]
pub(super) struct StandardDescriptor {
    pub(super) backing: DescriptorBacking,
    pub(super) flags: u64,
}

#[derive(Clone, Copy)]
pub(super) struct DescriptorTable {
    pub(super) parent_pid: u32,
    console_aliases: [Option<DescriptorEntry<u64>>; ALIASES],
    pub(super) stdio: [Option<StandardDescriptor>; 3],
    // None means absent. Some records FD_CLOEXEC for this process.
    pub(super) listener: Option<bool>,
    pub(super) streams: [Option<bool>; super::STREAM_COUNT],
}

impl DescriptorTable {
    pub(super) const INITIAL: Self = Self {
        parent_pid: 0,
        console_aliases: [None; ALIASES],
        stdio: [Some(StandardDescriptor { backing: DescriptorBacking::Console, flags: 0 }); 3],
        listener: None,
        streams: [None; super::STREAM_COUNT],
    };

    pub(super) fn contains(&self, fd: u64, listener: u64, streams: &[SocketStream]) -> bool {
        self.stdio.get(fd as usize).is_some_and(Option::is_some)
            || fd == listener && self.listener.is_some()
            || self.stream(streams, fd).is_some()
            || fd.checked_sub(CONSOLE_ALIAS_BASE).is_some_and(|i| self.console_aliases.get(i as usize).is_some_and(Option::is_some))
    }

    pub(super) fn alias_entry(&mut self, fd: u64) -> Option<&mut Option<DescriptorEntry<u64>>> {
        self.console_aliases.get_mut(fd.checked_sub(CONSOLE_ALIAS_BASE)? as usize)
    }

    // Redirected files, pipes, local sockets and console duplicates share the same low fd range.
    pub(super) fn free_alias(&self, minimum: u64, events: &EventDescriptors<'_>, files: &OpenFiles) -> Option<u64> {
        self.console_aliases.iter().enumerate().find_map(|(i, alias)| {
            let fd = CONSOLE_ALIAS_BASE + i as u64;
            (fd >= minimum && alias.is_none() && events.kind(fd) == crate::event_loop_descriptors::EventKind::Other && files.status_flags(fd).is_none()).then_some(fd)
        })
    }

    pub(super) fn close_on_exec(&mut self, mut packages: PackageTable<'_>, files: &mut OpenFiles,
        events: &mut EventDescriptors<'_>) {
        self.console_aliases.close_descriptors(DescriptorClose::OnExec);
        for flag in &mut self.streams {
            if *flag == Some(true) { *flag = None; }
        }
        for fd in 0..self.stdio.len() {
            if self.stdio[fd].is_some_and(|alias| alias.flags & SOCK_CLOEXEC != 0) {
                self.replace_standard(fd as u64, None, packages, files, events);
            }
        }
        packages.close_descriptors(DescriptorClose::OnExec);
    }

    // Each pool installs its replacement first, releasing any previous
    // handle in that pool. Only a different old pool still needs cleanup.
    pub(super) fn replace_standard(&mut self, fd: u64, next: Option<StandardDescriptor>,
        packages: PackageTable<'_>, files: &mut OpenFiles,
        events: &mut EventDescriptors<'_>) {
        let old = core::mem::replace(&mut self.stdio[fd as usize], next);
        let Some(old) = old else { return; };
        if next.is_some_and(|new| new.backing == old.backing) { return; }
        match old.backing {
            DescriptorBacking::Console => {}
            DescriptorBacking::Package => { packages.close(fd); }
            DescriptorBacking::File => { files.close(fd); }
            DescriptorBacking::Event => { events.close(fd); }
        }
    }

    pub(super) fn stream<'s>(&self, streams: &'s [SocketStream], fd: u64) -> Option<&'s SocketStream> {
        let index = SocketStream::index(streams, fd)?;
        streams.get(index).filter(|_| self.owns(index))
    }

    pub(super) fn owns(&self, index: usize) -> bool {
        self.streams.get(index).is_some_and(Option::is_some)
    }
}

#[test]
fn duplicated_stdin_keeps_its_stream_and_reserves_the_alias() {
    let table = DescriptorTable::INITIAL;
    let files = OpenFiles::new();
    let mut events = EventDescriptors::new();
    for pair in [events.socket_pair(1).unwrap(), events.pipe(0).unwrap()] {
        let [src, peer] = pair.map(|fd| fd as u64);
        assert_eq!(events.duplicate_at(src, 0, false), 0);
        assert_eq!(events.close(src), 0);
        let fd = table.free_alias(0, &events, &files).unwrap();
        assert_eq!(events.duplicate_at(0, fd, false), fd as i64);
        assert_ne!(table.free_alias(0, &events, &files), Some(fd));
        assert_eq!(events.close(0), 0);
        assert_eq!(events.write(peer, b"data"), 4);
        let mut data = [0; 4];
        assert_eq!(events.read(fd, &mut data), 4);
        assert_eq!(&data, b"data");
        assert_eq!(events.close(fd), 0);
        assert_eq!(events.close(peer), 0);
    }
}
