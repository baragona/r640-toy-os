#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Event loop descriptors: per-process epoll, pipe and local Unix socket objects for Linux event loops.
// Process-local descriptors for the Linux event loop. The bounded tables
// belong to the service sibling, which already owns file and socket state.
use crate::shared_memory_mappings::guest_memory_layout::{UNIX_NAMES, UNIX_NAME_BYTES};
mod descriptor_passing_scm_rights;
use crate::open_descriptions::{DescriptorClose, DescriptorPool, DescriptorFork, DescriptorEntry, DescriptorTables};
use crate::shared_memory_mappings::guest_memory_layout::PROCESS_TABLES;
use toy_ipc::{byte_ring::ByteRing, pipe_queue::PipeQueue};
use crate::shared_memory_mappings::guest_memory_layout::LOCAL_SOCKET_BYTES as LOCAL_BYTES;
pub(super) const PIPE_BYTES: usize = crate::shared_memory_mappings::guest_memory_layout::SOCKET_PAYLOAD;
// Each process has N descriptor slots. All processes draw pipe pairs from
// the service's shared object pool, even when they reuse the same fd numbers.
use crate::shared_memory_mappings::guest_memory_layout::{PIPE_BUFFERS, EVENT_OBJECTS as OBJECTS};
pub(crate) struct PipeBuffers([PipeQueue<PIPE_BYTES>; PIPE_BUFFERS]);
impl PipeBuffers {
    pub(crate) const fn new() -> Self { Self([const { PipeQueue::EMPTY }; PIPE_BUFFERS]) }
}
pub(crate) use crate::descriptor_layout::{BASE, FD_LIMIT, PRIVATE_INET, FIRST_STREAM, LOW_STREAMS, PROVISIONAL_END, SOCKET_END};
use crate::descriptor_layout::N;

impl crate::open_files::SocketPaths for EventDescriptors<'_> {
    fn named_paths(&self) -> impl Iterator<Item = (usize, &[u8])> {
        EventDescriptors::named_paths(self)
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum EventKind { Pipe(u64), Local, Other }

const EDGE: u32 = 1 << 31;
// Closing a socket leaves its pathname behind until unlink. Budget these
// directory entries independently of live descriptors and stream buffers.
const _: () = assert!(size_of::<[Option<UnixName>; UNIX_NAMES]>() <= UNIX_NAME_BYTES);
const NONBLOCK: u64 = 0x800;
const ASYNC: u64 = 0x2000;
const CLOEXEC: u64 = 0x80000;
#[derive(Clone, Copy, PartialEq)]
enum WatchTarget { Event(usize), Socket(u64) }

// Match the index width used for descriptions passed over SCM_RIGHTS.
type EventIndex = u16;

#[derive(Clone, Copy)]
struct PollWatch {
    owner: EventIndex,
    // Socket watches need only the descriptor number. Aliased events
    // also retain the object index from their descriptor slot.
    fd: u16,
    object: Option<EventIndex>,
    mask: u32,
    delivered: u32,
    observed_published: u32,
    data: [u8; 8],
}
impl PollWatch {
    fn target(&self) -> WatchTarget {
        self.object.map_or(WatchTarget::Socket(u64::from(self.fd)), |i| WatchTarget::Event(usize::from(i)))
    }
}
const _: () = assert!(SOCKET_END <= u16::MAX as u64);

// Reserve one descriptor namespace plus two registrations per event object.
// Keep each epoll description's watches contiguous. Only ctl and final close
// shift other lists. No persistent indices survive a change to the table.
const WATCH_CAPACITY: usize = SOCKET_END as usize + 2 * OBJECTS;
struct WatchTable {
    entries: [PollWatch; WATCH_CAPACITY],
    len: usize,
}

impl WatchTable {
    const EMPTY: Self = Self {
        entries: [PollWatch { owner: 0, fd: 0, object: None, mask: 0, delivered: 0, observed_published: 0, data: [0; 8] }; WATCH_CAPACITY],
        len: 0,
    };

    fn range(&self, owner: EventIndex) -> core::ops::Range<usize> {
        let active = &self.entries[..self.len];
        let start = active.partition_point(|w| w.owner < owner);
        let end = active.partition_point(|w| w.owner <= owner);
        start..end
    }

    fn insert(&mut self, index: usize, watch: PollWatch) -> i64 {
        if self.len == WATCH_CAPACITY { return -28; }
        self.entries.copy_within(index..self.len, index + 1);
        self.entries[index] = watch;
        self.len += 1;
        0
    }

    fn retain(&mut self, keep: impl Fn(&PollWatch) -> bool) {
        let mut next = 0;
        for i in 0..self.len {
            if keep(&self.entries[i]) {
                if i != next { self.entries[next] = self.entries[i]; }
                next += 1;
            }
        }
        self.len = next;
    }
}

// A sequenced pair uses the existing receive buffer as a one-record queue.
// Occupancy is separate from length so empty records survive a round trip.
#[derive(Clone, Copy, PartialEq)]
enum MessageDelivery { Stream, Empty, Queued(u32) }
impl MessageDelivery {
    fn queued(self) -> bool { matches!(self, Self::Queued(_)) }
}

#[derive(Clone, Copy)]
enum EventObject {
    Epoll,
    Counter(u64),
    Process(Option<usize>),
    Reader { buffer: usize, writer: Option<usize> },
    Writer(Option<usize>),
    LocalSocket { backlog: usize, pending: Option<usize> },
    LocalStream { delivery: MessageDelivery, passcred: bool, peer: Option<usize>, peer_address: Option<LocalAddress>, read_closed: bool, write_closed: bool, buffer: Option<usize> },
}
#[derive(Clone, Copy)]
struct EventDescriptor {
    address: Option<LocalAddress>,
    object: EventObject,
    flags: u64,
    pipe_inode: Option<u64>,
    next_pending: Option<usize>,
    async_owner: u32,
    references: usize,
}
pub(crate) enum LoopbackOperation { Bind(u16), Connect(u16) }

#[derive(Clone, Copy)]
enum LocalAddress { Path(UnixAddress), LoopbackOperation(u16) }
#[derive(Clone, Copy)]
struct UnixAddress {
    path: [u8; 108],
    len: usize,
}
#[derive(Clone, Copy)]
struct UnixName {
    address: UnixAddress,
    socket: Option<usize>,
    modified: [i64; 2],
    mode: u32,
}
// Open descriptions are shared across processes. Descriptor numbers are local.
// Pending descriptor transfers use one discard bit per description.
// Both ends reserve receive space at connection time. Only streams consume it.
use crate::shared_memory_mappings::guest_memory_layout::{
    PACKAGE_FD, PackageDescriptorPool, EVENT_METADATA_BYTES, LOCAL_STREAM_BUFFERS as STREAM_BUFFERS,
};
const _: () = assert!(
    OBJECTS * (size_of::<Option<EventDescriptor>>() + 2 * size_of::<PollWatch>())
        + size_of::<descriptor_passing_scm_rights::DescriptorQueues>() <= EVENT_METADATA_BYTES
);
const _: () = assert!(STREAM_BUFFERS >= 2);

pub(crate) struct EventDescriptors<'a> {
    handles: DescriptorTables<EventIndex, { SOCKET_END as usize }>,
    pipes: &'a PipeBuffers,
    packages: PackageDescriptorPool<'a>,
    watches: WatchTable,
    objects: [Option<EventDescriptor>; OBJECTS],
    streams: [ByteRing<LOCAL_BYTES>; STREAM_BUFFERS],
    rights: descriptor_passing_scm_rights::DescriptorQueues,
    names: [Option<UnixName>; UNIX_NAMES],
    // The network listener owns this queue until its final descriptor closes.
    published_listener: Option<usize>,
    next_inode: u64,
    process: usize,
}
impl DescriptorPool for EventDescriptors<'_> {
    fn descriptors(&self) -> impl Iterator<Item = u64> + 'static { 0..SOCKET_END }
    fn descriptor_flag(&self, fd: u64) -> Option<bool> {
        self.handles[self.process].descriptor_flag(fd)
    }
    fn release_descriptor(&mut self, fd: u64) { self.close(fd); }
}

impl<'a> EventDescriptors<'a> {
    #[cfg(test)]
    pub fn new() -> Self { Self::with_buffers(Box::leak(Box::new(PipeBuffers::new())), PackageDescriptorPool::replies(&[])) }
    pub(crate) const fn with_buffers(pipes: &'a PipeBuffers, packages: PackageDescriptorPool<'a>) -> Self {
        Self { handles: [[None; SOCKET_END as usize]; PROCESS_TABLES], pipes, packages, watches: WatchTable::EMPTY, objects: [None; OBJECTS], streams: [const { ByteRing::EMPTY }; STREAM_BUFFERS], rights: descriptor_passing_scm_rights::DescriptorQueues::EMPTY, names: [None; UNIX_NAMES], published_listener: None, next_inode: 1, process: 0 }
    }
    pub(crate) fn select_process(&mut self, process: usize) -> Option<()> {
        if process >= PROCESS_TABLES { return None; }
        self.process = process;
        Some(())
    }
    #[cfg(test)]
    pub fn any_alias(&self, fd: u64) -> bool {
        (8..16).contains(&fd) && self.handles.iter().any(|table| table[fd as usize].is_some())
    }
    fn table_description(&self, process: usize, fd: u64) -> Option<EventIndex> {
        self.handles.get(process)?.get(usize::try_from(fd).ok()?)?.map(|h| h.description)
    }
    fn description(&self, fd: u64) -> Option<EventIndex> {
        self.table_description(self.process, fd)
    }
    pub(crate) fn shares_description(&self, fd: u64, process: usize, other: u64) -> bool {
        self.description(fd).is_some_and(|id| self.table_description(process, other) == Some(id))
    }
    pub(crate) fn contains(&self, fd: u64) -> bool { self.description(fd).is_some() }
    fn index(&self, fd: u64) -> Option<usize> {
        self.description(fd).map(usize::from)
    }
    pub(crate) fn inherit(&mut self, fork: DescriptorFork) -> Option<()> {
        let child_table = fork.child_table();
        self.close_all(child_table)?;
        fork.copy(&mut self.handles);
        // The monitor copied the image descriptions. Rebuild the reservations
        // from the inherited event descriptors after closing the old table.
        for fd in PACKAGE_FD..BASE {
            if self.table_description(child_table, fd).is_some() {
                self.packages.table(child_table)?.reserve_event(fd)?;
            }
        }
        for handle in self.handles[child_table].iter().flatten() {
            self.objects[usize::from(handle.description)].as_mut()?.references += 1;
        }
        Some(())
    }
    fn close_matching(&mut self, process: usize, mode: DescriptorClose) -> Option<()> {
        let saved = self.process;
        self.select_process(process)?;
        self.close_descriptors(mode);
        self.process = saved;
        Some(())
    }
    pub(crate) fn close_all(&mut self, process: usize) -> Option<()> { self.close_matching(process, DescriptorClose::All) }
    pub(crate) fn close_on_exec(&mut self, process: usize) -> Option<()> { self.close_matching(process, DescriptorClose::OnExec) }
    fn entry(&self, fd: u64) -> Option<&EventDescriptor> {
        self.objects[self.index(fd)?].as_ref()
    }
    fn entry_mut(&mut self, fd: u64) -> Option<&mut EventDescriptor> {
        let i = self.index(fd)?;
        self.objects[i].as_mut()
    }
    // Validate the source and destination before dropping the old slot.
    // Standard descriptors keep their flags in the service's stdio table.
    pub(crate) fn duplicate_at(&mut self, source: u64, target: u64, cloexec: bool) -> i64 {
        let Some(description) = self.description(source) else { return -9; };
        let index = usize::from(description);
        let Some(object) = &self.objects[index] else { return -9; };
        match object.object {
            EventObject::LocalStream { .. } if target < BASE => {}
            _ if object.pipe_inode.is_some() && (matches!(target, 0..=4 | 8..=15) || (PACKAGE_FD..FD_LIMIT).contains(&target)) => {}
            EventObject::Epoll | EventObject::Process(_) | EventObject::Counter(_) | EventObject::Reader { .. }
                | EventObject::Writer(_) | EventObject::LocalSocket { .. }
                | EventObject::LocalStream { .. } => return -9,
        }
        if source != target {
            if (PACKAGE_FD..BASE).contains(&target) && !self.contains(target)
                && self.packages.table(self.process).and_then(|t| t.reserve_event(target)).is_none() {
                return -24;
            }
            // Replacing an event preserves its number reservation.
            let old = self.handles[self.process][target as usize].replace(DescriptorEntry {
                description, cloexec: target >= 3 && cloexec,
            });
            if let Some(old) = old { self.release(usize::from(old.description)); }
            self.objects[index].as_mut().unwrap().references += 1;
        }
        target as i64
    }
    fn install(&mut self, description: EventIndex, cloexec: bool) -> Option<u64> {
        let index = usize::from(description);
        let handles = &mut self.handles[self.process][BASE as usize..FD_LIMIT as usize];
        // Explicit dup2 targets can put an image handle in the event range.
        // Consult the same table that fork, exec and close already update.
        let packages = self.packages.table(self.process);
        let free = |&i: &usize| handles[i].is_none()
            && packages.is_none_or(|table| table.lookup(BASE + i as u64).is_none());
        let handle_index = Some(index).filter(|&i| i < handles.len()).filter(free)
            .or_else(|| (0..handles.len()).find(free))?;
        handles[handle_index] = Some(DescriptorEntry { description, cloexec });
        Some(BASE + handle_index as u64)
    }
    fn allocate(&mut self, object: EventObject, flags: u64) -> Result<EventIndex, i64> {
        let i = self.objects.iter().position(Option::is_none).ok_or(-23i64)?;
        let description = EventIndex::try_from(i).map_err(|_| -23i64)?;
        self.objects[i] = Some(EventDescriptor { address: None, object, flags: flags & !CLOEXEC, pipe_inode: None, next_pending: None, async_owner: 0, references: 1 });
        Ok(description)
    }
    fn add(&mut self, object: EventObject, flags: u64) -> Result<u64, i64> {
        if self.handles[self.process][BASE as usize..FD_LIMIT as usize].iter().all(Option::is_some) { return Err(-24); }
        let index = self.allocate(object, flags)?;
        self.install(index, flags & CLOEXEC != 0).ok_or_else(|| {
            self.objects[usize::from(index)] = None;
            -24
        })
    }
    pub(crate) fn create(&mut self, flags: u64) -> i64 {
        if flags & !CLOEXEC != 0 {
            return -22;
        }
        self.add(EventObject::Epoll, flags)
            .map_or_else(|e| e, |fd| fd as i64)
    }
    pub(crate) fn open_process(&mut self, pid: u64, target: Option<usize>, flags: u64) -> i64 {
        if pid == 0 || i32::try_from(pid).is_err() || flags & !NONBLOCK != 0 {
            return -22;
        }
        let Some(table) = target else { return -3 };
        self.add(EventObject::Process(Some(table)), CLOEXEC | flags | 2)
            .and_then(|fd| i64::try_from(fd).map_err(|_| -24))
            .unwrap_or_else(|error| error)
    }

    // Retire the open description before the table can name another process.
    // Duplicated and inherited handles all observe the same permanent exit.
    pub(crate) fn process_exited(&mut self, table: usize) {
        for entry in self.objects.iter_mut().flatten() {
            if let EventObject::Process(target) = &mut entry.object {
                if *target == Some(table) {
                    *target = None;
                }
            }
        }
    }

    pub(crate) fn counter(&mut self, value: u64, flags: u64) -> i64 {
        if flags & !(CLOEXEC | NONBLOCK) != 0 {
            return -22;
        }
        self.add(EventObject::Counter(value as u32 as u64), flags)
            .map_or_else(|e| e, |fd| fd as i64)
    }
    pub(crate) fn pipe(&mut self, flags: u64) -> Result<[i32; 2], i64> {
        if flags & !(CLOEXEC | NONBLOCK) != 0 {
            return Err(-22);
        }
        let buffer = (0..self.pipes.0.len()).find(|i| !self.objects.iter().flatten().any(|d|
            matches!(d.object, EventObject::Reader { buffer, .. } if buffer == *i))).ok_or(-23i64)?;
        let inode = self.next_inode;
        let next = inode.checked_add(1).ok_or(-75i64)?;
        // No reader owns this buffer. Discard any unread bytes before reuse.
        let pipe = &self.pipes.0[buffer];
        pipe.discard();
        let r = self.add(EventObject::Reader { buffer, writer: None }, flags)?;
        let reader = self.index(r).unwrap();
        let w = match self.add(EventObject::Writer(Some(reader)), flags) {
            Ok(fd) => fd,
            Err(e) => {
                self.close(r);
                return Err(e);
            }
        };
        let writer = self.index(w).unwrap();
        let input = self.objects[reader].as_mut().unwrap();
        input.object = EventObject::Reader { buffer, writer: Some(writer) };
        input.pipe_inode = Some(inode);
        self.objects[writer].as_mut().unwrap().pipe_inode = Some(inode);
        self.next_inode = next;
        Ok([r as i32, w as i32])
    }
    pub(crate) fn unix_socket(&mut self, flags: u64) -> i64 {
        self.add(EventObject::LocalSocket { backlog: 0, pending: None }, flags)
            .map_or_else(|e| e, |fd| fd as i64)
    }
    pub(crate) fn nonblocking(&self, fd: u64) -> bool {
        self.entry(fd).is_some_and(|d| d.flags & NONBLOCK != 0)
    }
    pub(crate) fn local_listening(&self, fd: u64) -> bool {
        matches!(self.entry(fd).map(|d| &d.object), Some(EventObject::LocalSocket { backlog: 1.., .. }))
    }
    pub(crate) fn kind(&self, fd: u64) -> EventKind {
        let Some(entry) = self.entry(fd) else { return EventKind::Other; };
        match entry.object {
            EventObject::LocalSocket { .. } | EventObject::LocalStream { .. } => EventKind::Local,
            EventObject::Epoll | EventObject::Process(_) | EventObject::Counter(_) | EventObject::Reader { .. }
                | EventObject::Writer(_) => entry.pipe_inode.map_or(EventKind::Other, EventKind::Pipe),
        }
    }
    fn name_index(&self, path: &[u8]) -> Option<usize> {
        self.names.iter().position(|entry| entry.is_some_and(|name| &name.address.path[..name.address.len] == path))
    }
    pub(crate) fn local_address(&self, fd: u64, peer_name: bool, out: &mut [u8]) -> Result<usize, i64> {
        let descriptor = self.entry(fd).ok_or(-9i64)?;
        let address = if peer_name {
            // A peer can close before accept. Its object slot may already be reused.
            let EventObject::LocalStream { peer_address, .. } = descriptor.object else { return Err(-107); };
            peer_address
        } else { descriptor.address };
        out.get_mut(..2).ok_or(-22i64)?.copy_from_slice(&[1, 0]);
        let address = match address {
            None => return Ok(2),
            Some(LocalAddress::Path(path)) => path,
            Some(LocalAddress::LoopbackOperation(port)) => {
                let addr = out.get_mut(..16).ok_or(-22i64)?;
                addr.fill(0);
                addr[0] = 2;
                addr[2..4].copy_from_slice(&port.to_be_bytes());
                addr[4..8].copy_from_slice(&crate::ethernet_ipv4_udp::LOOPBACK);
                return Ok(16);
            }
        };
        let len = address.len;
        out.get_mut(2..2+len).ok_or(-22i64)?.copy_from_slice(&address.path[..len]);
        if len == address.path.len() { return Ok(2+len); }
        *out.get_mut(2+len).ok_or(-22i64)? = 0;
        Ok(3+len)
    }
    pub(crate) fn unix_bind(&mut self, fd: u64, path: &[u8], mode: u32) -> i64 {
        let Some(i) = self.index(fd) else { return -9; };
        if !matches!(self.entry(fd), Some(EventDescriptor { object: EventObject::LocalSocket { .. }, address: None, .. })) { return -22; }
        if self.name_index(path).is_some() { return -98; }
        if path.is_empty() || path.len() > 108 { return -22; }
        let Some(name_entry) = self.names.iter_mut().find(|n| n.is_none()) else { return -28; };
        let mut address = UnixAddress { path: [0; 108], len: path.len() };
        address.path[..path.len()].copy_from_slice(path);
        *name_entry = Some(UnixName { address, socket: Some(i), mode, modified: [0; 2] });
        self.objects[i].as_mut().unwrap().address = Some(LocalAddress::Path(address));
        0
    }
    pub(crate) fn named_paths(&self) -> impl Iterator<Item = (usize, &[u8])> {
        self.names.iter().enumerate().filter_map(|(index, name_entry)| {
            let address = &name_entry.as_ref()?.address;
            Some((index, &address.path[..address.len]))
        })
    }
    pub(crate) fn unix_unlink(&mut self, path: &[u8]) -> Option<i64> {
        let index = self.name_index(path)?;
        self.names[index] = None;
        Some(0)
    }
    pub(crate) fn unix_metadata(&self, path: &[u8]) -> Option<(usize, u32, [i64; 2])> {
        let i = self.name_index(path)?;
        let name = self.names.get(i)?.as_ref()?;
        Some((i, name.mode, name.modified))
    }
    pub(crate) fn unix_modified(&mut self, path: &[u8]) -> Option<&mut [i64; 2]> {
        let i = self.name_index(path)?;
        Some(&mut self.names.get_mut(i)?.as_mut()?.modified)
    }
    pub(crate) fn unix_chmod(&mut self, path: &[u8], mode: u32) -> i64 {
        let Some(i) = self.name_index(path) else { return -2; };
        self.names[i].as_mut().unwrap().mode = mode & 0o777;
        0
    }
    pub(crate) fn listen_on_loopback(&mut self, port: u16, limit: u64) -> Result<(), i64> {
        let backlog = (limit as u32 as usize).clamp(1, OBJECTS);
        if let Some(index) = self.published_listener {
            let Some(EventDescriptor { object: EventObject::LocalSocket { backlog: current, .. }, .. })
                = &mut self.objects[index] else { return Err(-22); };
            *current = backlog;
            return Ok(());
        }
        let index = usize::from(self.allocate(EventObject::LocalSocket { backlog, pending: None }, 0)?);
        self.objects[index].as_mut().unwrap().address = Some(LocalAddress::LoopbackOperation(port));
        self.published_listener = Some(index);
        Ok(())
    }

    pub(crate) fn close_loopback_listener(&mut self) {
        if let Some(index) = self.published_listener.take() { self.release(index); }
    }

    pub(crate) fn loopback_pending(&self) -> bool {
        self.published_listener.is_some_and(|i| matches!(self.objects[i],
            Some(EventDescriptor { object: EventObject::LocalSocket { pending: Some(_), .. }, .. })))
    }

    pub(crate) fn accept_loopback(&mut self, fd: u64, flags: u64) -> i64 {
        let Some(index) = self.published_listener else { return -11; };
        self.accept_stream(index, fd, flags)
    }

    pub(crate) fn local_listen(&mut self, fd: u64, limit: u64) -> i64 {
        let Some(i) = self.index(fd) else { return -9; };
        if self.entry(fd).and_then(|d| d.address).is_none() { return -22; }
        match &mut self.objects[i].as_mut().unwrap().object {
            EventObject::LocalSocket { backlog, .. } => { *backlog = (limit as u32 as usize).clamp(1, OBJECTS); 0 }
            EventObject::Epoll | EventObject::Process(_) | EventObject::Counter(_) | EventObject::Reader { .. }
                | EventObject::Writer(_) | EventObject::LocalStream { .. } => -22,
        }
    }
    pub(crate) fn unix_connect(&mut self, fd: u64, path: &[u8]) -> i64 {
        let Some(client) = self.index(fd) else { return -9; };
        if !matches!(self.objects[client].as_ref().map(|d| &d.object), Some(EventObject::LocalSocket { backlog: 0, .. })) { return -106; }
        let Some(name) = self.name_index(path).and_then(|i| self.names[i]) else { return -2; };
        if name.mode & 0o200 == 0 { return -13; }
        let Some(server) = name.socket else { return -111; };
        self.connect_stream(client, server)
    }
    pub(crate) fn private_port(&self, fd: u64) -> Option<u16> {
        match self.entry(fd)?.address? {
            LocalAddress::LoopbackOperation(port) => Some(port),
            LocalAddress::Path(_) => None,
        }
    }
    pub(crate) fn free_socket_number(&self, occupied: impl Fn(u64) -> bool) -> Option<u64> {
        let packages = self.packages.table(self.process);
        (FD_LIMIT..PROVISIONAL_END).find(|&fd| !occupied(fd) && self.index(fd).is_none()
            && packages.is_none_or(|table| table.lookup(fd).is_none()))
    }
    // A local port is scoped to this service VM. No network grant or path
    // entry is involved. Reserve the published port even if it is ephemeral.
    pub(crate) fn loopback_socket(&mut self, fd: u64, flags: u64, published: u16, operation: LoopbackOperation) -> i64 {
        if !PRIVATE_INET || fd >= SOCKET_END || (BASE..FD_LIMIT).contains(&fd) || self.index(fd).is_some() {
            return -22;
        }
        let available = |port: u16| port != published && !self.objects.iter().flatten().any(|d|
            matches!(d.address, Some(LocalAddress::LoopbackOperation(p)) if p == port));
        let port = match operation {
            LoopbackOperation::Bind(0) | LoopbackOperation::Connect(_) => {
                // Each object can hold at most one port. Skip the published
                // port and any explicit binds in the ephemeral range.
                let Some(port) = (49152..=u16::MAX).find(|&p| available(p))
                    else { return -98; };
                port
            }
            LoopbackOperation::Bind(port) if available(port) => port,
            LoopbackOperation::Bind(_) => return -98,
        };
        let server = if let LoopbackOperation::Connect(port) = operation {
            let Some(index) = self.objects.iter().position(|o| matches!(o,
                Some(EventDescriptor { address: Some(LocalAddress::LoopbackOperation(p)),
                    object: EventObject::LocalSocket { backlog: 1.., .. }, .. }) if *p == port))
                else { return -111; };
            Some(index)
        } else { None };
        let description = match self.allocate(EventObject::LocalSocket { backlog: 0, pending: None }, flags) {
            Ok(i) => i, Err(e) => return e,
        };
        let index = usize::from(description);
        // Bind and connect already own this provisional descriptor.
        self.handles[self.process][fd as usize] = Some(DescriptorEntry {
            description, cloexec: flags & CLOEXEC != 0,
        });
        self.objects[index].as_mut().unwrap().address = Some(LocalAddress::LoopbackOperation(port));
        if let Some(server) = server {
            let rc = self.connect_stream(index, server);
            if rc != 0 { self.close(fd); return rc; }
        }
        0
    }
    fn stream_buffers(&self) -> Result<[usize; 2], i64> {
        // After the last peer closes, no writer can reach this endpoint.
        // Keep its receive buffer only until the final data or record drains.
        let mut used = [false; STREAM_BUFFERS];
        for d in self.objects.iter().flatten() {
            if let EventObject::LocalStream { buffer: Some(i), .. } = d.object { used[i] = true; }
        }
        let mut free = (0..STREAM_BUFFERS).filter(|&i| !used[i]);
        let pair = [free.next().ok_or(-105i64)?, free.next().ok_or(-105i64)?]; // ENOBUFS
        for i in pair { self.streams[i].discard(); }
        Ok(pair)
    }
    fn stream(buffer: usize, peer: Option<usize>, peer_address: Option<LocalAddress>, delivery: MessageDelivery) -> EventObject {
        EventObject::LocalStream {
            delivery, passcred: false, peer, peer_address, read_closed: false, write_closed: false, buffer: Some(buffer),
        }
    }
    fn connect_stream(&mut self, client: usize, server: usize) -> i64 {
        let EventObject::LocalSocket { backlog, pending } = self.objects[server].as_ref().unwrap().object else { return -111; };
        if backlog == 0 { return -111; }
        // Link endpoints in the existing pool instead of reserving a queue per socket.
        let mut tail = None;
        let mut cursor = pending;
        for _ in 1..backlog {
            let Some(i) = cursor else { break; };
            tail = Some(i);
            cursor = self.objects[i].as_ref().unwrap().next_pending;
        }
        if cursor.is_some() { return -11; }
        let [left, right] = match self.stream_buffers() { Ok(pair) => pair, Err(e) => return e };
        let client_address = self.objects[client].as_ref().unwrap().address;
        let server_address = self.objects[server].as_ref().unwrap().address;
        let accepted = match self.allocate(Self::stream(right, Some(client), client_address, MessageDelivery::Stream), 0) {
            Ok(index) => index, Err(e) => return e,
        };
        let accepted = usize::from(accepted);
        // The listener holds the new endpoint until accept transfers its reference.
        self.objects[accepted].as_mut().unwrap().address = server_address;
        self.objects[client].as_mut().unwrap().object = Self::stream(left, Some(accepted), server_address, MessageDelivery::Stream);
        if let Some(i) = tail {
            self.objects[i].as_mut().unwrap().next_pending = Some(accepted);
            // A new arrival signals EPOLLIN even with earlier clients still queued.
            self.rearm_target(WatchTarget::Event(server), 1);
        } else {
            self.objects[server].as_mut().unwrap().object = EventObject::LocalSocket { backlog, pending: Some(accepted) };
        }
        0
    }
    pub(crate) fn local_accept(&mut self, fd: u64, flags: u64) -> i64 {
        let Some(listener) = self.index(fd) else { return -22; };
        self.accept_stream(listener, fd, flags)
    }
    fn accept_stream(&mut self, listener: usize, fd: u64, flags: u64) -> i64 {
        let EventObject::LocalSocket { backlog: backlog @ 1.., pending } = self.objects[listener].as_ref().unwrap().object else { return -22; };
        let Some(i) = pending else { return -11; };
        let Ok(description) = EventIndex::try_from(i) else { return -23; };
        let Some(number) = self.install(description, flags & CLOEXEC != 0) else { return -24; };
        let pending = self.objects[i].as_mut().unwrap().next_pending.take();
        self.objects[listener].as_mut().unwrap().object = EventObject::LocalSocket { backlog, pending };
        self.objects[i].as_mut().unwrap().flags = flags & NONBLOCK;
        if pending.is_none() { self.drained(fd, 1); }
        number as i64
    }
    pub(crate) fn socket_pair(&mut self, flags: u64) -> Result<[i32; 2], i64> {
        let delivery = match flags & !(CLOEXEC | NONBLOCK) {
            1 => MessageDelivery::Stream,
            5 => MessageDelivery::Empty, // SOCK_SEQPACKET
            _ => return Err(-94),
        };
        let flags = flags & (CLOEXEC | NONBLOCK);
        let [first, second] = self.stream_buffers()?;
        let left = self.add(Self::stream(first, None, None, delivery), flags)?;
        let li = self.index(left).unwrap();
        let right = match self.add(Self::stream(second, Some(li), None, delivery), flags) {
            Ok(fd) => fd,
            Err(error) => { self.close(left); return Err(error); }
        };
        let ri = self.index(right).unwrap();
        if let Some(EventObject::LocalStream { peer, .. }) = self.objects[li].as_mut().map(|d| &mut d.object) {
            *peer = Some(ri);
        }
        Ok([left as i32, right as i32])
    }
    // Only detach storage after the sender loses write access. A queued
    // zero-length packet still owns its buffer until the receiver consumes it.
    fn release_drained_stream(&mut self, index: usize) {
        let Some(EventObject::LocalStream { peer, read_closed, buffer, delivery, .. }) =
            self.objects[index].as_mut().map(|d| &mut d.object) else { return; };
        if (*read_closed || peer.is_none()) && !delivery.queued()
            && buffer.is_some_and(|b| self.streams[b].reader().available() == Ok(0)) {
            *buffer = None;
        }
    }
    pub(crate) fn local_shutdown(&mut self, fd: u64, how: u64) -> i64 {
        if how > 2 { return -22; }
        let Some(index) = self.index(fd) else { return -107; };
        let Some(EventObject::LocalStream { peer, read_closed, write_closed, .. }) =
            self.objects[index].as_mut().map(|d| &mut d.object) else { return -107; };
        *read_closed |= how != 1;
        *write_closed |= how != 0;
        if let Some(i) = *peer {
            if let Some(EventObject::LocalStream { read_closed, write_closed, .. }) =
                self.objects[i].as_mut().map(|d| &mut d.object) {
                let eof = how != 0 && !*read_closed;
                *read_closed |= how != 0;
                *write_closed |= how != 1;
                // EPOLLIN alone must signal EOF even before the last bytes drain.
                if eof { self.rearm_target(WatchTarget::Event(i), 1); }
                self.release_drained_stream(i);
            }
        }
        self.release_drained_stream(index);
        0
    }
    pub(crate) fn waits_for_write(&self, fd: u64) -> bool {
        self.entry(fd).is_some_and(|d| d.flags & NONBLOCK == 0 && matches!(d.object, EventObject::Writer(_) | EventObject::LocalStream { .. }))
    }
    pub(crate) fn waits_for_read(&self, fd: u64) -> bool {
        self.entry(fd).is_some_and(|d| d.flags & NONBLOCK == 0 && matches!(d.object, EventObject::Reader { .. } | EventObject::LocalStream { .. }))
    }
    pub(crate) fn pipe_reader(&self, fd: u64) -> bool {
        matches!(self.entry(fd).map(|d| &d.object), Some(EventObject::Reader { .. }))
    }
    pub(crate) fn pipe_inode(&self, fd: u64) -> Option<u64> { self.entry(fd)?.pipe_inode }
    pub(crate) fn close(&mut self, fd: u64) -> i64 {
        let Some(index) = self.index(fd) else { return -9; };
        if (PACKAGE_FD..BASE).contains(&fd) {
            if let Some(table) = self.packages.table(self.process) { table.release_event(fd); }
        }
        self.handles[self.process][fd as usize] = None;
        self.release(index);
        0
    }
    fn release(&mut self, index: usize) {
        let d = self.objects[index].as_mut().unwrap();
        d.references -= 1;
        if d.references != 0 { return; }
        self.rights.discard(index);
        let object = d.object;
        for n in self.names.iter_mut().flatten() {
            if n.socket == Some(index) { n.socket = None; }
        }
        match object {
            EventObject::LocalSocket { mut pending, .. } => {
                while let Some(i) = pending {
                    pending = self.objects[i].as_mut().unwrap().next_pending.take();
                    self.release(i);
                }
            }
            EventObject::LocalStream { peer: Some(i), .. } => {
                if let Some(EventObject::LocalStream { peer, .. }) = self.objects[i].as_mut().map(|d| &mut d.object) {
                    *peer = None;
                    self.release_drained_stream(i);
                }
            }
            EventObject::Writer(Some(reader)) => {
                if let Some(EventObject::Reader { writer, .. }) = self.objects[reader].as_mut().map(|d| &mut d.object) {
                    *writer = None;
                }
            }
            EventObject::Reader { writer: Some(writer), .. } => {
                if let Some(EventObject::Writer(reader)) = self.objects[writer].as_mut().map(|d| &mut d.object) {
                    *reader = None;
                }
            }
            EventObject::Epoll | EventObject::Process(_) | EventObject::Counter(_) | EventObject::Reader { .. }
                | EventObject::Writer(_) | EventObject::LocalStream { .. } => {}
        }
        self.objects[index] = None;
        self.watches.retain(|w| usize::from(w.owner) != index && w.target() != WatchTarget::Event(index));
    }
    pub(crate) fn forget(&mut self, fd: u64) {
        self.watches.retain(|w| w.target() != WatchTarget::Socket(fd));
    }
    pub(crate) fn packet_options(&self, fd: u64) -> Option<(bool, Option<u32>)> {
        match self.entry(fd)?.object {
            EventObject::LocalStream { delivery: MessageDelivery::Queued(pid), passcred, .. } => Some((passcred, Some(pid))),
            EventObject::LocalStream { delivery: MessageDelivery::Empty, passcred, .. } => Some((passcred, None)),
            EventObject::Epoll | EventObject::Process(_) | EventObject::Counter(_) | EventObject::Reader { .. }
                | EventObject::Writer(_) | EventObject::LocalSocket { .. }
                | EventObject::LocalStream { .. } => None,
        }
    }
    pub(crate) fn set_passcred(&mut self, fd: u64, enabled: bool) -> i64 {
        let Some(d) = self.entry_mut(fd) else { return -9; };
        match &mut d.object {
            EventObject::LocalStream { delivery, passcred, .. } if *delivery != MessageDelivery::Stream => {
                *passcred = enabled;
                0
            }
            EventObject::Epoll | EventObject::Process(_) | EventObject::Counter(_) | EventObject::Reader { .. }
                | EventObject::Writer(_) | EventObject::LocalSocket { .. }
                | EventObject::LocalStream { .. } => -92,
        }
    }
    pub(crate) fn set_async(&mut self, fd: u64, enabled: bool) -> i64 {
        let Some(d) = self.entry_mut(fd) else { return -9; };
        if !matches!(d.object, EventObject::LocalStream { .. }) { return -25; }
        if enabled { d.flags |= ASYNC; } else { d.flags &= !ASYNC; }
        0
    }
    pub(crate) fn set_async_owner(&mut self, fd: u64, owner: u64, caller: u32) -> i64 {
        let Some(d) = self.entry_mut(fd) else { return -9; };
        if !matches!(d.object, EventObject::LocalStream { .. }) { return -22; }
        if owner != 0 && owner != u64::from(caller) { return -3; }
        d.async_owner = owner as u32;
        0
    }
    pub(crate) fn fcntl(&mut self, fd: u64, op: u64, value: u64) -> i64 {
        let Some(descriptor) = self.handles[self.process].get_mut(fd as usize).and_then(Option::as_mut) else { return -9; };
        match op {
            1 => return i64::from(descriptor.cloexec),
            2 => { descriptor.cloexec = value & 1 != 0; return 0; }
            _ => {}
        }
        let Some(d) = self.objects[usize::from(descriptor.description)].as_mut() else { return -9; };
        match op {
            9 if matches!(d.object, EventObject::LocalStream { .. }) => i64::from(d.async_owner),
            3 => {
                (d.flags & (NONBLOCK | ASYNC)) as i64
                    | match d.object {
                        EventObject::Writer(_) => 1,
                        EventObject::Reader { .. } => 0,
                        EventObject::Epoll | EventObject::Process(_) | EventObject::Counter(_)
                            | EventObject::LocalSocket { .. }
                            | EventObject::LocalStream { .. } => 2,
                    }
            }
            4 => {
                d.flags = (d.flags & !NONBLOCK) | (value & NONBLOCK);
                0
            }
            _ => -22,
        }
    }
    pub(crate) fn unread_bytes(&self, fd: u64) -> Result<i32, i64> {
        let Some(EventObject::LocalStream { buffer, .. }) = self.entry(fd).map(|d| &d.object) else {
            return Err(-25);
        };
        // A closed peer can leave queued bytes until the final read.
        let Some(index) = *buffer else { return Ok(0); };
        let queue = self.streams.get(index).ok_or(-5i64)?;
        let count = queue.reader().available().map_err(|_| -5i64)?;
        i32::try_from(count).map_err(|_| -75)
    }
    pub(crate) fn peek(&self, fd: u64, out: &mut [u8]) -> i64 {
        match self.entry(fd).map(|d| &d.object) {
            Some(EventObject::LocalStream { buffer, peer, read_closed, delivery, .. }) => {
                let Some(i) = *buffer else { return 0; };
                let Ok(n) = self.streams[i].reader().read(out, true) else { return -5; };
                if n == 0 && !delivery.queued() && peer.is_some() && !*read_closed && !out.is_empty() { return -11; }
                n as i64
            }
            Some(EventObject::LocalSocket { .. }) => -107,
            _ => -88,
        }
    }
    pub(crate) fn read(&mut self, fd: u64, out: &mut [u8]) -> i64 {
        let Some(index) = self.index(fd) else { return -9; };
        self.rights.discard(index);
        let pipes = self.pipes;
        match self.objects[index].as_mut().map(|d| &mut d.object) {
            Some(EventObject::Counter(n)) if out.len() >= 8 => {
                if *n == 0 {
                    return -11;
                };
                out[..8].copy_from_slice(&n.to_le_bytes());
                *n = 0;
                self.drained(fd, 1);
                8
            }
            Some(EventObject::LocalStream { buffer, peer, read_closed, delivery, .. }) => {
                let Some(i) = *buffer else { return 0; };
                let queue = &self.streams[i];
                let Ok(n) = queue.reader().read(out, false) else { return -5; };
                let consumed = delivery.queued();
                if n == 0 && !consumed && peer.is_some() && !*read_closed && !out.is_empty() { return -11; }
                if consumed {
                    *delivery = MessageDelivery::Empty;
                    queue.discard(); // A short packet read drops its tail.
                }
                let other = *peer;
                if queue.reader().available() == Ok(0) {
                    if other.is_none() || *read_closed { *buffer = None; }
                    else { self.drained(fd, 1); }
                }
                if consumed || n != 0 {
                    if let Some(i) = other { self.rearm_target(WatchTarget::Event(i), 4); }
                }
                n as i64
            }
            Some(EventObject::Reader { buffer, writer }) => {
                let queue = &pipes.0[*buffer];
                let writer = *writer;
                let n = match queue.read_pipe(out, writer.is_some()) {
                    Ok(n) => n,
                    Err(errno) => return errno,
                };
                // Atomic writes can block even when the ring is only partly full.
                // Signal the open description, including watches in other processes.
                if n != 0 {
                    if let Some(i) = writer { self.rearm_target(WatchTarget::Event(i), 4); }
                }
                if queue.is_readable() == Some(false) { self.drained(fd, 1); }
                n as i64
            }
            Some(_) => -22,
            None => -9,
        }
    }
    #[cfg(test)]
    pub fn write(&mut self, fd: u64, input: &[u8]) -> i64 { self.write_from(fd, input, 1) }
    pub(crate) fn write_from(&mut self, fd: u64, input: &[u8], sender: u32) -> i64 {
        let pipes = self.pipes;
        let Some(d) = self.entry_mut(fd) else {
            return -9;
        };
        match &mut d.object {
            EventObject::Counter(n) => {
                let Ok(bytes) = input.try_into() else {
                    return -22;
                };
                let value = u64::from_le_bytes(bytes);
                if value == u64::MAX {
                    return -22;
                };
                let Some(sum) = n.checked_add(value).filter(|v| *v < u64::MAX) else {
                    return -11;
                };
                *n = sum;
                // A write signals readers even if the previous value is unread.
                self.drained(fd, if sum == u64::MAX - 1 { 1 | 4 } else { 1 });
                8
            }
            EventObject::LocalStream { peer, write_closed, .. } => {
                if *write_closed { return -32; }
                let Some(i) = *peer else { return -32; };
                let Some(EventObject::LocalStream { buffer: Some(buffer), delivery, .. }) = self.objects[i].as_mut().map(|d| &mut d.object) else { return -32; };
                let writer = self.streams[*buffer].writer();
                if *delivery != MessageDelivery::Stream {
                    if input.len() > LOCAL_BYTES { return -90; }
                    if delivery.queued() { return -11; }
                    if writer.write_all(input) != Ok(true) { return -5; }
                    *delivery = MessageDelivery::Queued(sender);
                    return input.len() as i64;
                }
                let Ok(n) = writer.write(input) else { return -5; };
                if n == 0 && !input.is_empty() { return -11; }
                // Linux signals new arrivals even when the previous read left
                // bytes queued. Empty queues already rearmed on the last read.
                if n != 0 && writer.room().is_ok_and(|room| room < LOCAL_BYTES - n) {
                    self.rearm_target(WatchTarget::Event(i), 1);
                }
                n as i64
            }
            EventObject::Writer(r) => {
                let Some(r) = *r else { return -32; };
                let Some(EventDescriptor {
                    object: EventObject::Reader { buffer, .. },
                    ..
                }) = self.objects.get_mut(r).and_then(Option::as_mut)
                else {
                    return -32;
                };
                let queue = &pipes.0[*buffer];
                if let Err(errno) = queue.write_pipe(input) { return errno; }
                if !input.is_empty() { self.rearm_target(WatchTarget::Event(r), 1); }
                input.len() as i64
            }
            EventObject::Epoll | EventObject::Process(_) | EventObject::Reader { .. }
                | EventObject::LocalSocket { .. } => -22,
        }
    }
    pub(crate) fn readiness(&self, fd: u64) -> Option<u32> {
        self.object_readiness(self.index(fd)?)
    }
    fn object_readiness(&self, index: usize) -> Option<u32> {
        Some(match &self.objects.get(index)?.as_ref()?.object {
            EventObject::LocalSocket { pending, .. } => u32::from(pending.is_some()),
            EventObject::Counter(v) => u32::from(*v != 0) | (u32::from(*v < u64::MAX - 1) << 2),
            EventObject::Reader { buffer, writer } => {
                self.pipes.0[*buffer].poll_reader(writer.is_some())?
            }
            EventObject::LocalStream { peer, buffer, read_closed, write_closed, delivery, .. } => {
                let pending = buffer.is_some_and(|i| self.streams[i].reader().available() != Ok(0));
                let writable = peer.is_some_and(|i| matches!(
                    self.objects[i].as_ref().map(|d| &d.object),
                    Some(EventObject::LocalStream { buffer: Some(i), delivery, .. }) if !delivery.queued() && self.streams[*i].writer().room().is_ok_and(|n| n != 0)));
                u32::from(pending || delivery.queued() || *read_closed || peer.is_none()) | (u32::from(writable || *write_closed) << 2) | (u32::from(peer.is_none() || (*read_closed && *write_closed)) << 4) | (u32::from(*read_closed || peer.is_none()) << 13)
            }
            EventObject::Writer(None) => 4 | 8, // POLLOUT | POLLERR, write returns EPIPE
            EventObject::Writer(Some(reader)) => {
                let EventObject::Reader { buffer, .. } = &self.objects.get(*reader)?.as_ref()?.object else { return None };
                self.pipes.0[*buffer].poll_writer()?
            }
            EventObject::Process(target) => if target.is_none() { 1 | 16 } else { 0 },
            EventObject::Epoll => 0,
        })
    }
    pub(crate) fn ctl(&mut self, ep: u64, op: u64, fd: u64, event: &[u8], socket: bool) -> i64 {
        let object = self.description(fd);
        if !socket && self.entry(fd).is_none() {
            return -9;
        }
        if fd == ep || matches!(self.entry(fd).map(|d| &d.object), Some(EventObject::Epoll)) {
            return -22;
        }
        let Some(owner) = self.epoll_description(ep) else { return -9; };
        let Ok(fd) = u16::try_from(fd) else { return -9; };
        let range = self.watches.range(owner);
        let old = range.clone().find(|&i| {
            let w = &self.watches.entries[i];
            w.fd == fd && w.object == object
        });
        match (op, old) {
            (1, Some(_)) => return -17,
            (2, Some(i)) => {
                self.watches.entries.copy_within(i + 1..self.watches.len, i);
                self.watches.len -= 1;
                return 0;
            }
            (2 | 3, None) => return -2,
            (1 | 3, _) => {}
            _ => return -22,
        }
        let Ok(bytes) = <&[u8; 12]>::try_from(event) else {
            return -22;
        };
        let mask = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        if mask & !(EDGE | 1 | 2 | 4 | 8 | 16 | 0x2000) != 0 {
            return -22;
        }
        let watch = PollWatch {
            owner, fd, object, mask, delivered: 0, observed_published: 0,
            data: bytes[4..].try_into().unwrap(),
        };
        if let Some(i) = old {
            self.watches.entries[i] = watch;
            0
        } else {
            self.watches.insert(range.end, watch)
        }
    }

    fn epoll_description(&self, fd: u64) -> Option<EventIndex> {
        let owner = self.description(fd)?;
        matches!(self.objects[usize::from(owner)].as_ref()?.object, EventObject::Epoll).then_some(owner)
    }
    // An edge becomes eligible again when the underlying queue drains.
    pub(crate) fn drained(&mut self, fd: u64, bits: u32) {
        let target = self.index(fd).map_or(WatchTarget::Socket(fd), WatchTarget::Event);
        self.rearm_target(target, bits);
    }
    fn rearm_target(&mut self, target: WatchTarget, bits: u32) {
        for watch in &mut self.watches.entries[..self.watches.len] {
            if watch.target() == target { watch.delivered &= !bits; }
        }
    }
    #[cfg(linux_diagnostic)]
    pub(crate) fn describe_epoll(&self, process: usize, ep: u64, out: &mut [u8]) {
        let Some(descriptor) = self.handles.get(process).and_then(|table| table.get(ep as usize)).copied().flatten() else { return; };
        let Some(d) = self.objects[descriptor.description as usize].as_ref() else { return; };
        if let EventObject::Epoll = &d.object {
            let watches = &self.watches.entries[self.watches.range(descriptor.description)];
            for (record, watch) in out.chunks_exact_mut(16).zip(watches) {
                record[..8].copy_from_slice(&u64::from(watch.fd).to_le_bytes());
                record[8..12].copy_from_slice(&watch.mask.to_le_bytes());
                record[12..].copy_from_slice(&watch.delivered.to_le_bytes());
            }
        }
    }
    #[cfg(test)]
    pub fn wait(&mut self, ep: u64, out: &mut [u8], socket: impl Fn(u64) -> u32) -> i64 {
        self.wait_at_head(ep, out, |fd| (socket(fd), 0))
    }
    pub(crate) fn wait_at_head(&mut self, ep: u64, out: &mut [u8], socket: impl Fn(u64) -> (u32, u32)) -> i64 {
        let Some(owner) = self.epoll_description(ep) else { return -9; };
        let range = self.watches.range(owner);
        let mut dest = out.chunks_exact_mut(12);
        let mut n = 0;
        for index in range.clone() {
            let mut watch = self.watches.entries[index];
            let (state, published) = match watch.target() {
                WatchTarget::Event(index) => (self.object_readiness(index).unwrap_or(0), 0),
                WatchTarget::Socket(fd) => socket(fd),
            };
            let ready = state & (watch.mask | 8 | 16);
            watch.delivered &= ready;
            // A new publication is a read edge even if the previous bytes
            // remain readable. Each watcher consumes the edge independently.
            if watch.observed_published != published { watch.delivered &= !1; }
            // An edge determines when to notify. The event reports every
            // requested bit that is ready at delivery, including older ones.
            if ready != 0 && (watch.mask & EDGE == 0 || ready != watch.delivered) {
                let Some(entry) = dest.next() else {
                    // Resume at the first undelivered event. Keep edge history
                    // with each watch as level-triggered sockets take turns.
                    self.watches.entries[range.clone()].rotate_left(index - range.start);
                    break;
                };
                entry[..4].copy_from_slice(&ready.to_le_bytes());
                watch.delivered = ready;
                entry[4..].copy_from_slice(&watch.data);
                n += 1;
            }
            self.watches.entries[index].observed_published = published;
            self.watches.entries[index].delivered = watch.delivered;
        }
        n
    }
}

#[cfg(test)]
mod event_loop_tests;
