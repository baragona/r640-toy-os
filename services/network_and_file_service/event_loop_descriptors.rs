#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Event loop descriptors: per-process epoll, pipe and local Unix socket objects for Linux event loops.
// Process-local descriptors for the Linux event loop. The bounded tables
// belong to the service sibling, which already owns file and socket state.
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
#[path = "descriptor_passing_scm_rights.rs"]
mod descriptor_passing_scm_rights;
use crate::open_descriptions::{DescriptorClose, DescriptorPool, DescriptorFork, DescriptorEntry, DescriptorTables};
use crate::shared_memory_mappings::guest_memory_layout::PROCESS_TABLES;
use crate::pipe_queue::PipeQueue;
use crate::shared_memory_mappings::guest_memory_layout::LOCAL_SOCKET_BYTES as LOCAL_BYTES;
pub(super) const PIPE_BYTES: usize = crate::shared_memory_mappings::guest_memory_layout::SOCKET_PAYLOAD;
// Each process has N descriptor slots. All processes draw pipe pairs from
// the service's shared object pool, even when they reuse the same fd numbers.
use crate::shared_memory_mappings::guest_memory_layout::{PIPE_BUFFERS, EVENT_OBJECTS as OBJECTS};
pub struct PipeBuffers([PipeQueue<PIPE_BYTES>; PIPE_BUFFERS]);
impl PipeBuffers {
    pub const fn new() -> Self { Self([const { PipeQueue::EMPTY }; PIPE_BUFFERS]) }
}
pub use crate::descriptor_layout::{BASE, FD_LIMIT, PRIVATE_INET, FIRST_STREAM, LOW_STREAMS, PROVISIONAL_END, SOCKET_END};
use crate::descriptor_layout::N;

impl crate::open_files::SocketPaths for EventDescriptors<'_> {
    fn named_paths(&self) -> impl Iterator<Item = (usize, &[u8])> {
        EventDescriptors::named_paths(self)
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum EventKind { Pipe(u64), Local, Other }

const EDGE: u32 = 1 << 31;
// Closing a socket leaves its pathname behind until unlink. Budget these
// directory entries independently of live descriptors and stream buffers.
const UNIX_NAMES: usize = LAUNCH.unix_socket_names.resolve(5, 255);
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
        entries: [PollWatch { owner: 0, fd: 0, object: None, mask: 0, delivered: 0, data: [0; 8] }; WATCH_CAPACITY],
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
pub enum LoopbackOperation { Bind(u16), Connect(u16) }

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
    mode: u32,
}
// Open descriptions are shared across processes. Descriptor numbers are local.
// Pending descriptor transfers use one discard bit per description.
// Both ends reserve receive space at connection time. Only streams consume it.
use crate::shared_memory_mappings::guest_memory_layout::{
    EVENT_METADATA_BYTES, LOCAL_STREAM_BUFFERS as STREAM_BUFFERS,
};
const _: () = assert!(
    OBJECTS * (size_of::<Option<EventDescriptor>>() + 2 * size_of::<PollWatch>())
        + size_of::<descriptor_passing_scm_rights::DescriptorQueues>() <= EVENT_METADATA_BYTES
);
const _: () = assert!(STREAM_BUFFERS >= 2);

pub struct EventDescriptors<'a> {
    handles: DescriptorTables<EventIndex, { SOCKET_END as usize }>,
    pipes: &'a PipeBuffers,
    watches: WatchTable,
    objects: [Option<EventDescriptor>; OBJECTS],
    streams: [PipeQueue<LOCAL_BYTES>; STREAM_BUFFERS],
    rights: descriptor_passing_scm_rights::DescriptorQueues,
    names: [Option<UnixName>; UNIX_NAMES],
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
    pub fn new() -> Self { Self::with_buffers(Box::leak(Box::new(PipeBuffers::new()))) }
    pub const fn with_buffers(pipes: &'a PipeBuffers) -> Self {
        Self { handles: [[None; SOCKET_END as usize]; PROCESS_TABLES], pipes, watches: WatchTable::EMPTY, objects: [None; OBJECTS], streams: [const { PipeQueue::EMPTY }; STREAM_BUFFERS], rights: descriptor_passing_scm_rights::DescriptorQueues::EMPTY, names: [None; UNIX_NAMES], next_inode: 1, process: 0 }
    }
    pub fn select_process(&mut self, process: usize) -> Option<()> {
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
    pub fn shares_description(&self, fd: u64, process: usize, other: u64) -> bool {
        self.description(fd).is_some_and(|id| self.table_description(process, other) == Some(id))
    }
    fn index(&self, fd: u64) -> Option<usize> {
        self.description(fd).map(usize::from)
    }
    pub fn inherit(&mut self, fork: DescriptorFork) -> Option<()> {
        let child_table = fork.child_table();
        self.close_all(child_table)?;
        fork.copy(&mut self.handles);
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
    pub fn close_all(&mut self, process: usize) -> Option<()> { self.close_matching(process, DescriptorClose::All) }
    pub fn close_on_exec(&mut self, process: usize) -> Option<()> { self.close_matching(process, DescriptorClose::OnExec) }
    fn entry(&self, fd: u64) -> Option<&EventDescriptor> {
        self.objects[self.index(fd)?].as_ref()
    }
    fn entry_mut(&mut self, fd: u64) -> Option<&mut EventDescriptor> {
        let i = self.index(fd)?;
        self.objects[i].as_mut()
    }
    // Validate the source and destination before dropping the old slot.
    // Standard descriptors keep their flags in the service's stdio table.
    pub fn duplicate_at(&mut self, source: u64, target: u64, cloexec: bool) -> i64 {
        let Some(description) = self.description(source) else { return -9; };
        let index = usize::from(description);
        let Some(object) = &self.objects[index] else { return -9; };
        match object.object {
            EventObject::LocalStream { .. } if target < BASE => {}
            _ if object.pipe_inode.is_some() && (matches!(target, 0..=4 | 8..=15) || (BASE..FD_LIMIT).contains(&target)) => {}
            _ => return -9,
        }
        if source != target {
            self.close(target);
            self.handles[self.process][target as usize] = Some(DescriptorEntry {
                description, cloexec: target >= 3 && cloexec,
            });
            self.objects[index].as_mut().unwrap().references += 1;
        }
        target as i64
    }
    fn install(&mut self, description: EventIndex, cloexec: bool) -> Option<u64> {
        let index = usize::from(description);
        let handles = &mut self.handles[self.process][BASE as usize..FD_LIMIT as usize];
        // Prefer the corresponding slot when available, then reuse any hole.
        let handle_index = if handles.get(index).is_some_and(Option::is_none) { index }
            else { handles.iter().position(Option::is_none)? };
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
        Ok(self.install(index, flags & CLOEXEC != 0).unwrap())
    }
    pub fn create(&mut self, flags: u64) -> i64 {
        if flags & !CLOEXEC != 0 {
            return -22;
        }
        self.add(EventObject::Epoll, flags)
            .map_or_else(|e| e, |fd| fd as i64)
    }
    pub fn counter(&mut self, value: u64, flags: u64) -> i64 {
        if flags & !(CLOEXEC | NONBLOCK) != 0 {
            return -22;
        }
        self.add(EventObject::Counter(value as u32 as u64), flags)
            .map_or_else(|e| e, |fd| fd as i64)
    }
    pub fn pipe(&mut self, flags: u64) -> Result<[i32; 2], i64> {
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
    pub fn unix_socket(&mut self, flags: u64) -> i64 {
        self.add(EventObject::LocalSocket { backlog: 0, pending: None }, flags)
            .map_or_else(|e| e, |fd| fd as i64)
    }
    pub fn nonblocking(&self, fd: u64) -> bool {
        self.entry(fd).is_some_and(|d| d.flags & NONBLOCK != 0)
    }
    pub fn local_listening(&self, fd: u64) -> bool {
        matches!(self.entry(fd).map(|d| &d.object), Some(EventObject::LocalSocket { backlog: 1.., .. }))
    }
    pub fn kind(&self, fd: u64) -> EventKind {
        let Some(entry) = self.entry(fd) else { return EventKind::Other; };
        match entry.object {
            EventObject::LocalSocket { .. } | EventObject::LocalStream { .. } => EventKind::Local,
            _ => entry.pipe_inode.map_or(EventKind::Other, EventKind::Pipe),
        }
    }
    fn name_index(&self, path: &[u8]) -> Option<usize> {
        self.names.iter().position(|entry| entry.is_some_and(|name| &name.address.path[..name.address.len] == path))
    }
    pub fn local_address(&self, fd: u64, peer_name: bool, out: &mut [u8]) -> Result<usize, i64> {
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
                addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
                return Ok(16);
            }
        };
        let len = address.len;
        out.get_mut(2..2+len).ok_or(-22i64)?.copy_from_slice(&address.path[..len]);
        if len == address.path.len() { return Ok(2+len); }
        *out.get_mut(2+len).ok_or(-22i64)? = 0;
        Ok(3+len)
    }
    pub fn unix_bind(&mut self, fd: u64, path: &[u8], mode: u32) -> i64 {
        let Some(i) = self.index(fd) else { return -9; };
        if !matches!(self.entry(fd), Some(EventDescriptor { object: EventObject::LocalSocket { .. }, address: None, .. })) { return -22; }
        if self.name_index(path).is_some() { return -98; }
        if path.is_empty() || path.len() > 108 { return -22; }
        let Some(name_entry) = self.names.iter_mut().find(|n| n.is_none()) else { return -28; };
        let mut address = UnixAddress { path: [0; 108], len: path.len() };
        address.path[..path.len()].copy_from_slice(path);
        *name_entry = Some(UnixName { address, socket: Some(i), mode });
        self.objects[i].as_mut().unwrap().address = Some(LocalAddress::Path(address));
        0
    }
    pub fn named_paths(&self) -> impl Iterator<Item = (usize, &[u8])> {
        self.names.iter().enumerate().filter_map(|(index, name_entry)| {
            let address = &name_entry.as_ref()?.address;
            Some((index, &address.path[..address.len]))
        })
    }
    pub fn unix_unlink(&mut self, path: &[u8]) -> Option<i64> {
        let index = self.name_index(path)?;
        self.names[index] = None;
        Some(0)
    }
    pub fn unix_mode(&self, path: &[u8]) -> Option<(usize, u32)> {
        let i = self.name_index(path)?;
        Some((i, self.names[i]?.mode))
    }
    pub fn unix_chmod(&mut self, path: &[u8], mode: u32) -> i64 {
        let Some(i) = self.name_index(path) else { return -2; };
        self.names[i].as_mut().unwrap().mode = mode & 0o777;
        0
    }
    pub fn local_listen(&mut self, fd: u64, limit: u64) -> i64 {
        let Some(i) = self.index(fd) else { return -9; };
        if self.entry(fd).and_then(|d| d.address).is_none() { return -22; }
        match &mut self.objects[i].as_mut().unwrap().object {
            EventObject::LocalSocket { backlog, .. } => { *backlog = (limit as u32 as usize).clamp(1, OBJECTS); 0 }
            _ => -22,
        }
    }
    pub fn unix_connect(&mut self, fd: u64, path: &[u8]) -> i64 {
        let Some(client) = self.index(fd) else { return -9; };
        if !matches!(self.objects[client].as_ref().map(|d| &d.object), Some(EventObject::LocalSocket { backlog: 0, .. })) { return -106; }
        let Some(name) = self.name_index(path).and_then(|i| self.names[i]) else { return -2; };
        if name.mode & 0o200 == 0 { return -13; }
        let Some(server) = name.socket else { return -111; };
        self.connect_stream(client, server)
    }
    pub fn private_port(&self, fd: u64) -> Option<u16> {
        match self.entry(fd)?.address? {
            LocalAddress::LoopbackOperation(port) => Some(port),
            LocalAddress::Path(_) => None,
        }
    }
    pub fn free_socket_number(&self, occupied: impl Fn(u64) -> bool) -> Option<u64> {
        (FD_LIMIT..PROVISIONAL_END).find(|&fd| !occupied(fd) && self.index(fd).is_none())
    }
    // A local port is scoped to this service VM. No network grant or path
    // entry is involved. Reserve the published port even if it is ephemeral.
    pub fn loopback_socket(&mut self, fd: u64, flags: u64, published: u16, operation: LoopbackOperation) -> i64 {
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
    pub fn local_accept(&mut self, fd: u64, flags: u64) -> i64 {
        let Some(listener) = self.index(fd) else { return -22; };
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
    pub fn socket_pair(&mut self, flags: u64) -> Result<[i32; 2], i64> {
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
    pub fn local_shutdown(&mut self, fd: u64, how: u64) -> i64 {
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
    pub fn waits_for_write(&self, fd: u64) -> bool {
        self.entry(fd).is_some_and(|d| d.flags & NONBLOCK == 0 && matches!(d.object, EventObject::Writer(_) | EventObject::LocalStream { .. }))
    }
    pub fn waits_for_read(&self, fd: u64) -> bool {
        self.entry(fd).is_some_and(|d| d.flags & NONBLOCK == 0 && matches!(d.object, EventObject::Reader { .. } | EventObject::LocalStream { .. }))
    }
    pub fn pipe_reader(&self, fd: u64) -> bool {
        matches!(self.entry(fd).map(|d| &d.object), Some(EventObject::Reader { .. }))
    }
    pub fn pipe_inode(&self, fd: u64) -> Option<u64> { self.entry(fd)?.pipe_inode }
    pub fn close(&mut self, fd: u64) -> i64 {
        let Some(index) = self.index(fd) else { return -9; };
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
            _ => {}
        }
        self.objects[index] = None;
        self.watches.retain(|w| usize::from(w.owner) != index && w.target() != WatchTarget::Event(index));
    }
    pub fn forget(&mut self, fd: u64) {
        self.watches.retain(|w| w.target() != WatchTarget::Socket(fd));
    }
    pub fn packet_options(&self, fd: u64) -> Option<(bool, Option<u32>)> {
        match self.entry(fd)?.object {
            EventObject::LocalStream { delivery: MessageDelivery::Queued(pid), passcred, .. } => Some((passcred, Some(pid))),
            EventObject::LocalStream { delivery: MessageDelivery::Empty, passcred, .. } => Some((passcred, None)),
            _ => None,
        }
    }
    pub fn set_passcred(&mut self, fd: u64, enabled: bool) -> i64 {
        let Some(d) = self.entry_mut(fd) else { return -9; };
        match &mut d.object {
            EventObject::LocalStream { delivery, passcred, .. } if *delivery != MessageDelivery::Stream => {
                *passcred = enabled;
                0
            }
            _ => -92,
        }
    }
    pub fn set_async(&mut self, fd: u64, enabled: bool) -> i64 {
        let Some(d) = self.entry_mut(fd) else { return -9; };
        if !matches!(d.object, EventObject::LocalStream { .. }) { return -25; }
        if enabled { d.flags |= ASYNC; } else { d.flags &= !ASYNC; }
        0
    }
    pub fn set_async_owner(&mut self, fd: u64, owner: u64, caller: u32) -> i64 {
        let Some(d) = self.entry_mut(fd) else { return -9; };
        if !matches!(d.object, EventObject::LocalStream { .. }) { return -22; }
        if owner != 0 && owner != u64::from(caller) { return -3; }
        d.async_owner = owner as u32;
        0
    }
    pub fn fcntl(&mut self, fd: u64, op: u64, value: u64) -> i64 {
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
                        _ => 2,
                    }
            }
            4 => {
                d.flags = (d.flags & !NONBLOCK) | (value & NONBLOCK);
                0
            }
            _ => -22,
        }
    }
    pub fn peek(&self, fd: u64, out: &mut [u8]) -> i64 {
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
    pub fn read(&mut self, fd: u64, out: &mut [u8]) -> i64 {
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
                if queue.reader().available() == Ok(0) { self.drained(fd, 1); }
                n as i64
            }
            Some(_) => -22,
            None => -9,
        }
    }
    #[cfg(test)]
    pub fn write(&mut self, fd: u64, input: &[u8]) -> i64 { self.write_from(fd, input, 1) }
    pub fn write_from(&mut self, fd: u64, input: &[u8], sender: u32) -> i64 {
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
            _ => -22,
        }
    }
    pub fn readiness(&self, fd: u64) -> Option<u32> {
        self.object_readiness(self.index(fd)?)
    }
    fn object_readiness(&self, index: usize) -> Option<u32> {
        Some(match &self.objects.get(index)?.as_ref()?.object {
            EventObject::LocalSocket { pending, .. } => u32::from(pending.is_some()),
            EventObject::Counter(v) => u32::from(*v != 0) | (u32::from(*v < u64::MAX - 1) << 2),
            EventObject::Reader { buffer, writer } => {
                let pending = self.pipes.0[*buffer].reader().available().ok()?;
                u32::from(pending != 0) | (u32::from(writer.is_none()) << 4)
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
                u32::from(self.pipes.0[*buffer].writer().room().ok()? != 0) << 2
            }
            EventObject::Epoll => 0,
        })
    }
    pub fn ctl(&mut self, ep: u64, op: u64, fd: u64, event: &[u8], socket: bool) -> i64 {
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
            owner, fd, object, mask, delivered: 0,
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
    pub fn drained(&mut self, fd: u64, bits: u32) {
        let target = self.index(fd).map_or(WatchTarget::Socket(fd), WatchTarget::Event);
        self.rearm_target(target, bits);
    }
    fn rearm_target(&mut self, target: WatchTarget, bits: u32) {
        for watch in &mut self.watches.entries[..self.watches.len] {
            if watch.target() == target { watch.delivered &= !bits; }
        }
    }
    #[cfg(linux_diagnostic)]
    pub fn describe_epoll(&self, process: usize, ep: u64, out: &mut [u8]) {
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
    pub fn wait(&mut self, ep: u64, out: &mut [u8], socket: impl Fn(u64) -> u32) -> i64 {
        let Some(owner) = self.epoll_description(ep) else { return -9; };
        let range = self.watches.range(owner);
        let mut dest = out.chunks_exact_mut(12);
        let mut n = 0;
        for index in range.clone() {
            let mut watch = self.watches.entries[index];
            let state = match watch.target() {
                WatchTarget::Event(index) => self.object_readiness(index).unwrap_or(0),
                WatchTarget::Socket(fd) => socket(fd),
            };
            let ready = state & (watch.mask | 8 | 16);
            watch.delivered &= ready;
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
            self.watches.entries[index].delivered = watch.delivered;
        }
        n
    }
}

#[test]
fn both_pipe_ends_identify_the_same_inode_across_descriptor_reuse() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(CLOEXEC).unwrap().map(|n| n as u64);
    let inode = events.pipe_inode(w).unwrap();
    assert_eq!(events.pipe_inode(r), Some(inode));
    assert_eq!(events.close(r), 0);
    assert_eq!(events.pipe_inode(r), None);
    let [next, _] = events.pipe(0).unwrap();
    assert_eq!(next as u64, r);
    assert_ne!(events.pipe_inode(r), Some(inode));
    assert_eq!(events.pipe_inode(w), Some(inode));
}


#[test]
fn capture_pipe_drains_bytes_before_eof_and_reports_hangup() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(CLOEXEC).unwrap().map(|fd| fd as u64);
    let mut buf = [0; 2];
    assert_eq!(events.read(r, &mut buf), -11);
    assert_eq!(events.write(w, b"ok"), 2);
    assert_eq!(events.close(w), 0);
    assert_eq!(events.readiness(r), Some(17));
    assert_eq!(events.read(r, &mut buf), 2);
    assert_eq!(&buf, b"ok");
    assert_eq!(events.readiness(r), Some(16));
    assert_eq!(events.read(r, &mut buf), 0);
}

#[test]
fn captured_output_survives_parent_close_until_child_closes_writer() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(CLOEXEC).unwrap().map(|v| v as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.write(writer, b"x"), -9);
    assert_eq!(events.read(reader, &mut [0]), -11);
    events.select_process(1).unwrap();
    assert_eq!(events.fcntl(reader, 2, 0), 0);
    assert_eq!(events.close(reader), 0);
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.close(writer), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.fcntl(reader, 1, 0), 1);
    let mut byte = [0];
    assert_eq!(events.read(reader, &mut byte), 1);
    assert_eq!(&byte, b"x");
    assert_eq!(events.read(reader, &mut byte), 0);
}

#[test]
fn redirected_stdout_keeps_the_pipe_open_after_close_of_original_fd() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(CLOEXEC).unwrap().map(|v| v as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.duplicate_at(writer, 1, false), 1);
    assert_eq!(events.fcntl(1, 1, 0), 0);
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.write(1, b"child"), 5);
    events.select_process(0).unwrap();
    assert_eq!(events.write(1, b"parent"), -9);
    assert_eq!(events.close(writer), 0);
    let mut data = [0; 5];
    assert_eq!(events.read(reader, &mut data), 5);
    assert_eq!(&data, b"child");
    assert_eq!(events.read(reader, &mut data), -11);
    events.close_all(1).unwrap();
    assert_eq!(events.read(reader, &mut data), 0);
}

#[test]
fn stream_writer_can_save_redirect_and_restore_stdout() {
    let mut events = EventDescriptors::new();
    let [out, w] = events.pipe(0).unwrap().map(|v| v as u64);
    let [err, e] = events.pipe(0).unwrap().map(|v| v as u64);
    assert_eq!(events.duplicate_at(w, 1, false), 1);
    assert_eq!(events.duplicate_at(e, 2, false), 2);
    assert_eq!(events.duplicate_at(1, 10, false), 10);
    assert_eq!(events.close(1), 0);
    assert_eq!(events.fcntl(10, 2, 1), 0);
    assert_eq!(events.duplicate_at(2, 1, false), 1);
    assert_eq!(events.write(1, b"e"), 1);
    assert_eq!(events.duplicate_at(10, 1, false), 1);
    events.close_on_exec(0).unwrap();
    assert!(!events.any_alias(10));
    assert_eq!(events.write(1, b"o"), 1);
    let mut byte = [0];
    assert_eq!(events.read(out, &mut byte), 1);
    assert_eq!(&byte, b"o");
    assert_eq!(events.read(err, &mut byte), 1);
    assert_eq!(&byte, b"e");
}

#[test]
fn forked_feedback_descriptor_survives_exec_and_parent_keeps_its_endpoint() {
    let mut events = EventDescriptors::new();
    let [parent, fork_vm] = events.socket_pair(1 | CLOEXEC).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(0, 3).unwrap()).unwrap();
    events.select_process(3).unwrap();
    assert_eq!(events.close(parent), 0);
    assert_eq!(events.duplicate_at(fork_vm, 3, false), 3);
    events.close_on_exec(3).unwrap();
    assert_eq!(events.fcntl(fork_vm, 1, 0), -9);
    assert_eq!(events.write(3, b"ok"), 2);
    events.select_process(0).unwrap();
    assert_eq!(events.fcntl(3, 1, 0), -9);
    let mut bytes = [0; 2];
    assert_eq!(events.read(parent, &mut bytes), 2);
    assert_eq!(&bytes, b"ok");
}

#[test]
fn async_socket_configuration_is_shared_by_inherited_handles_and_scoped_to_the_caller() {
    let mut events = EventDescriptors::new();
    let [fd, _] = events.socket_pair(1).unwrap().map(|value| value as u64);
    assert_eq!(events.set_async(fd, true), 0);
    assert_eq!(events.set_async_owner(fd, 42, 41), -3);
    assert_eq!(events.set_async_owner(fd, 41, 41), 0);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.fcntl(fd, 9, 0), 41);
    assert_eq!(events.fcntl(fd, 3, 0) as u64 & ASYNC, ASYNC);
    assert_eq!(events.set_async(fd, false), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.fcntl(fd, 3, 0) as u64 & ASYNC, 0);
}

#[test]
fn unix_stream_pair_keeps_peer_identity_until_last_close() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1 | CLOEXEC | NONBLOCK).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"left"), 4);
    assert_eq!(events.write(b, b"right"), 5);
    let mut buf = [0; 8];
    assert_eq!(events.read(a, &mut buf), 5);
    assert_eq!(&buf[..5], b"right");
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(a), 0);
    assert_eq!(events.readiness(b), Some(5));
    events.close_on_exec(1).unwrap();
    let _replacement = events.socket_pair(1).unwrap();
    assert_eq!(events.read(b, &mut buf), 4);
    assert_eq!(&buf[..4], b"left");
    assert_eq!(events.read(b, &mut buf), 0);
    assert_eq!(events.write(b, b"x"), -32);
}

#[test]
fn pipe_wraps_without_partial_writes_or_stale_bytes_on_reuse() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let mut out = [0; PIPE_BYTES];
    for byte in 1..=5 {
        let payload = [byte; PIPE_BYTES - 1];
        assert_eq!(events.write(w, &payload), payload.len() as i64);
        assert_eq!(events.write(w, b"ab"), -11);
        assert_eq!(events.read(r, &mut out), payload.len() as i64);
        assert_eq!(out[..payload.len()], payload);
    }
    assert_eq!(events.write(w, b"discard"), 7);
    assert_eq!(events.close(r), 0);
    let [new, _] = events.pipe(0).unwrap().map(|fd| fd as u64);
    assert_eq!(events.read(new, &mut out), -11);
    assert_eq!(events.write(w, b"x"), -32);
}

#[test]
fn pipe_accepts_a_full_syscall_payload_after_the_reader_drains_it() {
    let mut events = EventDescriptors::new();
    let [r, w] = events.pipe(0).unwrap().map(|n| n as u64);
    let payload = [42; PIPE_BYTES];
    assert!(events.waits_for_write(w));
    assert_eq!(events.write(w, &payload), payload.len() as i64);
    assert_eq!(events.write(w, b"x"), -11);
    let mut received = [0; PIPE_BYTES];
    assert_eq!(events.read(r, &mut received), payload.len() as i64);
    assert_eq!(received, payload);
    assert_eq!(events.write(w, b"x"), 1);
}

#[test]
fn unix_half_close_delivers_queued_data_then_eof_without_closing_reverse_path() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"end"), 3);
    assert_eq!(events.local_shutdown(a, 1), 0);
    assert_eq!(events.write(a, b"x"), -32);
    assert_ne!(events.readiness(b).unwrap() & 0x2000, 0);
    let mut buf = [0; 3];
    assert_eq!(events.read(b, &mut buf), 3);
    assert_eq!(&buf, b"end");
    assert_eq!(events.read(b, &mut buf), 0);
    assert_eq!(events.write(b, b"ack"), 3);
    assert_eq!(events.read(a, &mut buf), 3);
    assert_eq!(&buf, b"ack");
}

#[test]
fn accept_retries_pending_connection_after_descriptor_exhaustion() {
    let mut events = EventDescriptors::new();
    let path = b"/tmp/waiting";
    let listener = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(listener, path, 0o600), 0);
    assert_eq!(events.local_listen(listener, 1), 0);
    let [reader, _] = events.pipe(0).unwrap();
    for fd in BASE..FD_LIMIT {
        if events.index(fd).is_none() {
            assert_eq!(events.duplicate_at(reader as u64, fd, false), fd as i64);
        }
    }
    events.select_process(1).unwrap();
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    assert_eq!(events.write(client, b"x"), 1);
    events.select_process(0).unwrap();
    assert_eq!(events.local_accept(listener, 0), -24);
    let last = FD_LIMIT - 1;
    assert_eq!(events.close(last), 0);
    assert_eq!(events.local_accept(listener, CLOEXEC), last as i64);
    assert_eq!(events.descriptor_flag(last), Some(true));
    let mut byte = [0];
    assert_eq!(events.read(last, &mut byte), 1);
    assert_eq!(byte, *b"x");
    assert_eq!(events.local_accept(listener, 0), -11);
}

#[test]
fn pathname_connection_moves_accepted_descriptor_to_server() {
    let mut events = EventDescriptors::new();
    let path = b"/tmp/service";
    let server = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(server, path, 0o600), 0);
    assert!(!events.local_listening(server));
    assert_eq!(events.local_listen(server, 1), 0);
    assert!(events.local_listening(server));
    events.select_process(1).unwrap();
    assert!(!events.local_listening(server));
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    assert_eq!(events.write(client, b"request"), 7);
    assert_eq!(events.local_accept(server, 0), -22);
    events.select_process(0).unwrap();
    let accepted = events.local_accept(server, 0) as u64;
    let mut bytes = [0; 7];
    assert_eq!(events.read(accepted, &mut bytes), 7);
    assert_eq!(&bytes, b"request");
    let mut address = [0; 110];
    assert_eq!(events.local_address(accepted, false, &mut address), Ok(3 + path.len()));
    assert_eq!(&address[2..2+path.len()], path);
    assert_eq!(events.local_address(accepted, true, &mut address), Ok(2));
    assert_eq!(events.close(server), 0);
    assert!(events.unix_mode(path).is_some());
    assert_eq!(events.unix_unlink(path), Some(0));
}

#[test]
fn last_listener_close_releases_an_unaccepted_connection() {
    let mut events = EventDescriptors::new();
    let listener = events.unix_socket(CLOEXEC) as u64;
    let path = b"/tmp/pending";
    assert_eq!(events.unix_bind(listener, path, 0o600), 0);
    assert_eq!(events.local_listen(listener, 1), 0);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(2).unwrap();
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    events.close_all(0).unwrap();
    assert_eq!(events.read(client, &mut [0]), -11);
    events.close_on_exec(1).unwrap();
    assert_eq!(events.read(client, &mut [0]), 0);
    assert_eq!(events.close(client), 0);
    assert!(events.objects.iter().all(Option::is_none));
}

#[test]
fn replacement_listener_keeps_its_name_when_the_old_listener_closes() {
    let path = b"/tmp/service.sock";
    let mut events = EventDescriptors::new();
    let old = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(old, path, 0o600), 0);
    assert_eq!(events.unix_unlink(path), Some(0));
    assert_eq!(events.unix_bind(old, path, 0o600), -22);
    let replacement = events.unix_socket(0) as u64;
    assert_eq!(events.unix_bind(replacement, path, 0o600), 0);
    assert_eq!(events.local_listen(replacement, 1), 0);
    assert_eq!(events.close(old), 0);
    let client = events.unix_socket(0) as u64;
    assert_eq!(events.unix_connect(client, path), 0);
    assert!(events.local_accept(replacement, 0) >= 0);
}

#[test]
fn threaded_watchdog_can_keep_its_event_loops_and_pipes_open() {
    if crate::shared_memory_mappings::guest_memory_layout::EXEC_THREADS <= 2 { return; }
    let mut events = EventDescriptors::new();
    for _ in 0..6 { events.pipe(CLOEXEC).unwrap(); }
    for _ in 0..3 {
        assert!(events.create(CLOEXEC) >= BASE as i64);
        assert!(events.counter(0, NONBLOCK | CLOEXEC) >= BASE as i64);
    }
    for _ in 18..N { assert!(events.unix_socket(0) >= BASE as i64); }
    assert_eq!(events.counter(0, 0), -24);
    assert_eq!(events.close(FD_LIMIT - 1), 0);
    assert_eq!(events.counter(0, 0), FD_LIMIT as i64 - 1);
}

#[test]
fn core_epoll_delivers_pipe_readiness_above_fd_63() {
    if crate::shared_memory_mappings::guest_memory_layout::CORE_THREADS == 1 { return; }
    let mut events = EventDescriptors::new();
    let epoll = events.create(CLOEXEC) as u64;
    for _ in BASE + 1..64 { assert!(events.counter(0, 0) >= 0); }
    let [reader, writer] = events.pipe(CLOEXEC).unwrap();
    assert_eq!(reader, 64);
    let mut event = [0; 12];
    event[0] = 1;
    event[4..].copy_from_slice(&1234u64.to_ne_bytes());
    assert_eq!(events.ctl(epoll, 1, reader as u64, &event, false), 0);
    assert_eq!(events.write(writer as u64, b"x"), 1);
    let mut received = [0; 12];
    assert_eq!(events.wait(epoll, &mut received, |_| 0), 1);
    assert_eq!(received, event);
}

#[test]
fn closing_a_fork_vms_pipe_preserves_its_siblings_inherited_writer() {
    let mut events = EventDescriptors::new();
    let parent = PROCESS_TABLES - 3;
    let first = PROCESS_TABLES - 2;
    let second = PROCESS_TABLES - 1;
    events.select_process(parent).unwrap();
    let [r, w] = events.pipe(0).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(parent, first).unwrap()).unwrap();
    events.inherit(DescriptorFork::new(parent, second).unwrap()).unwrap();
    events.close(w);
    events.select_process(first).unwrap();
    events.close(w);
    assert_eq!(events.write(w, b"a"), -9);
    events.select_process(second).unwrap();
    assert_eq!(events.write(w, b"b"), 1);
    events.close(w);
    events.select_process(parent).unwrap();
    let mut data = [0];
    assert_eq!(events.read(r, &mut data), 1);
    assert_eq!(&data, b"b");
    assert_eq!(events.read(r, &mut data), 0);
    assert!(events.select_process(PROCESS_TABLES).is_none());
}

#[test]
fn unix_names_outlive_descriptors_and_unlink_releases_capacity() {
    let mut events = EventDescriptors::new();
    let names = LAUNCH.unix_socket_names.resolve(UNIX_NAMES, 255);
    for i in 0..names {
        let fd = events.unix_socket(0);
        assert!(fd >= 0);
        let path = [b'/', b'a' + (i / 16) as u8, b'a' + (i % 16) as u8];
        assert_eq!(events.unix_bind(fd as u64, &path, 0o600), 0);
        assert_eq!(events.close(fd as u64), 0);
    }
    assert_eq!(events.named_paths().count(), names);
    let fd = events.unix_socket(0);
    assert!(fd >= 0);
    assert_eq!(events.unix_bind(fd as u64, b"/next", 0o600), -28);
    assert_eq!(events.unix_unlink(b"/aa"), Some(0));
    assert_eq!(events.unix_bind(fd as u64, b"/next", 0o600), 0);
}

#[test]
fn configured_named_listeners_can_be_bound_simultaneously() {
    let mut events = EventDescriptors::new();
    let listeners = UNIX_NAMES.min(N).min(OBJECTS);
    for i in 0..listeners {
        let fd = events.unix_socket(0);
        assert!(fd >= 0);
        assert_eq!(events.unix_bind(fd as u64, &[b'/', b'a' + i as u8], 0o700), 0);
        assert_eq!(events.local_listen(fd as u64, 1), 0);
    }
}

#[test]
fn separate_processes_can_watch_different_objects_at_the_same_number() {
    if OBJECTS < N + 3 { return; }
    let mut events = EventDescriptors::new();
    for _ in 0..N { assert!(events.counter(0, 0) >= 0); }
    assert_eq!(events.counter(0, 0), -24);
    events.select_process(1).unwrap();
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    assert_eq!(reader, BASE);
    let ep = events.create(0) as u64;
    let mut watch = [0; 12];
    watch[0] = 1;
    assert_eq!(events.ctl(ep, 1, reader, &watch, false), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.write(BASE, &7u64.to_ne_bytes()), 8);
    events.select_process(1).unwrap();
    let mut result = [0; 12];
    assert_eq!(events.wait(ep, &mut result, |_| 0), 0);
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.wait(ep, &mut result, |_| 0), 1);
    assert_eq!(events.read(reader, &mut result), 1);
    assert_eq!(result[0], b'x');
    events.close_all(1).unwrap();
    events.select_process(0).unwrap();
    let mut data = [0; 8];
    assert_eq!(events.read(BASE, &mut data), 8);
    assert_eq!(u64::from_ne_bytes(data), 7);
}

#[test]
fn fork_vm_pipes_can_coexist_with_parent_descriptors() {
    if crate::shared_memory_mappings::guest_memory_layout::FORK_VM_COUNT == 0 { return; }
    let mut events = EventDescriptors::new();
    let pairs = if crate::shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() { 4 } else { 32 };
    for _ in 0..pairs { events.pipe(0).unwrap(); }
    for process in [1, 2] {
        events.select_process(process).unwrap();
        let [reader, writer] = events.pipe(CLOEXEC).unwrap();
        assert!(reader >= BASE as i32 + 2 * pairs && writer > reader);
        assert!(u64::try_from(writer).unwrap() < crate::open_files::HIGH_FILE_FDS.start);
    }
}

#[test]
fn replacing_an_event_entry_installs_flags_only_on_the_duplicate() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    assert_eq!(events.duplicate_at(writer, 8, true), 8);
    assert_eq!(events.duplicate_at(reader, 7, false), -9);
    assert_eq!(events.duplicate_at(u64::MAX, 8, false), -9);
    assert_eq!(events.fcntl(8, 1, 0), 1);
    assert_eq!(events.fcntl(writer, 1, 0), 0);
    events.close_on_exec(0).unwrap();
    assert_eq!(events.fcntl(8, 1, 0), -9);
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.read(reader, &mut [0]), 1);
}

#[test]
fn sequenced_pairs_preserve_records_and_backpressure() {
    let mut events = EventDescriptors::new();
    assert_eq!(events.socket_pair(2), Err(-94));
    let [a,b] = events.socket_pair(5 | NONBLOCK | CLOEXEC).unwrap().map(|fd| fd as u64);
    let mut buf = [0; 2];
    assert_eq!(events.write(a, &[0; LOCAL_BYTES + 1]), -90);
    let mut full = [0; LOCAL_BYTES];
    assert_eq!(events.write(a, &[7; LOCAL_BYTES]), LOCAL_BYTES as i64);
    assert_eq!(events.read(b, &mut full), LOCAL_BYTES as i64);
    assert_eq!(full, [7; LOCAL_BYTES]);
    assert_eq!(events.write(a, b"abc"), 3);
    assert_eq!(events.write(a, b"next"), -11);
    assert_eq!(events.readiness(a), Some(0));
    assert_eq!(events.peek(b, &mut buf), 2);
    assert_eq!(events.read(b, &mut buf), 2);
    assert_eq!(&buf, b"ab");
    assert_eq!(events.read(b, &mut buf), -11);
    assert_eq!(events.readiness(a), Some(4));
    assert_eq!(events.write(a, &[]), 0);
    assert_eq!(events.readiness(b), Some(5));
    assert_eq!(events.read(b, &mut buf), 0);
    assert_eq!(events.readiness(b), Some(4));
    assert_eq!(events.write(b, b"ok"), 2);
    assert_eq!(events.close(b), 0);
    assert_eq!(events.read(a, &mut buf), 2);
    assert_eq!(&buf, b"ok");
    assert_eq!(events.read(a, &mut buf), 0);
}

#[test]
fn sequenced_pair_shares_credentials_and_queue_across_fork_and_exec() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(5 | CLOEXEC).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.duplicate_at(rx, 3, false), 3);
    assert_eq!(events.set_passcred(3, true), 0);
    events.close_on_exec(1).unwrap();
    assert_eq!(events.packet_options(rx), None);
    events.select_process(0).unwrap();
    assert_eq!(events.write_from(tx, b"hello", 17), 5);
    assert_eq!(events.packet_options(rx), Some((true, Some(17))));
    assert_eq!(events.close(rx), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.packet_options(3), Some((true, Some(17))));
    let mut bytes = [0; 5];
    assert_eq!(events.read(3, &mut bytes), 5);
    assert_eq!(&bytes, b"hello");
    assert_eq!(events.packet_options(3), Some((true, None)));
    assert_eq!(events.close(3), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.read(tx, &mut bytes), 0);
}

#[test]
fn queued_socket_survives_sender_close_until_receiver_exec() {
    let mut e = EventDescriptors::new();
    let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
    let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(&pages);
    let packages = pool.table(0).unwrap();
    let mut files = crate::open_files::OpenFiles::new();
    let [tx, rx] = e.socket_pair(5).unwrap().map(|fd| fd as u64);
    e.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    let [a, b] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(rx as u32).to_le_bytes()), -95);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(a as u32).to_le_bytes()), 1);
    assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(b as u32).to_le_bytes()), -11);
    assert_eq!(e.close(a), 0);
    e.select_process(1).unwrap();
    let mut received = [-1];
    assert_eq!(e.take_rights(&mut files, packages, rx, true, &mut received), (1, false));
    let got = received[0];
    assert!(got >= 0);
    assert_eq!(e.read(rx, &mut [0]), 1);
    assert_eq!(e.write(got as u64, b"y"), 1);
    e.close_on_exec(1).unwrap();
    e.select_process(0).unwrap();
    assert_eq!(e.read(b, &mut [0]), 1);
    assert_eq!(e.read(b, &mut [0]), 0);
}

#[test]
fn undelivered_rights_release_the_socket() {
    for discard in 0..3 {
        let mut e = EventDescriptors::new();
        let pages = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::test_pages();
        let pool = crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool::replies(&pages);
        let packages = pool.table(0).unwrap();
        let mut files = crate::open_files::OpenFiles::new();
        let [tx, rx] = e.socket_pair(5).unwrap().map(|fd| fd as u64);
        let [a, b] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
        assert_eq!(e.send_rights(&mut files, packages, tx, b"x", 12, &(a as u32).to_le_bytes()), 1);
        assert_eq!(e.close(a), 0);
        match discard {
            0 => assert_eq!(e.read(rx, &mut [0]), 1),
            1 => assert_eq!(e.close(rx), 0),
            _ => assert_eq!(e.take_rights(&mut files, packages, rx, false, &mut []), (0, true)),
        }
        e.discard_rights(&mut files, packages);
        assert_eq!(e.read(b, &mut [0]), 0);
    }
}

#[test]
fn pipe_storage_budget_is_reusable_and_independent_of_socket_entries() {
    let mut events = EventDescriptors::new();
    let mut pipes = Vec::new();
    for i in 0..PIPE_BUFFERS {
        events.select_process(i / (N / 2)).unwrap();
        let pair = events.pipe(0).unwrap();
        assert_eq!(events.write(pair[1] as u64, &[i as u8]), 1);
        pipes.push((events.process, pair));
    }
    assert_eq!(events.pipe(0), Err(-23));
    if 2 * PIPE_BUFFERS < N { assert!(events.socket_pair(1).is_ok()); }
    for (i, (process, [reader, _])) in pipes.iter().copied().enumerate() {
        events.select_process(process).unwrap();
        let mut byte = [0];
        assert_eq!(events.read(reader as u64, &mut byte), 1);
        assert_eq!(byte, [i as u8]);
    }
    let (process, last) = pipes.pop().unwrap();
    events.select_process(process).unwrap();
    for fd in last { assert_eq!(events.close(fd as u64), 0); }
    assert!(events.pipe(0).is_ok());
}

#[test]
fn stream_buffers_follow_the_last_alias_and_reuse_starts_empty() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"x"), 1);
    assert_eq!(events.duplicate_at(b, 8, false), 8);
    // Fill the remaining buffers without depending on the per-process fd limit.
    for buffer in 2..STREAM_BUFFERS {
        let occupied = EventDescriptors::stream(buffer, None, None, MessageDelivery::Stream);
        assert_eq!(events.streams[buffer].writer().write(b"x"), Ok(1));
        events.allocate(occupied, 0).unwrap();
    }
    events.close(a);
    events.close(b);
    assert_eq!(events.socket_pair(1), Err(-105));
    assert_eq!(events.peek(8, &mut [0]), 1);
    events.close(8);
    let [_, fresh] = events.socket_pair(1).unwrap();
    assert_eq!(events.read(fresh as u64, &mut [0]), -11);
}

#[test]
fn shutdown_reclaims_only_drained_directions_without_closing_handles() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"x"), 1);
    assert_eq!(events.local_shutdown(a, 2), 0);
    assert_ne!(events.stream_buffers().ok(), Some([0, 1]));
    let mut byte = [0];
    assert_eq!(events.read(b, &mut byte), 1);
    assert_eq!(byte, [b'x']);
    assert_eq!(events.stream_buffers(), Ok([0, 1]));
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(tx, b"y"), 1);
    assert_eq!(events.read(b, &mut byte), 0);
    assert_eq!(events.write(a, b"z"), -32);
    assert_eq!(events.close(a), 0);
    assert_eq!(events.close(b), 0);
    assert_eq!(events.read(rx, &mut byte), 1);
    assert_eq!(byte, [b'y']);
}

#[test]
fn drained_disconnected_stream_releases_storage_before_close() {
    let mut events = EventDescriptors::new();
    let [a, b] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(a, b"xy"), 2);
    assert_eq!(events.close(a), 0);
    let mut byte = [0];
    assert_eq!(events.read(b, &mut byte), 1);
    assert_eq!(byte, [b'x']);
    assert_ne!(events.stream_buffers().ok(), Some([0, 1]));
    assert_eq!(events.read(b, &mut byte), 1);
    assert_eq!(byte, [b'y']);
    assert_eq!(events.stream_buffers(), Ok([0, 1]));
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(tx, b"z"), 1);
    assert_eq!(events.peek(b, &mut byte), 0);
    assert_eq!(events.read(b, &mut byte), 0);
    assert_eq!(events.write(b, b"!"), -32);
    assert_eq!(events.read(rx, &mut byte), 1);
    assert_eq!(byte, [b'z']);
}

#[test]
fn replacing_an_inherited_listener_keeps_the_parent_listening() {
    if !PRIVATE_INET { return; }
    let mut events = EventDescriptors::new();
    assert_eq!(events.loopback_socket(3, 0, 80, LoopbackOperation::Bind(0)), 0);
    assert_eq!(events.local_listen(3, 1), 0);
    let port = events.private_port(3).unwrap();
    let [parent, fork_vm] = events.socket_pair(1 | CLOEXEC).unwrap().map(|fd| fd as u64);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    events.select_process(1).unwrap();
    assert_eq!(events.duplicate_at(fork_vm, 3, false), 3);
    events.close_on_exec(1).unwrap();
    assert_eq!(events.write(3, b"x"), 1);
    events.select_process(0).unwrap();
    assert!(events.local_listening(3));
    assert_eq!(events.private_port(3), Some(port));
    let mut byte = [0];
    assert_eq!(events.read(parent, &mut byte), 1);
    assert_eq!(byte, *b"x");
}

#[test]
fn listener_queues_clients_in_order_and_releases_the_rest() {
    if STREAM_BUFFERS < 4 { return; }
    let mut e = EventDescriptors::new();
    let path = b"/tmp/queue";
    let server = e.unix_socket(0) as u64;
    assert_eq!(e.unix_bind(server, path, 0o600), 0);
    assert_eq!(e.local_listen(server, 2), 0);
    let [a,b,c] = [(); 3].map(|_| e.unix_socket(0) as u64);
    assert_eq!(e.unix_connect(a, path), 0);
    assert_eq!(e.write(a, b"a"), 1);
    assert_eq!(e.unix_connect(b, path), 0);
    assert_eq!(e.unix_connect(c, path), -11);
    let first = e.local_accept(server, 0) as u64;
    let mut byte = [0];
    assert_eq!(e.read(first, &mut byte), 1);
    assert_eq!(byte, *b"a");
    assert_eq!(e.close(first), 0);
    assert_eq!(e.close(a), 0);
    assert_eq!(e.unix_connect(c, path), 0);
    assert_eq!(e.close(server), 0);
    for fd in [b,c] {
        assert_eq!(e.read(fd, &mut byte), 0);
        assert_eq!(e.close(fd), 0);
    }
    assert!(e.objects.iter().all(Option::is_none));
}

#[test]
fn accept_keeps_peer_address_after_a_short_lived_probe() {
    if !PRIVATE_INET { return; }
    let mut e = EventDescriptors::new();
    assert_eq!(e.loopback_socket(3, 0, 80, LoopbackOperation::Bind(0)), 0);
    assert_eq!(e.local_listen(3, 1), 0);
    let port = e.private_port(3).unwrap();
    assert_eq!(e.loopback_socket(4, 0, 80, LoopbackOperation::Connect(port)), 0);
    let mut expected = [0; 16];
    assert_eq!(e.local_address(4, false, &mut expected), Ok(16));
    assert_eq!(e.close(4), 0);
    let accepted = u64::try_from(e.local_accept(3, 0)).unwrap();
    let mut actual = [0; 16];
    assert_eq!(e.local_address(accepted, true, &mut actual), Ok(16));
    assert_eq!(actual, expected);
    assert_eq!(e.read(accepted, &mut [0]), 0);
}

#[test]
fn binding_an_existing_socket_needs_no_extra_descriptor() {
    if !PRIVATE_INET || OBJECTS <= N { return; }
    let mut events = EventDescriptors::new();
    for _ in 0..N { assert!(events.counter(0, 0) >= 0); }
    assert_eq!(events.counter(0, 0), -24);
    assert_eq!(events.loopback_socket(FD_LIMIT, CLOEXEC, 80, LoopbackOperation::Bind(0)), 0);
    assert!(events.private_port(FD_LIMIT).is_some());
    events.close_on_exec(0).unwrap();
    assert!(events.private_port(FD_LIMIT).is_none());
}

#[test]
fn small_epoll_batches_do_not_starve_later_ready_sockets() {
    let mut events = EventDescriptors::new();
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    for (fd, mask) in [(101, 1), (102, EDGE | 1), (103, 1)] {
        event[..4].copy_from_slice(&mask.to_ne_bytes());
        event[4] = fd;
        assert_eq!(events.ctl(ep, 1, u64::from(fd), &event, true), 0);
    }
    // All three remain readable. The edge is delivered only once.
    for expected in [101, 102, 103, 101, 103] {
        assert_eq!(events.wait(ep, &mut event, |_| 1), 1);
        assert_eq!(event[4], expected);
    }
}

#[test]
fn pipe_writer_reports_capacity_edges_and_reader_loss() {
    let mut events = EventDescriptors::new();
    let [read, write] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, write, &event, false), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.write(write, &[1; PIPE_BYTES]), PIPE_BYTES as i64);
    assert_eq!(events.readiness(write), Some(0));
    // No epoll_wait between filling the pipe and making room again.
    assert_eq!(events.read(read, &mut [0]), 1);
    assert_eq!(events.readiness(write), Some(4));
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.close(read), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    // The new EPOLLERR edge also reports the still-ready EPOLLOUT.
    assert_eq!(event[..4], (8u32 | 4).to_ne_bytes());
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.write(write, b"x"), -32);
}

#[test]
fn local_writer_regains_one_edge_when_peer_reads_between_waits() {
    for (kind, bytes) in [(1, LOCAL_BYTES), (5, 1), (5, 0)] {
        let mut events = EventDescriptors::new();
        let [tx, rx] = events.socket_pair(kind).unwrap().map(|fd| fd as u64);
        let ep = events.create(0) as u64;
        let mut event = [0; 12];
        event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
        assert_eq!(events.ctl(ep, 1, tx, &event, false), 0);
        assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(events.write(tx, &[1; LOCAL_BYTES][..bytes]), bytes as i64);
        assert_eq!(events.readiness(tx), Some(0));
        assert_eq!(events.read(rx, &mut [0]), bytes.min(1) as i64);
        assert_eq!(events.readiness(tx), Some(4));
        assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    }
}

#[test]
fn local_stream_peek_and_final_read_span_a_wrapped_byte_ring() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    let mut data = [0; LOCAL_BYTES];
    let split = LOCAL_BYTES / 2;
    assert_eq!(events.write(tx, &[1; LOCAL_BYTES]), LOCAL_BYTES as i64);
    assert_eq!(events.read(rx, &mut data[..split]), split as i64);
    assert_eq!(events.write(tx, &[2; LOCAL_BYTES]), split as i64);
    assert_eq!(events.close(tx), 0);
    assert_eq!(events.peek(rx, &mut data), LOCAL_BYTES as i64);
    assert!(data[..LOCAL_BYTES - split].iter().all(|&x| x == 1));
    assert!(data[LOCAL_BYTES - split..].iter().all(|&x| x == 2));
    let mut drained = [0; LOCAL_BYTES];
    assert_eq!(events.read(rx, &mut drained), LOCAL_BYTES as i64);
    assert_eq!(drained, data);
    assert_eq!(events.read(rx, &mut drained), 0);
}

#[test]
fn truncated_packet_drops_tail_and_empty_record_survives_disconnect() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(5).unwrap().map(|fd| fd as u64);
    assert_eq!(events.write(tx, &[7; LOCAL_BYTES]), LOCAL_BYTES as i64);
    assert_eq!(events.read(rx, &mut [0]), 1);
    assert_eq!(events.read(rx, &mut [0]), -11);
    assert_eq!(events.write_from(tx, &[], 77), 0);
    assert_eq!(events.close(tx), 0);
    assert_eq!(events.packet_options(rx), Some((false, Some(77))));
    assert_eq!(events.read(rx, &mut [0]), 0);
    assert_eq!(events.packet_options(rx), Some((false, None)));
    assert_eq!(events.stream_buffers(), Ok([0, 1]));
}

#[test]
fn new_stream_bytes_signal_an_edge_with_unread_data() {
    let mut events = EventDescriptors::new();
    let [tx, rx] = events.socket_pair(1).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 1).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, rx, &event, false), 0);
    assert_eq!(events.write(tx, b"abc"), 3);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.read(rx, &mut [0]), 1);
    assert_eq!(events.write(tx, b""), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.write(tx, b"d"), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    let mut data = [0; 3];
    assert_eq!(events.read(rx, &mut data), 3);
    assert_eq!(&data, b"bcd");
}

#[test]
fn each_connection_signals_one_edge_even_before_accept() {
    if STREAM_BUFFERS < 4 { return; }
    let mut e = EventDescriptors::new();
    let server = e.unix_socket(0) as u64;
    let path = b"/tmp/accept-edges";
    assert_eq!(e.unix_bind(server, path, 0o600), 0);
    assert_eq!(e.local_listen(server, 2), 0);
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 1).to_ne_bytes());
    assert_eq!(e.ctl(ep, 1, server, &event, false), 0);
    for _ in 0..2 {
        let client = e.unix_socket(0) as u64;
        assert_eq!(e.unix_connect(client, path), 0);
        assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    }
    let extra = e.unix_socket(0) as u64;
    assert_eq!(e.unix_connect(extra, path), -11);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
}

#[test]
fn write_shutdown_signals_readers_even_with_queued_bytes() {
    let mut e = EventDescriptors::new();
    let [tx, rx] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 1).to_ne_bytes());
    assert_eq!(e.ctl(ep, 1, rx, &event, false), 0);
    assert_eq!(e.write(tx, b"abc"), 3);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(e.local_shutdown(tx, 1), 0);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    let mut data = [0; 4];
    assert_eq!(e.read(rx, &mut data), 3);
    assert_eq!(&data[..3], b"abc");
    assert_eq!(e.read(rx, &mut data), 0);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(e.write(rx, b"x"), 1);
}

#[test]
fn stream_edge_reports_all_currently_ready_interests() {
    let mut e = EventDescriptors::new();
    let [tx, rx] = e.socket_pair(1).unwrap().map(|fd| fd as u64);
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    let (input, output, half_closed) = (1, 4, 0x2000);
    event[..4].copy_from_slice(&(EDGE | input | output | half_closed).to_ne_bytes());
    assert_eq!(e.ctl(ep, 1, rx, &event, false), 0);
    let mut expect = |e: &mut EventDescriptors<'_>, mask: u32| {
        assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
        assert_eq!(event[..4], mask.to_ne_bytes());
        assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
    };
    expect(&mut e, output);
    assert_eq!(e.write(tx, b"a"), 1);
    expect(&mut e, input | output);
    assert_eq!(e.local_shutdown(tx, 1), 0);
    expect(&mut e, input | output | half_closed);
    assert_eq!(e.read(rx, &mut [0]), 1);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
}

#[test]
fn epoll_capacity_follows_live_watches_instead_of_stream_count() {
    let mut events = EventDescriptors::new();
    let busy = events.create(0) as u64;
    let quiet = events.create(0) as u64;
    let mut event = [0; 12];
    event[0] = 1;
    assert_eq!(events.ctl(quiet, 1, 1000, &event, true), 0);
    let count = (crate::descriptor_layout::STREAM_COUNT + 3).max(32);
    for i in 0..count {
        assert_eq!(events.ctl(busy, 1, 1000 + i as u64, &event, true), 0);
    }
    let mut out = vec![0; 12 * count];
    assert_eq!(events.wait(busy, &mut out, |_| 1), count as i64);
    assert_eq!(events.wait(quiet, &mut out, |_| 1), 1);
    assert_eq!(events.close(busy), 0);
    let reused = events.create(0) as u64;
    assert_eq!(reused, busy);
    assert_eq!(events.wait(reused, &mut out, |_| 1), 0);
    assert_eq!(events.wait(quiet, &mut out, |_| 1), 1);
}

#[test]
fn epoll_pool_recovers_on_delete_and_final_close() {
    let mut events = EventDescriptors::new();
    let ep = events.create(0) as u64;
    let other = events.create(0) as u64;
    let mut event = [0; 12];
    event[0] = 1;
    for i in 0..WATCH_CAPACITY {
        assert_eq!(events.ctl(ep, 1, 1000 + i as u64, &event, true), 0);
    }
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(ep), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.ctl(other, 1, 999, &event, true), -28);
    assert_eq!(events.ctl(ep, 3, 1000, &event, true), 0);
    assert_eq!(events.ctl(ep, 2, 1000, &[], true), 0);
    assert_eq!(events.ctl(other, 1, 999, &event, true), 0);
    assert_eq!(events.close(ep), 0);
    assert_eq!(events.ctl(other, 1, 1000, &event, true), 0);
    assert_eq!(events.wait(other, &mut [0; 24], |_| 1), 2);
}

#[test]
fn last_two_descriptions_keep_their_identity_through_epoll_and_close() {
    let mut events = EventDescriptors::new();
    for i in 0..OBJECTS - 2 {
        assert_eq!(events.allocate(EventObject::Counter(0), 0).map(usize::from), Ok(i));
    }
    let ep = events.create(0) as u64;
    let fd = events.counter(1, 0) as u64;
    assert_eq!(events.index(ep), Some(OBJECTS - 2));
    assert_eq!(events.index(fd), Some(OBJECTS - 1));
    let mut event = [0; 12];
    event[0] = 1;
    assert_eq!(events.ctl(ep, 1, fd, &event, false), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.close(fd), 0);
    assert_eq!(events.counter(1, 0), fd as i64);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert!(events.objects[0].is_some());
}

#[test]
fn repeated_fork_exec_and_exit_release_unread_rights_and_event_objects() {
    use crate::shared_memory_mappings::guest_memory_layout::PackageDescriptorPool;
    let pages = PackageDescriptorPool::test_pages();
    let pool = PackageDescriptorPool::replies(&pages);
    let packages = pool.table(1).unwrap();
    let mut files = crate::open_files::OpenFiles::new();
    let mut events = EventDescriptors::new();
    let parent = events.counter(0, 0);
    assert!(parent >= 0);
    let mut watch = [0; 12];
    watch[0] = 1;

    // Reuse one process table for more lifetimes than there are descriptions.
    for round in 0..=OBJECTS {
        events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
        events.select_process(1).unwrap();
        let ep = events.create(CLOEXEC);
        assert!(ep >= 0);
        let [tx, rx] = events.socket_pair(5 | CLOEXEC).unwrap();
        assert_eq!(events.ctl(ep as u64, 1, rx as u64, &watch, false), 0);
        // The unread packet holds the last reference to its sender after close.
        assert_eq!(events.send_rights(&mut files, packages, tx as u64, b"x", 1, &tx.to_le_bytes()), 1);
        assert_eq!(events.close(tx as u64), 0);
        if round % 2 == 0 {
            events.close_on_exec(1).unwrap();
            assert!(events.entry(parent as u64).is_some());
        }
        events.close_all(1).unwrap();
        events.discard_rights(&mut files, packages);
        events.select_process(0).unwrap();
        assert_eq!(events.entry(parent as u64).unwrap().references, 1);
        assert_eq!(events.objects.iter().flatten().count(), 1);
    }
    assert_eq!(events.close(parent as u64), 0);
    assert!(events.objects.iter().all(Option::is_none));
}

#[test]
fn process_exit_returns_event_capacity_after_exhaustion() {
    let mut events = EventDescriptors::new();
    let per_process = (FD_LIMIT - BASE) as usize;
    let capacity = OBJECTS.min(per_process * PROCESS_TABLES);
    for index in 0..capacity {
        events.select_process(index / per_process).unwrap();
        assert!(events.counter(0, 0) >= 0);
    }
    // A full local table takes precedence over global exhaustion. Probe
    // from a table with room whenever the configuration permits it.
    let target = (capacity / per_process).min(PROCESS_TABLES - 1);
    events.select_process(target).unwrap();
    let full = capacity == per_process * PROCESS_TABLES;
    assert_eq!(events.create(0), if full { -24 } else { -23 });
    events.close_all(0).unwrap();
    if full {
        events.select_process(0).unwrap();
    }
    assert!(events.create(0) >= 0);
    for process in 0..PROCESS_TABLES {
        events.close_all(process).unwrap();
    }
    assert!(events.objects.iter().all(Option::is_none));
}

#[test]
fn edge_readers_observe_each_write_before_the_queue_drains() {
    let mut e = EventDescriptors::new();
    let ep = e.create(0) as u64;
    let counter = e.counter(0, NONBLOCK) as u64;
    let [reader, writer] = e.pipe(NONBLOCK).unwrap().map(|fd| fd as u64);
    for (rx, tx) in [(reader, writer), (counter, counter)] {
        let mut event = [0; 12];
        event[..4].copy_from_slice(&(EDGE | 1).to_le_bytes());
        assert_eq!(e.ctl(ep, 1, rx, &event, false), 0);
        for _ in 0..2 {
            assert_eq!(e.write(tx, &1u64.to_le_bytes()), 8);
            assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
            assert_eq!(e.wait(ep, &mut event, |_| 0), 0);
        }
    }
}

#[test]
fn saturated_counter_becomes_writable_after_read() {
    let mut e = EventDescriptors::new();
    let fd = e.counter(0, NONBLOCK) as u64;
    let ep = e.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_le_bytes());
    assert_eq!(e.ctl(ep, 1, fd, &event, false), 0);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(e.write(fd, &(u64::MAX - 1).to_le_bytes()), 8);
    assert_eq!(e.readiness(fd), Some(1));
    assert_eq!(e.read(fd, &mut [0; 8]), 8);
    assert_eq!(e.wait(ep, &mut event, |_| 0), 1);
}

#[test]
fn default_pool_covers_independent_process_tables() {
    use crate::shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK;
    let demand = (1 + MAX_FORK_VMS_PER_BANK) * N;
    let capacity = LAUNCH.event_objects.resolve(demand, u16::MAX as usize);
    assert_eq!(OBJECTS, capacity);
    let mut events = EventDescriptors::new();
    for process in 0..=MAX_FORK_VMS_PER_BANK {
        events.select_process(process).unwrap();
        for fd in BASE..FD_LIMIT {
            if process * N + (fd - BASE) as usize == capacity {
                assert_eq!(events.create(0), -23);
                return;
            }
            assert_eq!(events.create(0), fd as i64);
        }
    }
}

#[test]
fn partial_pipe_space_rearms_an_atomic_writer_after_a_read() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(NONBLOCK).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, writer, &event, false), 0);
    assert_eq!(events.write(writer, &[1; PIPE_BYTES - 1]), PIPE_BYTES as i64 - 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.write(writer, b"ab"), -11);
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert_eq!(events.close(reader), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.read(reader, &mut []), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.read(reader, &mut [0]), 1);
    events.select_process(0).unwrap();
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
    assert_eq!(events.write(writer, b"ab"), 2);
}

#[test]
fn draining_a_closed_pipe_cannot_signal_a_reused_writer_index() {
    let mut events = EventDescriptors::new();
    let [reader, writer] = events.pipe(0).unwrap().map(|fd| fd as u64);
    let ep = events.create(0) as u64;
    assert_eq!(events.write(writer, b"x"), 1);
    assert_eq!(events.close(writer), 0);
    assert_eq!(events.counter(0, 0), writer as i64);
    let mut event = [0; 12];
    event[..4].copy_from_slice(&(EDGE | 4).to_ne_bytes());
    assert_eq!(events.ctl(ep, 1, writer, &event, false), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 1);
    assert_eq!(events.read(reader, &mut [0]), 1);
    assert_eq!(events.read(reader, &mut [0]), 0);
    assert_eq!(events.wait(ep, &mut event, |_| 0), 0);
}

#[test]
fn epoll_waiters_follow_inherited_descriptions_not_reused_numbers() {
    let mut events = EventDescriptors::new();
    let ep = events.create(0) as u64;
    events.inherit(DescriptorFork::new(0, 1).unwrap()).unwrap();
    assert!(events.shares_description(ep, 1, ep));
    events.select_process(1).unwrap();
    assert_eq!(events.close(ep), 0);
    events.select_process(0).unwrap();
    assert_eq!(events.close(ep), 0);
    events.select_process(1).unwrap();
    assert_eq!(events.create(0), ep as i64);
    events.select_process(0).unwrap();
    assert!(!events.shares_description(ep, 1, ep));
}
