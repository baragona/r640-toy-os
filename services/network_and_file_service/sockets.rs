#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Sockets: Linux socket calls served by the network and file service, over TCP for external peers and memory streams
// for local ones. Also dispatches each process's file, pipe and epoll requests.
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
use toy_ipc::service_request_encoding;
mod process_descriptor_tables;
use crate::shared_memory_mappings::guest_memory_layout::stream_read_ahead;
use process_descriptor_tables::{DescriptorBacking, DescriptorTable, StandardDescriptor};
use super::{shared_memory_mappings::SharedMappings, tcp::TcpServer};
use crate::open_descriptions::{DescriptorFork, DescriptorEntry};
use crate::shared_memory_mappings::guest_memory_layout::local_stream::{StreamId, StreamProgress};
use crate::shared_memory_mappings::guest_memory_layout::{self, ReceiveResult, PROCESS_TABLES, SOCKET_ENDPOINTS, BASE_THREAD_CAPACITY};
use service_request_encoding::*;
use core::sync::atomic::Ordering::Relaxed;
mod readiness_calls;
mod connection_calls;
mod file_calls;
mod descriptor_calls;
mod stream_calls;
mod request_dispatch;
use crate::event_loop_descriptors::EventKind;

mod request_decoding;
use request_decoding::PathScratch;

// The decoded request borrows the received bytes or the resolved path for
// exactly one dispatch. Only the original wire message may be parked.
struct DescriptorRequest<'r> {
    nr: u64,
    fd: u64,
    b: u64,
    c: u64,
    process: usize,
    body: &'r [u8],
    times: &'r [u8],
    packages: guest_memory_layout::PackageTable<'r>,
    ancillary: u64,
    receive_cloexec: bool,
    receive_message: bool,
    timed_path: bool,
    can_continue: bool,
    too_long: bool,
    stream_writer: bool,
    stream: StreamTarget,
    descriptor: DescriptorTarget,
}

struct StreamTarget {
    listener_fd: u64,
    owns_listener: bool,
    index: usize,
    dial: usize,
    outbound: bool,
    extra: bool,
    state: LocalConnectionState,
}

// Preserve the original stdio identity even when an alias changes the fd.
#[derive(Clone, Copy, PartialEq)]
enum StandardTarget {
    Other,
    Closed,
    Open(DescriptorBacking),
}

struct DescriptorTarget {
    alias: Option<DescriptorEntry<u64>>,
    pipe: Option<u64>,
    pipe_inode: Option<u64>,
    event_fd: bool,
    redirected_pipe: bool,
    redirected_file: bool,
    file_fd: bool,
    is_local: bool,
    inetd_fd: bool,
    standard: StandardTarget,
    event_copy: Option<(u64,u64,bool)>,
}

#[derive(Default)]
struct ReplyEffects {
    copied: usize,
    frame: Option<usize>,
    local_close: bool,
}

enum CallOutcome {
    Complete(i64),
    Park,
    AwaitTcpConnect,
    Again,
    Unhandled,
}

impl CallOutcome {
    fn would_block(nonblocking: bool) -> Self {
        if nonblocking { Self::Again } else { Self::Park }
    }
}


// One listener and a bounded set of independent accepted streams. Descriptors and the bind policy
// belong to the service VM; the Linux binary receives only syscall results.
const fn port(value: Option<&str>, default: u16) -> u16 {
    match value {
        Some(text) if !text.is_empty() => match u16::from_str_radix(text, 10) {
            Ok(port) if port > 0 => port,
            _ => panic!("service port must be 1..65535"),
        },
        _ => default,
    }
}
pub(super) const LISTEN_PORT: u16 = port(LAUNCH.linux_listen_port, 8080);
fn listen_port() -> u16 {
    crate::ethernet_ipv4_udp::listen_port(LISTEN_PORT)
}

pub(super) const STREAM_PEER_PORT: u16 = port(LAUNCH.stream_peer_port, LISTEN_PORT);
use crate::file_storage::package::STDIN;
const HAS_INPUT: bool = !STDIN.is_empty();
// The single service vCPU appends to this diagnostic buffer. Keep it off
// its fixed stack, which also holds the live descriptor and inode tables.
#[cfg(linux_diagnostic)]
static STARTUP_STDERR: [core::sync::atomic::AtomicU8; 4096] =
    [const { core::sync::atomic::AtomicU8::new(0) }; 4096];
// A blocked write retains its bytes until the pipe or stream becomes writable.
// Each service owns one pool for its entire lifetime.
const _: () = assert!(crate::event_loop_descriptors::PIPE_BYTES >= LIMIT);
pub(crate) struct SocketBuffers {
    pending: [[core::sync::atomic::AtomicU8; LIMIT]; SOCKET_ENDPOINTS],
    pipes: crate::event_loop_descriptors::PipeBuffers,
}
const _: () = assert!(!guest_memory_layout::STACK_SOCKET_BUFFERS
    || size_of::<SocketBuffers>() <= guest_memory_layout::SOCKET_STACK_RESERVE);
impl SocketBuffers {
    pub(crate) const fn new() -> Self {
        Self { pending: [const { [const { core::sync::atomic::AtomicU8::new(0) }; LIMIT] }; SOCKET_ENDPOINTS], pipes: crate::event_loop_descriptors::PipeBuffers::new() }
    }
    fn save(&self, endpoint_index: usize, bytes: &[u8]) {
        for (cell, &byte) in self.pending[endpoint_index][..bytes.len()].iter().zip(bytes) { cell.store(byte, Relaxed); }
    }
    fn restore(&self, endpoint_index: usize, bytes: &mut [u8]) {
        for (cell, byte) in self.pending[endpoint_index][..bytes.len()].iter().zip(bytes) { *byte = cell.load(Relaxed); }
    }
}
// Keep call metadata only. Arguments may point into private workload data.
#[cfg(linux_diagnostic)]
static SOCKET_HISTORY: [[core::sync::atomic::AtomicU64; 32]; SOCKET_ENDPOINTS] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 32] }; SOCKET_ENDPOINTS];
// Only one operation can occupy an endpoint. Reuse its payload storage
// for the result once the operation has committed. Never execute it twice.
#[derive(Clone, Copy)]
enum PendingMessage {
    Call([u8; HEADER], usize),
    Reply([u8; 8], usize),
}

pub(crate) struct SocketService<'a> {
    stdin_position: usize,
    #[cfg(linux_diagnostic)]
    stdout_check: (usize, bool),
    #[cfg(linux_diagnostic)]
    history_cursor: [usize; SOCKET_ENDPOINTS],
    #[cfg(linux_diagnostic)]
    trace: [(u32, u32, i64); 12],
    #[cfg(linux_diagnostic)]
    console: [[u8; 256]; 2],
    #[cfg(linux_diagnostic)]
    console_len: [usize; 2],
    #[cfg(linux_diagnostic)]
    startup_stderr_len: usize,
    fifo_open: [Option<u64>; SOCKET_ENDPOINTS],
    #[cfg(linux_diagnostic)]
    last_file: [u8; 128],
    files: crate::open_files::OpenFiles,
    events: crate::event_loop_descriptors::EventDescriptors<'a>,
    descriptors: [DescriptorTable; PROCESS_TABLES],
    service_generation: u32,
    exited_generation: u32,
    manager_exec_exits: u32,
    subprocess_execs: u32,
    fork_generation: u32,
    fork_vm_generations: [u32; crate::shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK],
    subprocess_generation: u32,
    subprocess_parent: usize,
    stream_bridge: crate::stream_bridge::StreamBridge,
    has_stream_bridge: bool,
    local_mac: Option<[u8; 6]>,
    listener: ListenerState,
    listener_fd: u64,
    listener_nonblocking: bool,
    bound_address: [u8; 4],
    streams: [SocketStream; STREAM_COUNT],
    native_progress: [[Option<StreamProgress>; StreamId::COUNT]; 3],
    dial_completion_pending: bool,
    endpoint_index: usize,
    poll_progress: bool,
    waiting: [Option<PendingMessage>; SOCKET_ENDPOINTS],
    #[cfg(test)]
    pub retries: [usize; SOCKET_ENDPOINTS],
    notified: [bool; SOCKET_ENDPOINTS],
    buffers: &'a SocketBuffers,
    #[cfg(linux_diagnostic)]
    writer_holds_lock: bool,
    reply: [u8; 8 + LIMIT],
}
// Grant order matches the region control and endpoint page arrays.
#[derive(Clone, Copy, PartialEq)]
enum StreamGrant { First, Second, Listener }

use crate::descriptor_layout::{SEPARATE_LISTENER, INDEPENDENT_DIALS};
use crate::ethernet_ipv4_udp::{local_ipv4, LOOPBACK, REACHABILITY};
const INBOUND: StreamGrant = if SEPARATE_LISTENER { StreamGrant::Listener } else { StreamGrant::First };

pub(super) const UPSTREAM_STREAM_PORT: u16 = port(LAUNCH.upstream_port, STREAM_PEER_PORT);

impl StreamGrant {
    fn destination(self) -> Option<([u8; 4], u16)> {
        match self {
            Self::First => Some((REACHABILITY.connect?, STREAM_PEER_PORT)),
            Self::Second => Some((crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER?, UPSTREAM_STREAM_PORT)),
            Self::Listener => None,
        }
    }

    fn route(ip: [u8; 4], port: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|grant| grant.destination() == Some((ip, port)))
    }

    const ALL: [Self; 3] = [Self::First, Self::Second, Self::Listener];

    fn accepts(self) -> bool {
        self == INBOUND && REACHABILITY.listen.is_some()
    }

    fn connections(self) -> [StreamConnection; StreamId::COUNT] {
        StreamId::all().map(|stream_id| StreamConnection { grant: self, stream_id })
    }

    fn set_listening(self, listening: bool) {
        for link in self.connections() { link.stream().set_listening(listening); }
    }
}

#[derive(Clone, Copy, PartialEq)]
struct StreamConnection { grant: StreamGrant, stream_id: StreamId }

impl StreamConnection {
    fn stream(self) -> crate::shared_memory_mappings::guest_memory_layout::local_stream::LocalStream<'static> {
        use crate::shared_memory_mappings::{guest_memory_layout::local_stream::LocalStream, REGIONS, STREAMS};
        let grant = self.grant as usize;
        let [own, peer] = &STREAMS[grant];
        LocalStream::on(own, peer, self.stream_id).with_control(&REGIONS[grant])
    }

    fn address(self, outbound: bool, peer: bool) -> Option<[u8; SOCKADDR_BYTES]> {
        let (local, remote, port) = if outbound {
            let (ip, port) = self.grant.destination()?;
            (if ip == LOOPBACK { LOOPBACK } else { local_ipv4() }, ip, port)
        } else {
            let local = REACHABILITY.listen?;
            let remote = if local == LOOPBACK { LOOPBACK } else { crate::ethernet_ipv4_udp::STREAM_PEER? };
            (local, remote, listen_port())
        };
        let mut address = [0; SOCKADDR_BYTES];
        let port = match (outbound, peer) {
            (true, true) => port,
            (false, false) => listen_port(),
            _ => 49152 + self.stream_id.index() as u16,
        };
        address[..2].copy_from_slice(&2u16.to_ne_bytes());
        address[2..4].copy_from_slice(&port.to_be_bytes());
        let host = if peer { remote } else { local };
        address[4..8].copy_from_slice(&host);
        Some(address)
    }
}

// Copied on fork. Connection state stays shared, descriptor flags do not.
#[derive(Clone, Copy, Default)]
enum LocalConnectionState {
    #[default]
    Inactive,
    Connecting(StreamConnection),
    Connected(StreamConnection),
    Refused,
}

impl LocalConnectionState {
    fn release(&mut self) {
        if let Self::Connected(grant) = core::mem::take(self) {
            grant.stream().release();
        }
    }
}

struct SocketStream {
    // A socket opened before listen keeps its original number across connect.
    fd: u64,
    native: LocalConnectionState,
    incoming: stream_read_ahead::ReadAhead,
    outgoing: bool,
    client: Option<u64>,
    nonblocking: bool,
    tcp: TcpServer,
}
impl SocketStream {
    fn vacant(stream_index: usize) -> Self {
        Self { fd: STREAM_FDS[stream_index], native: LocalConnectionState::Inactive, incoming: stream_read_ahead::ReadAhead::new(), outgoing: false,
            client: None, nonblocking: false, tcp: TcpServer::new(listen_port()) }
    }

    // Close and deferred cleanup after exec, exit or dup2 must release
    // the same open description only after the final owner disappears.
    fn release(&mut self, out: &mut [u8], outbound: bool) -> Option<usize> {
        let tcp = matches!(self.native, LocalConnectionState::Inactive)
            && (self.client == self.tcp.connection_token() || outbound && self.tcp.connection_token().is_some());
        self.incoming.clear();
        self.native.release();
        self.outgoing = false;
        self.client = None;
        if tcp { self.tcp.stream_close(out) } else { None }
    }

    fn index(streams: &[Self], fd: u64) -> Option<usize> {
        streams.iter().position(|s| s.fd == fd && s.client.is_some())
    }

    fn readiness(&self) -> u32 { self.readiness_with_position().0 }

    fn readiness_with_position(&self) -> (u32, u32) {
        match self.native {
            LocalConnectionState::Connected(grant) => self.incoming.readiness_with_position(&grant.stream()),
            LocalConnectionState::Connecting(_) => (0, 0),
            LocalConnectionState::Refused => (8 | 16, 0),
            LocalConnectionState::Inactive => (self.tcp.readiness(), 0),
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum ListenerState {
    Closed,
    Created,
    Dialing,
    Bound,
    Listening,
}
impl ListenerState {
    fn close(&mut self) {
        if *self == Self::Listening && INBOUND.accepts() {
            INBOUND.set_listening(false);
        }
        *self = Self::Closed;
    }
}
const LISTENER: u64 = 3;
use crate::event_loop_descriptors::{FIRST_STREAM as CLIENT, LOW_STREAMS};
pub(crate) use crate::descriptor_layout::STREAM_COUNT;
// Leave one low descriptor each for the shell and console redirection.
// Larger configurations reserve the remaining numbers above the event range.
const HIGH_STREAMS: usize = STREAM_COUNT.saturating_sub(LOW_STREAMS);
const _: () = assert!(crate::event_loop_descriptors::PROVISIONAL_END + HIGH_STREAMS as u64 <= crate::event_loop_descriptors::SOCKET_END);
const _: () = assert!(CONSOLE_ALIAS_BASE < crate::open_files::FILE_FD);
// Keep fd 6 in the dedicated outbound slot.
const STREAM_FDS: [u64; STREAM_COUNT] = {
    let mut fds = [6; STREAM_COUNT];
    let mut i = 0;
    while i < DIAL_STREAM_INDEX {
        fds[i] = if i < LOW_STREAMS - 1 {
            CLIENT + i as u64 + (i >= 2) as u64
        } else {
            crate::event_loop_descriptors::PROVISIONAL_END + (i + 1 - LOW_STREAMS) as u64
        };
        i += 1;
    }
    fds
};
const DIAL_STREAM_INDEX: usize = STREAM_COUNT - 1;
// Linux integer socket options supported by this service.
const SOL_SOCKET: u64 = 1;
const IPPROTO_TCP: u64 = 6;
const SO_REUSEADDR: u64 = 2;
const SO_KEEPALIVE: u64 = 9;
const TCP_KEEPIDLE: u64 = 4;
const TCP_KEEPINTVL: u64 = 5;
const SO_TYPE: u64 = 3;
const SO_PASSCRED: u64 = 16;
use toy_abi::unprivileged_identity;

// SCM_CREDENTIALS carries Linux struct ucred. The sender PID comes from
// the service's record of the process that queued this packet.
fn sender_credentials(pid: u32) -> [u8; 12] {
    let mut data = [0; 12];
    for (field, value) in data.chunks_exact_mut(4).zip([pid, unprivileged_identity::USER_ID, unprivileged_identity::USER_ID]) {
        field.copy_from_slice(&value.to_le_bytes());
    }
    data
}
const SO_ERROR: u64 = 4;
const SO_ACCEPTCONN: u64 = 30;
const TCP_NODELAY: u64 = 1;
const DIAL_FD: u64 = STREAM_FDS[DIAL_STREAM_INDEX];
const STREAM_BRIDGE_FD: u64 = CLIENT + (STREAM_COUNT - HIGH_STREAMS) as u64;
pub(crate) const CONSOLE_ALIAS_BASE: u64 = STREAM_BRIDGE_FD + 1;
impl<'a> SocketService<'a> {
    #[cfg(linux_diagnostic)]
    fn retire_writer() {
        #[cfg(not(test))]
        assert_eq!(core::arch::x86_64::__cpuid_count(crate::shared_memory_mappings::guest_memory_layout::RETIRE_LEAF,
            crate::shared_memory_mappings::guest_memory_layout::WRITER_RETIRE_HANDLE).eax, 0);
    }
    pub(crate) fn new(buffers: &'a SocketBuffers) -> Self {
        Self {
            #[cfg(linux_diagnostic)]
            console: [[0; 256]; 2],
            stdin_position: 0,
            #[cfg(linux_diagnostic)]
            stdout_check: (0, true),
            #[cfg(linux_diagnostic)]
            history_cursor: [0; SOCKET_ENDPOINTS],
            #[cfg(linux_diagnostic)]
            trace: [(0, 0, 0); 12],
            #[cfg(linux_diagnostic)]
            console_len: [0; 2],
            #[cfg(linux_diagnostic)]
            startup_stderr_len: 0,
            fifo_open: [None; SOCKET_ENDPOINTS],
            #[cfg(linux_diagnostic)]
            last_file: [0; 128],
            files: crate::open_files::OpenFiles::with_packages(SharedMappings::packages()),
            events: crate::event_loop_descriptors::EventDescriptors::with_buffers(&buffers.pipes, SharedMappings::packages()),
            descriptors: [DescriptorTable::INITIAL; PROCESS_TABLES],
            service_generation: 0,
            exited_generation: 0,
            manager_exec_exits: 0,
            subprocess_execs: 0,
            fork_generation: 0,
            fork_vm_generations: [0; crate::shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK],
            subprocess_generation: 0,
            subprocess_parent: 0,
            stream_bridge: crate::stream_bridge::StreamBridge::new(),
            has_stream_bridge: false,
            local_mac: None,
            listener_fd: LISTENER,
            listener: if LAUNCH.auxiliary.has_stream_writer() {
                ListenerState::Listening
            } else {
                ListenerState::Closed
            },
            listener_nonblocking: false,
            bound_address: [0; 4],
            native_progress: [[None; StreamId::COUNT]; 3],
            dial_completion_pending: false,
            streams: core::array::from_fn(SocketStream::vacant),
            endpoint_index: 0,
            poll_progress: false,
            waiting: [None; SOCKET_ENDPOINTS],
            #[cfg(test)]
            retries: [0; SOCKET_ENDPOINTS],
            notified: [false; SOCKET_ENDPOINTS],
            buffers,
            #[cfg(linux_diagnostic)]
            writer_holds_lock: false,
            reply: [0; 8 + LIMIT],
        }
    }
    #[cfg(linux_diagnostic)]
    pub(crate) fn console(&self, request: &mut [u8]) -> bool {
        if HAS_INPUT && request.len() == 16 && request.starts_with(b"stdout-check") {
            request[..8].copy_from_slice(&(self.stdout_check.0 as u64).to_le_bytes());
            request[8..].copy_from_slice(&u64::from(self.stdout_check.1).to_le_bytes());
            return true;
        }
        if request.len() == 192 && request.starts_with(b"socket-counts") {
            for (record, &(calls, fd, result)) in request.chunks_exact_mut(16).zip(&self.trace) {
                record[..4].copy_from_slice(&calls.to_ne_bytes());
                record[4..8].copy_from_slice(&fd.to_ne_bytes());
                record[8..].copy_from_slice(&result.to_ne_bytes());
            }
            return true;
        }
        if request.len() == 128 && request.starts_with(b"last-file") {
            request.copy_from_slice(&self.last_file);
            return true;
        }
        if request.len() != 256 {
            return false;
        }
        if request.starts_with(b"socket-history") {
            let endpoint_index = usize::from(request[14]);
            let Some(history) = SOCKET_HISTORY.get(endpoint_index) else { return false; };
            let start = self.history_cursor[endpoint_index];
            for (i, dst) in request.chunks_exact_mut(8).enumerate() {
                dst.copy_from_slice(&history[(start + i) % history.len()].load(Relaxed).to_le_bytes());
            }
            return true;
        }
        if request.starts_with(b"endpoint-wait") {
            let endpoint_index = usize::from(request[13]);
            let Some(wait) = self.waiting.get(endpoint_index) else { return false; };
            let process = usize::from(SharedMappings::socket_endpoint(endpoint_index).socket_control().file_table.load(Relaxed));
            request.fill(0);
            request[32] = process as u8;
            request[33] = self.notified[endpoint_index] as u8;
            // Preserve the first four owner bytes at 34, 37, 38 and 39.
            // The remainder fits before the epoll data at offset 64.
            for (i, d) in self.descriptors.iter().enumerate() {
                let byte = if i < 8 { 34 } else { 36 + i / 8 };
                if d.listener.is_some() && byte < 64 { request[byte] |= 1 << (i % 8); }
            }
            request[35] = (self.listener == ListenerState::Listening) as u8;
            request[36] = self.streams[..DIAL_STREAM_INDEX].iter().filter(|s| s.client.is_none() && s.tcp.connection_token().is_some()).count() as u8;
            if let Some(PendingMessage::Call(header, _)) = wait {
                request[..HEADER].copy_from_slice(header);
                if word(header, 0) == Some(EPOLL_PWAIT) {
                    if let Some(ep) = word(header, 1) { self.events.describe_epoll(process, ep, &mut request[64..]); }
                }
            }
            return true;
        }
        if request.starts_with(b"startup-stderr") {
            let start = usize::from(request[14]) * request.len();
            let Some(chunk) = STARTUP_STDERR.get(start..start + request.len()) else { return false; };
            for (dst, byte) in request.iter_mut().zip(chunk) { *dst = byte.load(Relaxed); }
            return true;
        }
        let stream = match request.get(..6) {
            Some(b"stdout") => 0,
            Some(b"stderr") => 1,
            _ => return false,
        };
        request.copy_from_slice(&self.console[stream]);
        true
    }
    pub(crate) fn set_interface_mac(&mut self, mac: [u8; 6]) { self.local_mac = Some(mac); }
    pub(crate) fn receive(&mut self, frame: &[u8], mac: &[u8; 6], out: &mut [u8]) -> Option<usize> {
        self.local_mac = Some(*mac);
        if self.streams[DIAL_STREAM_INDEX].client.is_some() {
            if let Some(n) = self.streams[DIAL_STREAM_INDEX].tcp.receive(frame, mac, out) {
                self.notified.fill(true);
                return Some(n);
            }
        }
        if self.listener != ListenerState::Listening {
            return None;
        }
        let i = self.streams[..DIAL_STREAM_INDEX]
            .iter()
            .position(|s| s.tcp.matches_peer(frame))
            .or_else(|| {
                self.streams[..DIAL_STREAM_INDEX]
                    .iter()
                    .position(|s| s.client.is_none() && s.tcp.reusable())
            })?;
        let result = self.streams[i].tcp.receive(frame, mac, out);
        if LAUNCH.auxiliary.has_stream_writer() && i == 0 && self.streams[i].client.is_none() {
            self.streams[i].client = self.streams[i].tcp.connection_token();
        }
        self.notified.fill(true);
        result
    }
    fn stream_number_free(&self, index: usize) -> bool {
        let fd = STREAM_FDS[index];
        self.files.status_flags(fd).is_none() && self.events.kind(fd) == crate::event_loop_descriptors::EventKind::Other
    }
    // Only accept and readiness queries need the listener backlog. Prefer
    // an established TCP stream before sampling any inter-VM cursors.
    fn pending_accept(&self) -> Option<(usize, Option<StreamConnection>)> {
        if self.listener != ListenerState::Listening { return None; }
        let find_stream = |tcp: bool| self.streams[..DIAL_STREAM_INDEX].iter().enumerate()
            .position(|(i, s)| s.client.is_none()
                && (if tcp { s.tcp.connection_token().is_some() } else { s.tcp.reusable() })
                && self.stream_number_free(i));
        if let Some(i) = find_stream(true) { return Some((i, None)); }
        REACHABILITY.listen?;
        let link = INBOUND.connections().into_iter().find(|link| link.stream().accept_pending())?;
        Some((find_stream(false)?, Some(link)))
    }
    fn dial_candidates(&self) -> impl Iterator<Item = usize> + '_ {
        // Reserve an accept slot while listening. A provisional socket
        // becoming an outbound stream needs no such reservation.
        let first = usize::from(self.listener == ListenerState::Listening);
        (first..DIAL_STREAM_INDEX).rev().filter(|&i| self.streams[i].client.is_none()
            && self.streams[i].tcp.reusable())
    }
    fn spare_dial(&self) -> Option<usize> {
        self.dial_candidates().find(|&i| self.stream_number_free(i))
    }

    // A loopback bind transfers its number to the event table. Once all
    // preferred numbers are occupied, reuse a free stream with a provisional
    // number instead. Keep the dedicated dial and accept streams reserved.
    fn outbound_socket(&self) -> Option<(usize, u64)> {
        if self.listener == ListenerState::Listening
            && self.streams[DIAL_STREAM_INDEX].client.is_none()
            && self.stream_number_free(DIAL_STREAM_INDEX)
        {
            return Some((DIAL_STREAM_INDEX, DIAL_FD));
        }
        if !crate::event_loop_descriptors::PRIVATE_INET && REACHABILITY.connect.is_none()
            && crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER.is_none() { return None; }
        if let Some(i) = self.spare_dial() { return Some((i, STREAM_FDS[i])); }
        if !crate::event_loop_descriptors::PRIVATE_INET { return None; }
        let i = self.dial_candidates().next()?;
        let number = self.events.free_socket_number(|fd| {
            fd == self.listener_fd || SocketStream::index(&self.streams, fd).is_some()
                || self.files.status_flags(fd).is_some()
        })?;
        Some((i, number))
    }

    fn loopback_socket(&mut self, process: usize, fd: u64, operation: crate::event_loop_descriptors::LoopbackOperation) -> i64 {
        // Only retire the provisional network slot once the local endpoint
        // has been installed. A failed connect leaves the descriptor open.
        let listener = fd == self.listener_fd;
        let dial = if listener { DIAL_STREAM_INDEX } else {
            let Some(i) = self.streams.iter().position(|s| s.fd == fd && s.client == Some(0)) else { return -9; };
            i
        };
        let owned = |d: &DescriptorTable| if listener { d.listener } else { d.streams[dial] };
        let Some(cloexec) = owned(&self.descriptors[process]) else { return -9; };
        if self.descriptors.iter().filter(|d| owned(d).is_some()).count() > 1 { return -16; }
        let nonblock = if listener { self.listener_nonblocking } else { self.streams[dial].nonblocking };
        let flags = u64::from(cloexec) * SOCK_CLOEXEC | u64::from(nonblock) * SOCK_NONBLOCK;
        let rc = self.events.loopback_socket(fd, flags, listen_port(), operation);
        if rc == 0 {
            if listener {
                self.release_listener(process);
            } else {
                self.descriptors[process].streams[dial] = None;
                self.streams[dial].client = None;
                self.streams[dial].outgoing = false;
            }
            self.notified.fill(true);
        }
        rc
    }
    fn deadline_reached(&self, deadline: u64) -> bool {
        SharedMappings::socket_endpoint(self.endpoint_index)
            .socket_control()
            .monotonic_ms
            .load(Relaxed)
            >= deadline
    }
    fn complete(&mut self, result: i64, copied: usize) {
        let status = result.to_le_bytes();
        self.reply[..8].copy_from_slice(&status);
        let len = 8 + copied;
        if !SharedMappings::socket_reply(self.endpoint_index, &self.reply[..len]) {
            self.buffers.save(self.endpoint_index, &self.reply[8..len]);
            self.waiting[self.endpoint_index] = Some(PendingMessage::Reply(status, len));
        }
    }
    fn reject<T>(&mut self, errno: i64) -> Option<T> {
        self.complete(-errno, 0);
        None
    }
    fn park_request(&mut self, call: &[u8]) -> Option<usize> {
        // Preserve the exact request length. A native connect retries its
        // address, while a TCP connect waits for completion with no body.
        self.buffers.save(self.endpoint_index, &call[HEADER..]);
        self.waiting[self.endpoint_index] = Some(PendingMessage::Call(call[..HEADER].try_into().ok()?, call.len()));
        self.notified[self.endpoint_index] = false;
        None
    }
    // Only a quiescent prefork service can start a new generation. Drop the
    // exited processes' handles while retaining this service's filesystem.
    fn reset_service(&mut self, generation: u32) -> Option<()> {
        for process in 0..PROCESS_TABLES {
            self.events.close_all(process)?;
            self.files.reset_process(process)?;
        }
        self.descriptors.fill(DescriptorTable::INITIAL);
        self.events.close_loopback_listener();
        self.listener = ListenerState::Closed;
        self.listener_nonblocking = false;
        for (stream_index, stream) in self.streams.iter_mut().enumerate() { *stream = SocketStream::vacant(stream_index); }
        self.waiting.fill(None);
        self.notified.fill(true);
        self.fork_generation = 0;
        self.fork_vm_generations.fill(0);
        self.subprocess_generation = 0;
        self.service_generation = generation;
        Some(())
    }

    fn close_on_exec(&mut self, process: usize) -> Option<()> {
        let packages = SharedMappings::packages().table(process)?;
        self.events.close_on_exec(process)?;
        self.files.select_process(process)?;
        self.events.select_process(process)?;
        self.files.close_on_exec();
        self.descriptors[process].close_on_exec(packages, &mut self.files, &mut self.events);
        if self.descriptors[process].listener == Some(true) {
            self.release_listener(process);
        }
        Some(())
    }

    fn inherit_process_descriptors(&mut self, parent: usize, child_table: usize) -> Option<()> {
        let fork = DescriptorFork::new(parent, child_table)?;
        self.events.process_exited(child_table);
        self.release_listener(child_table);
        self.files.inherit(fork);
        self.events.inherit(fork)?;
        fork.copy(&mut self.descriptors);
        self.descriptors[child_table].parent_pid = self.process_id(parent);
        Some(())
    }

    fn release_listener(&mut self, process: usize) {
        if self.descriptors[process].listener.take().is_some()
            && self.descriptors.iter().all(|d| d.listener.is_none()) {
            self.events.close_loopback_listener();
            self.listener.close();
        }
    }

    // The monitor installs inherited package handles before publishing a fork.
    // Only close that shared table on exit, never during replacement.
    fn release_descriptors(&mut self, process: usize) -> Option<()> {
        self.events.process_exited(process);
        self.files.reset_process(process)?;
        self.events.close_all(process)?;
        self.release_listener(process);
        self.descriptors[process] = DescriptorTable::INITIAL;
        SharedMappings::packages().table(process)?.close_all();
        Some(())
    }

    fn process_id(&self, table: usize) -> u32 {
        let generation = match table {
            0 => self.service_generation.max(1),
            crate::shared_memory_mappings::guest_memory_layout::SUBPROCESS_TABLE => self.subprocess_generation,
            _ if table == BASE_THREAD_CAPACITY - 1 => self.fork_generation,
            _ => self.fork_vm_generations.iter().enumerate().find_map(|(index, &value)|
                (crate::shared_memory_mappings::guest_memory_layout::fork_vm_table(index) == table).then_some(value)).unwrap_or(0),
        };
        generation & !crate::shared_memory_mappings::guest_memory_layout::EXEC_GENERATION
    }
    fn proc_table(&self, caller: usize, name: &[u8]) -> Option<usize> {
        if name == b"self" { return Some(caller); }
        let pid = positive_decimal(name)?;
        (0..PROCESS_TABLES).find(|&table| self.process_id(table) == pid)
    }

    fn exec_fork_vm(generations: &[u32], table: usize) -> Option<usize> {
        use crate::shared_memory_mappings::guest_memory_layout::{fork_vm_table, EXEC_GENERATION};
        generations.iter().enumerate().position(|(fork_vm, &generation)|
            fork_vm_table(fork_vm) == table && generation & EXEC_GENERATION != 0)
    }

    fn sync_fork_vm_descriptors(&mut self) -> Option<()> {
        for fork_vm in 0..self.fork_vm_generations.len() {
            use crate::shared_memory_mappings::guest_memory_layout::{fork_vm_endpoint_index, fork_vm_table, EXEC_GENERATION};
            let current = SharedMappings::socket_endpoint(fork_vm_endpoint_index(fork_vm)).socket_control().fork_generation.load(core::sync::atomic::Ordering::Acquire);
            let previous = self.fork_vm_generations[fork_vm];
            if current == previous { continue; }
            let table = fork_vm_table(fork_vm);
            if (current ^ previous) & !EXEC_GENERATION != 0 {
                if current == 0 {
                    self.release_descriptors(table)?;
                } else {
                    let parent = usize::from(SharedMappings::socket_endpoint(fork_vm_endpoint_index(fork_vm)).socket_control().fork_parent_table.load(Relaxed));
                    self.inherit_process_descriptors(parent, table)?;
                }
            }
            if current & EXEC_GENERATION != 0 { self.close_on_exec(table)?; }
            self.fork_vm_generations[fork_vm] = current;
            if current != 0 {
                let reply = SharedMappings::socket_endpoint(fork_vm_endpoint_index(fork_vm)).own;
                reply.publish_exec_cwd(self.files.process_directory(table)?);
                reply.inherited_pid.store(
                    current & !EXEC_GENERATION, core::sync::atomic::Ordering::Release);
            }
            self.notified.fill(true);
        }
        Some(())
    }

    fn sync_subprocess_descriptors(&mut self, fork_vm: usize) -> Option<()> {
        let child_table = crate::shared_memory_mappings::guest_memory_layout::SUBPROCESS_TABLE;
        let main_generation = SharedMappings::socket_endpoint(0).socket_control().vfork_generation.load(core::sync::atomic::Ordering::Acquire);
        let (parent, current) = if fork_vm == 0 || main_generation != 0 { (0, main_generation) } else {
            (fork_vm, SharedMappings::socket_endpoint(fork_vm).socket_control().vfork_generation.load(core::sync::atomic::Ordering::Acquire))
        };
        let parent_changed = self.subprocess_parent != parent;
        self.subprocess_parent = parent;
        if parent_changed || (current ^ self.subprocess_generation) & !crate::shared_memory_mappings::guest_memory_layout::EXEC_GENERATION != 0 {
            if current == 0 {
                self.release_descriptors(child_table)?;
            } else {
                self.inherit_process_descriptors(parent, child_table)?;
            }
        }
        if (parent_changed || current != self.subprocess_generation) && current & crate::shared_memory_mappings::guest_memory_layout::EXEC_GENERATION != 0 {
            self.close_on_exec(child_table)?;
        }
        if parent_changed || current != self.subprocess_generation {
            // Closing inherited pipe ends can finish a poll with no further syscall from the child.
            self.notified.fill(true);
            self.subprocess_generation = current;
        }
        Some(())
    }

    fn sync_process_descriptors(&mut self) -> Option<()> {
        if crate::shared_memory_mappings::guest_memory_layout::LAUNCH.container {
            let generation = SharedMappings::socket_endpoint(0).socket_control().fork_generation.load(core::sync::atomic::Ordering::Acquire);
            if !crate::shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_fork_group() && generation != self.fork_generation {
                self.close_on_exec(0)?;
                self.fork_generation = generation;
            }
            let table = crate::shared_memory_mappings::guest_memory_layout::exec_thread_endpoint_index(0);
            let exits = SharedMappings::socket_endpoint(table).socket_control().exited_generation.load(core::sync::atomic::Ordering::Acquire);
            if exits != self.manager_exec_exits {
                self.release_descriptors(table)?;
                self.notified.fill(true);
                self.manager_exec_exits = exits;
            }
        }
        if !crate::shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_fork_group() {
            if crate::shared_memory_mappings::guest_memory_layout::LAUNCH.container {
                self.sync_subprocess_descriptors(0)?;
                // After the first vfork/exec, the child can exec again without
                // changing PID. Never copy the parent table on a replacement.
                let replacements = SharedMappings::socket_endpoint(crate::shared_memory_mappings::guest_memory_layout::exec_thread_endpoint_index(0))
                    .socket_control().fork_generation.load(core::sync::atomic::Ordering::Acquire);
                if self.subprocess_execs != replacements {
                    if self.subprocess_generation & crate::shared_memory_mappings::guest_memory_layout::EXEC_GENERATION != 0 {
                        self.close_on_exec(crate::shared_memory_mappings::guest_memory_layout::SUBPROCESS_TABLE)?;
                        self.notified.fill(true);
                    }
                    self.subprocess_execs = replacements;
                }
                self.sync_fork_vm_descriptors()?;
            }
            return Some(());
        }
        let exited = SharedMappings::socket_endpoint(0).socket_control().exited_generation.load(core::sync::atomic::Ordering::Acquire);
        let generation = SharedMappings::socket_endpoint(0).socket_control().service_generation.load(core::sync::atomic::Ordering::Acquire);
        if generation != self.service_generation { self.reset_service(generation)?; }
        let generation = SharedMappings::socket_endpoint(0).socket_control().fork_generation.load(core::sync::atomic::Ordering::Acquire);
        if generation == 0 && self.fork_generation != 0 {
            let fork_vm = BASE_THREAD_CAPACITY - 1;
            self.release_descriptors(fork_vm)?;
            self.notified.fill(true);
        } else if (generation ^ self.fork_generation) & !crate::shared_memory_mappings::guest_memory_layout::EXEC_GENERATION != 0 {
            let fork_vm = BASE_THREAD_CAPACITY - 1;
            self.inherit_process_descriptors(0, fork_vm)?;
        }
        if generation != self.fork_generation && generation & crate::shared_memory_mappings::guest_memory_layout::EXEC_GENERATION != 0 {
            self.close_on_exec(BASE_THREAD_CAPACITY - 1)?;
        }
        self.fork_generation = generation;
        let fork_vm = BASE_THREAD_CAPACITY - 1;
        self.sync_subprocess_descriptors(fork_vm)?;
        self.sync_fork_vm_descriptors()?;
        // A daemonizing parent may exit immediately after publishing its child.
        // Install every inherited table above before releasing the parent's handles.
        if exited == self.service_generation.max(1) && exited != self.exited_generation {
            self.release_descriptors(0)?;
            self.descriptors[0].stdio.fill(None);
            self.exited_generation = exited;
            self.notified.fill(true);
        }
        Some(())
    }

    // Only the private memory-stream loop may sleep without a timer. A
    // retained request, TCP retry or peer handshake needs another sweep.
    pub(crate) fn can_wait_for_request(&self) -> bool {
        !self.has_stream_bridge
            && !self.dial_completion_pending
            && self.waiting.iter().all(Option::is_none)
            && self.streams.iter().all(|s| s.client.is_none() && s.tcp.is_idle()
                && !matches!(s.native, LocalConnectionState::Connecting(_) | LocalConnectionState::Connected(_)))
            && StreamGrant::ALL.into_iter()
                .filter(|g| g.accepts() || g.destination().is_some())
                .flat_map(StreamGrant::connections)
                .all(|link| !link.stream().needs_peer_progress())
    }

    // A completed RPC need not emit a packet. Keep its activity visible to
    // the outer poll loop even when the packet result is None.
    pub(crate) fn take_progress(&mut self) -> bool {
        core::mem::take(&mut self.poll_progress)
    }

    pub(crate) fn poll(&mut self, out: &mut [u8]) -> Option<usize> {
        // Private streams need no TCP timer. Sample the endpoint clocks at
        // most once per poll, only for TCP dials, writes and retries.
        let mut timestamp = None;
        let mut now = || *timestamp.get_or_insert_with(|| {
            (0..SOCKET_ENDPOINTS)
                .map(|i| SharedMappings::socket_endpoint(i).socket_control().monotonic_ms.load(Relaxed))
                .max()
                .unwrap_or(0)
        });
        // Each endpoint gets at most one turn per network sweep. A slow
        // reader retains its reply, and a packet ends the batch immediately.
        let mut remaining = SOCKET_ENDPOINTS;
        let mut frame = self.poll_socket(out, &mut now);
        let pool = SharedMappings::packages();
        while frame.is_none() && remaining != 0 {
            frame = self.poll_calls(out, &mut remaining, &mut now);
            self.events.discard_rights(&mut self.files, pool.table(0)?);
        }
        let mut n = frame?;
        self.poll_progress = true;
        if n < 34 || out[12..14] != [8, 0] || out[30..34] != crate::ethernet_ipv4_udp::local_ipv4() { return Some(n); }
        // Deliver local TCP through the same receive path, without touching the NIC.
        let mac: [u8; 6] = out[..6].try_into().ok()?;
        let physical_mac = self.local_mac;
        let mut packet = [0; crate::shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
        while n != 0 {
            packet.get_mut(..n)?.copy_from_slice(&out[..n]);
            n = self.receive(&packet[..n], &mac, out).unwrap_or(0);
        }
        self.local_mac = physical_mac;
        None
    }
    // A pending dial reserves a place while the peer drains its old ring.
    // It can move to any free connection within the same grant on retry.
    fn connect_local(&self, grant: StreamGrant, dial: usize) -> LocalConnectionState {
        use crate::shared_memory_mappings::guest_memory_layout::local_stream::ConnectError;
        let mut pending = LocalConnectionState::Refused;
        for link in grant.connections() {
            if self.streams.iter().enumerate().any(|(index, stream)| index != dial
                && matches!(stream.native, LocalConnectionState::Connected(active)
                    | LocalConnectionState::Connecting(active) if active == link)) {
                continue;
            }
            match link.stream().connect() {
                Ok(()) => return LocalConnectionState::Connected(link),
                Err(ConnectError::Closing) if matches!(pending, LocalConnectionState::Refused) =>
                    pending = LocalConnectionState::Connecting(link),
                Err(_) => {}
            }
        }
        pending
    }

    fn poll_socket(&mut self, out: &mut [u8], now: &mut impl FnMut() -> u64) -> Option<usize> {
        for grant in StreamGrant::ALL {
            if !grant.accepts() && grant.destination().is_none() { continue; }
            for link in grant.connections() {
                let stream = link.stream();
                stream.rearm();
                let current = stream.progress();
                let previous = &mut self.native_progress[grant as usize][link.stream_id.index()];
                if *previous != current {
                    *previous = current;
                    self.notified.fill(true);
                }
            }
        }
        // Exec and exit release descriptors without an output frame. Send the
        // final FIN here, once every process has dropped its reference.
        for index in 0..self.streams.len() {
            let stream = &mut self.streams[index];
            if stream.client.is_some() && self.descriptors.iter().all(|d| !d.owns(index)) {
                self.events.forget(stream.fd);
                if let Some(n) = stream.release(out, false) { return Some(n); }
            } else if let LocalConnectionState::Connected(link) = stream.native {
                if stream.incoming.refill(&link.stream()) {
                    self.notified.fill(true);
                }
            } else if let LocalConnectionState::Connecting(link) = stream.native {
                let state = self.connect_local(link.grant, index);
                self.streams[index].native = state;
                if !matches!(state, LocalConnectionState::Connecting(_)) {
                    self.notified.fill(true);
                }
            }
        }
        if LAUNCH.auxiliary.has_stream_writer() && !self.stream_bridge.output_closed() && SharedMappings::socket_endpoint(BASE_THREAD_CAPACITY - 1).peer.writer_closed.load(core::sync::atomic::Ordering::Acquire) != 0 {
            self.stream_bridge.half_close(true);
            self.notified.fill(true);
        }
        if self.streams[DIAL_STREAM_INDEX].client.is_some() {
            if let Some(n) = self
                .local_mac.or_else(|| self.streams[DIAL_STREAM_INDEX].tcp.local_dial().then_some([2, 0, 0, 0, 0, 1]))
                .and_then(|mac| self.streams[DIAL_STREAM_INDEX].tcp.dial_packet(mac, now(), out))
            {
                return Some(n);
            }
        }
        if let Some(n) = self
            .streams
            .iter_mut()
            .find_map(|s| s.tcp.retransmit(&mut *now, out))
        {
            if n == 0 {
                self.notified.fill(true);
                return None;
            }
            return Some(n);
        }
        None
    }

    fn poll_calls(&mut self, out: &mut [u8], remaining: &mut usize, now: &mut impl FnMut() -> u64) -> Option<usize> {
        self.select_endpoint(remaining)?;
        let mut call = [0; HEADER + LIMIT];
        let len = self.receive_request(&mut call)?;
        self.poll_progress = true;
        self.handle_request(&call[..len], out, now)
    }

    fn select_endpoint(&mut self, remaining: &mut usize) -> Option<()> {
        // Fresh calls acquire their own publication before inspecting process
        // state. Only an idle sweep or a parked call needs a separate scan.
        let full_sweep = *remaining == SOCKET_ENDPOINTS;
        let mut synced = false;
        loop {
            if *remaining == 0 {
                if full_sweep && !synced { self.sync_process_descriptors()?; }
                return None;
            }
            *remaining -= 1;
            self.endpoint_index = (self.endpoint_index + 1) % SOCKET_ENDPOINTS;
            let endpoint = SharedMappings::socket_endpoint(self.endpoint_index);
            if !synced && matches!(self.waiting[self.endpoint_index], Some(PendingMessage::Call(..))) {
                self.sync_process_descriptors()?;
                synced = true;
            }
            let parked = self.waiting[self.endpoint_index];
            if let Some(PendingMessage::Reply(result, len)) = parked {
                if !endpoint.has_send_credit() { continue; }
                self.reply[..8].copy_from_slice(&result);
                self.buffers.restore(self.endpoint_index, &mut self.reply[8..len]);
                if SharedMappings::socket_reply(self.endpoint_index, &self.reply[..len]) {
                    self.waiting[self.endpoint_index] = None;
                    self.poll_progress = true;
                }
                continue;
            }
            if let Some(PendingMessage::Call(header, _)) = parked {
                let op = word(&header, 0);
                if endpoint.call_cancelled() || (op == Some(READ) && endpoint.read_interrupted()) {
                    self.fifo_open[self.endpoint_index] = None;
                    self.waiting[self.endpoint_index] = None;
                    return self.reject(4);
                }
                let expired = matches!(op, Some(POLL | EPOLL_PWAIT | SELECT))
                    && word(&header, 3).is_some_and(|deadline| self.deadline_reached(deadline));
                if self.notified[self.endpoint_index] || expired { break; }
            } else if endpoint.unread() && endpoint.has_send_credit() {
                break;
            }
        }
        Some(())
    }

    fn receive_request(&mut self, call: &mut [u8]) -> Option<usize> {
        if let Some(PendingMessage::Call(header, len)) = self.waiting[self.endpoint_index].take() {
            #[cfg(test)]
            { self.retries[self.endpoint_index] += 1; }
            call[..HEADER].copy_from_slice(&header);
            self.buffers.restore(self.endpoint_index, &mut call[HEADER..len]);
            Some(len)
        } else {
            let received = SharedMappings::socket_endpoint(self.endpoint_index).try_receive(call);
            self.sync_process_descriptors()?;
            let ReceiveResult::Message(n) = received else { return None; };
            if SharedMappings::socket_endpoint(self.endpoint_index).call_cancelled() {
                return self.reject(4);
            }
            let wall_ms = SharedMappings::socket_endpoint(0).socket_control().realtime_ms.load(Relaxed);
            // An unsent reply has no ring position yet. For published replies,
            // acquiring credit observes the monitor's pins, even on idle peers.
            let waiting = &self.waiting;
            self.files.next_request(wall_ms, |i| {
                !matches!(waiting.get(i), Some(Some(PendingMessage::Reply(..))))
                    && SharedMappings::socket_endpoint(i).has_send_credit()
            });
            Some(n)
        }
    }

    fn handle_request(&mut self, p: &[u8], out: &mut [u8], now: &mut impl FnMut() -> u64) -> Option<usize> {
        let mut scratch = PathScratch::default();
        let header = self.decode_header(p)?;
        let request = self.resolve_request(header, &mut scratch, &p[HEADER..])?;
        let mut effects = ReplyEffects::default();
        let outcome = match request.validate(header) {
            Err(errno) => CallOutcome::Complete(errno),
            Ok(()) => self.dispatch_operation(&request, &mut effects, out, now)?,
        };
        let result = match outcome {
            CallOutcome::Complete(result) => result,
            CallOutcome::AwaitTcpConnect => return self.park_request(&p[..HEADER]),
            CallOutcome::Park => return self.park_request(p),
            CallOutcome::Again => return self.reject(11),
            CallOutcome::Unhandled => return self.reject(38),
        };
        self.finish_request(p, &request, result, effects)
    }

    #[cfg(linux_diagnostic)]
    fn record_request(&mut self, request: &DescriptorRequest, result: i64) {
        let DescriptorRequest { nr, fd, c, body, .. } = *request;
        let diagnostic_path = if matches!(nr, OPENAT | NEWFSTATAT) {
            let mut path = [0; 40];
            let n = body.len().min(path.len());
            path[..n].copy_from_slice(&body[..n]);
            Some(path)
        } else { None };
        {
            let index = [SOCKET, BIND, LISTEN, ACCEPT, CONNECT, GETSOCKOPT, READ, WRITE, CLOSE, EPOLL_CTL, EPOLL_PWAIT, SHUTDOWN]
                .iter().position(|&call| call == nr);
            if let Some(i) = index { self.trace[i] = (self.trace[i].0.saturating_add(1), fd as u32, result); }
            if index.is_some() || matches!(nr, PIPE2 | DUP2 | FCNTL | FCHOWN | MKNODAT | UNLINKAT) {
                let history = &SOCKET_HISTORY[self.endpoint_index];
                let cursor = &mut self.history_cursor[self.endpoint_index];
                let entry = (1 << 63) | (nr << 48) | ((fd & 0xffff) << 32) | u64::from(result as u32);
                history[*cursor].store(entry, Relaxed);
                *cursor = (*cursor + 1) % history.len();
            }
        }
        if let Some(path) = diagnostic_path {
            let base = if nr == OPENAT { 0 } else { 64 };
            let row = &mut self.last_file[base..base + 64];
            row.fill(0);
            for (dst, arg) in row[..24].chunks_exact_mut(8).zip([fd, c, result as u64]) {
                dst.copy_from_slice(&arg.to_le_bytes());
            }
            row[24..].copy_from_slice(&path);
        }
    }

    fn finish_request(&mut self, p: &[u8], request: &DescriptorRequest, result: i64, effects: ReplyEffects) -> Option<usize> {
        let DescriptorRequest { nr, fd, b, process, .. } = *request;
        let DescriptorTarget { is_local, .. } = request.descriptor;
        let listener_fd = request.stream.listener_fd;
        let ReplyEffects { mut copied, frame, local_close } = effects;
        if nr == NEWFSTATAT && result == 0 && b & STAT_EXTENDED != 0 {
            if copied != STAT_BYTES { return self.reject(5); }
            let record = crate::open_files::statx(self.reply[8..8 + STAT_BYTES].try_into().ok()?);
            self.reply[8..8 + STATX_BYTES].copy_from_slice(&record);
            copied = STATX_BYTES;
        }
        #[cfg(linux_diagnostic)]
        self.record_request(request, result);
        if nr == OPENAT && result >= 0 && self.files.blocking_fifo(result as u64) {
            self.notified.fill(true);
            if !self.files.fifo_open_ready(result as u64) {
                self.fifo_open[self.endpoint_index] = Some(result as u64);
                return self.park_request(p);
            }
        }
        if matches!(nr, READ | WRITE) && self.files.blocking_fifo(fd) && result == -11 {
            return self.park_request(p);
        }
        if matches!(nr, OPENAT | READ | WRITE) && result >= 0 && self.files.is_fifo(if nr == OPENAT { result as u64 } else { fd }) {
            self.notified.fill(true);
        }
        if matches!(nr, WRITE | SENDMSG) && result == -11 && b & MSG_DONTWAIT == 0 && self.events.waits_for_write(fd) {
            return self.park_request(p);
        }
        if nr == SHUTDOWN && result == 0 && is_local {
            self.notified.fill(true);
        }
        if nr == READ && result == -11 && b & MSG_DONTWAIT == 0 && self.events.waits_for_read(fd) {
            return self.park_request(p);
        }
        if nr == CLOSE && result == 0 {
            self.notify_close(fd, process, listener_fd, local_close);
        }
        let result = if request.can_continue && result == LIMIT as i64 {
            FULL_FILE_CHUNK
        } else { result };
        self.complete(result, copied);
        frame
    }
    fn notify_close(&mut self, fd: u64, process: usize, listener_fd: u64, local_close: bool) {
        // A Unix alias can have the same number as a different process's
        // listener. Keep the TCP watch until the last listener reference closes.
        if fd == listener_fd && self.listener == ListenerState::Closed {
            self.events.forget(fd);
        }
        // A later open may reuse the same number before this waiter runs.
        for (endpoint_index, header) in self.waiting.iter_mut().enumerate() {
            let Some(PendingMessage::Call(header, _)) = header else { continue };
            let caller = SharedMappings::socket_endpoint(endpoint_index).socket_control().file_table.load(core::sync::atomic::Ordering::Acquire);
            // Image files and directories have no shared readiness or locks.
            // A pipe, stream or lock release can unblock a different table.
            if usize::from(caller) != process {
                if !local_close { self.notified[endpoint_index] = true; }
                continue;
            }
            self.notified[endpoint_index] = true;
            if self.fifo_open[endpoint_index] == Some(fd) {
                self.fifo_open[endpoint_index] = Some(u64::MAX);
            }
            if word(header, 1) == Some(fd) {
                header[8..16].copy_from_slice(&u64::from(i32::MAX as u32).to_le_bytes());
            }
        }
    }
}

fn resource_limit(pid: u64, resource: u64, want_old: u64, new: &[u8]) -> Result<Option<[u64; 2]>, i64> {
    const DATA: u64 = 2;
    const STACK: u64 = 3;
    const NOFILE: u64 = 7;
    if pid != 0 || want_old > 1 { return Err(-38); }
    let limits = match resource {
        // No separate RLIMIT_DATA ceiling. The monitor enforces the memory grant.
        DATA => [u64::MAX; 2],
        STACK => [512 * 1024, u64::MAX],
        NOFILE => [crate::open_files::HIGH_FILE_FDS.end; 2],
        _ => return Err(-38),
    };
    if !new.is_empty() {
        if new.len() != RLIMIT_BYTES { return Err(-22); }
        if resource != NOFILE { return Err(-38); }
        if word(new, 0) != Some(limits[0]) || word(new, 1) != Some(limits[1]) { return Err(-1); }
    }
    Ok((want_old == 1).then_some(limits))
}

#[cfg(test)]
#[test]
fn fixed_descriptor_limit_is_identical_for_read_and_write() {
    let limits = resource_limit(0, 7, 1, &[]).unwrap().unwrap();
    let mut bytes = [0; RLIMIT_BYTES];
    for (dst, value) in bytes.chunks_exact_mut(8).zip(limits) { dst.copy_from_slice(&value.to_le_bytes()); }
    assert_eq!(resource_limit(0, 7, 0, &bytes), Ok(None));
    assert_eq!(resource_limit(0, 7, 1, &bytes), Ok(Some(limits)));
    bytes[0] ^= 1;
    assert_eq!(resource_limit(0, 7, 1, &bytes), Err(-1));
    assert_eq!(resource_limit(0, 7, 0, &bytes[..8]), Err(-22));
    assert_eq!(resource_limit(1, 7, 1, &[]), Err(-38));
}

fn positive_decimal(name: &[u8]) -> Option<u32> {
    if !matches!(name.first(), Some(b'1'..=b'9')) { return None; }
    core::str::from_utf8(name).ok()?.parse().ok()
}

fn process_maps_open(pid: u32, dir: u64, path: &[u8], flags: u64) -> Option<Result<u64, i64>> {
    use crate::shared_memory_mappings::guest_memory_layout::{LAUNCH, PROC_MAPS_INDEX};
    if !LAUNCH.auxiliary.has_fork_group() || pid == 0 || dir as i32 != -100 { return None; }
    if path != b"/proc/self/maps" {
        let name = path.strip_prefix(b"/proc/")?.strip_suffix(b"/maps")?;
        if positive_decimal(name)? != pid {
            return None;
        }
    }
    Some(if flags & !(0x80000 | 0x8000) == 0 { Ok(PROC_MAPS_INDEX as u64) } else { Err(-13) })
}

#[test]
fn prefork_maps_descriptors_are_read_only_and_scoped_to_the_caller() {
    use crate::shared_memory_mappings::guest_memory_layout::{LAUNCH, PROC_MAPS_INDEX};
    let cwd = -100i64 as u64;
    for (process, own, peer) in [(1, b"/proc/1/maps".as_slice(), b"/proc/2/maps".as_slice()),
        (2, b"/proc/2/maps", b"/proc/1/maps"), (4, b"/proc/4/maps", b"/proc/1/maps"),
        (5, b"/proc/5/maps", b"/proc/2/maps"), (65536, b"/proc/65536/maps", b"/proc/5/maps")] {
        let expected = LAUNCH.auxiliary.has_fork_group().then_some(Ok(PROC_MAPS_INDEX as u64));
        assert_eq!(process_maps_open(process, cwd, own, 0), expected);
        assert_eq!(process_maps_open(process, cwd, b"/proc/self/maps", 0x80000), expected);
        assert_eq!(process_maps_open(process, cwd, peer, 0), None);
        assert_eq!(process_maps_open(process, cwd, own, 2), LAUNCH.auxiliary.has_fork_group().then_some(Err(-13)));
        assert_eq!(process_maps_open(process, 3, own, 0), None);
    }
}

#[test]
fn private_stream_routes_require_an_exact_destination() {
    for grant in StreamGrant::ALL {
        if let Some((ip, port)) = grant.destination() {
            assert!(StreamGrant::route(ip, port) == Some(grant));
            assert!(StreamGrant::route(ip, 0).is_none());
        }
        if grant.accepts() {
            assert!(REACHABILITY.permits_bind(&[0; 4]));
            assert!(REACHABILITY.permits_bind(&REACHABILITY.listen.unwrap()));
        }
    }
    assert!(StreamGrant::route([0; 4], 0).is_none());
    if REACHABILITY.connect.is_none() {
        assert!(StreamGrant::First.destination().is_none());
    }
}
