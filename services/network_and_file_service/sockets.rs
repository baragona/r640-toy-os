#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Sockets: Linux socket calls served by the network and file service, over TCP for external peers and memory streams
// for local ones. Also dispatches each process's file, pipe and epoll requests.
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
#[cfg(test)]
#[path = "../../ipc/service_request_encoding.rs"]
mod service_request_encoding;
#[cfg(not(test))]
use toy_ipc::service_request_encoding;
#[path = "process_descriptor_tables.rs"]
mod process_descriptor_tables;
use crate::shared_memory_mappings::guest_memory_layout::stream_read_ahead;
use process_descriptor_tables::{DescriptorBacking, DescriptorTable, StandardDescriptor};
use super::{shared_memory_mappings::SharedMappings, tcp::TcpServer};
use crate::open_descriptions::{DescriptorFork, DescriptorEntry};
use crate::shared_memory_mappings::guest_memory_layout::local_stream::{ConnectionIndex, StreamProgress};
use crate::shared_memory_mappings::guest_memory_layout::{self, ReceiveResult, PROCESS_TABLES, SOCKET_ENDPOINTS, BASE_THREAD_CAPACITY};
use service_request_encoding::*;
use core::sync::atomic::Ordering::Relaxed;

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
pub(super) const STREAM_PEER_PORT: u16 = port(LAUNCH.stream_peer_port, LISTEN_PORT);
const TLS_CLIENT: bool = matches!(LAUNCH.linux_mode.expect("LINUX_MODE required").as_bytes(), b"tls-client" | b"tls-client-wrong");
const TLS_REQUEST: &[u8] = b"GET /transfer.bin HTTP/1.0\r\n\r\n";
// The single service vCPU appends to this diagnostic buffer. Keep it off
// its fixed stack, which also holds the live descriptor and inode tables.
#[cfg(linux_diagnostic)]
static STARTUP_STDERR: [core::sync::atomic::AtomicU8; 4096] =
    [const { core::sync::atomic::AtomicU8::new(0) }; 4096];
// A blocked write retains its bytes until the pipe or stream becomes writable.
// Each service owns one pool for its entire lifetime.
const _: () = assert!(crate::event_loop_descriptors::PIPE_BYTES >= LIMIT);
pub struct SocketBuffers {
    pending: [[core::sync::atomic::AtomicU8; LIMIT]; SOCKET_ENDPOINTS],
    pipes: crate::event_loop_descriptors::PipeBuffers,
}
const _: () = assert!(!guest_memory_layout::STACK_SOCKET_BUFFERS
    || size_of::<SocketBuffers>() <= guest_memory_layout::SOCKET_STACK_RESERVE);
impl SocketBuffers {
    pub const fn new() -> Self {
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

pub struct SocketService<'a> {
    stdin_position: usize,
    #[cfg(linux_diagnostic)]
    tls_output: (usize, bool),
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
    bound_loopback: bool,
    streams: [SocketStream; STREAM_COUNT],
    native_progress: [[Option<StreamProgress>; ConnectionIndex::COUNT]; 3],
    dial_completion_pending: bool,
    endpoint_index: usize,
    waiting: [Option<PendingMessage>; SOCKET_ENDPOINTS],
    #[cfg(test)]
    pub retries: [usize; SOCKET_ENDPOINTS],
    notified: [bool; SOCKET_ENDPOINTS],
    buffers: &'a SocketBuffers,
    call: [u8; HEADER + LIMIT],
    #[cfg(linux_diagnostic)]
    writer_holds_lock: bool,
    call_len: usize,
    reply: [u8; 8 + LIMIT],
}
// Grant order matches the region control and endpoint page arrays.
#[derive(Clone, Copy, PartialEq)]
enum StreamGrant { First, Second, LoopbackOperation }

use crate::descriptor_layout::{SEPARATE_LISTENER, INDEPENDENT_DIALS};
const INBOUND: StreamGrant = if SEPARATE_LISTENER { StreamGrant::LoopbackOperation } else { StreamGrant::First };

pub(super) const UPSTREAM_STREAM_PORT: u16 = port(LAUNCH.upstream_port, STREAM_PEER_PORT);

impl StreamGrant {
    fn endpoint(self) -> Option<([u8; 4], u16)> {
        match self {
            Self::LoopbackOperation => SEPARATE_LISTENER.then_some((crate::ethernet_ipv4_udp::LOOPBACK, LISTEN_PORT)),
            Self::First => Some((crate::ethernet_ipv4_udp::STREAM_PEER?, STREAM_PEER_PORT)),
            Self::Second => Some((crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER?, UPSTREAM_STREAM_PORT)),
        }
    }

    fn connections(self) -> [StreamConnection; ConnectionIndex::COUNT] {
        ConnectionIndex::all().map(|connection_index| StreamConnection { grant: self, connection_index })
    }

    fn set_listening(self, listening: bool) {
        for link in self.connections() { link.stream().set_listening(listening); }
    }
}

#[derive(Clone, Copy, PartialEq)]
struct StreamConnection { grant: StreamGrant, connection_index: ConnectionIndex }

impl StreamConnection {
    fn stream(self) -> crate::shared_memory_mappings::guest_memory_layout::local_stream::LocalStream<'static> {
        use crate::shared_memory_mappings::{guest_memory_layout::local_stream::LocalStream, REGIONS, STREAMS};
        let grant = self.grant as usize;
        let [own, peer] = &STREAMS[grant];
        LocalStream::on(own, peer, self.connection_index).with_control(&REGIONS[grant])
    }

    fn address(self, outbound: bool, peer: bool) -> Option<[u8; SOCKADDR_BYTES]> {
        let (ip, port) = self.grant.endpoint()?;
        let mut address = [0; SOCKADDR_BYTES];
        let port = match (outbound, peer) {
            (true, true) => port,
            (false, false) => LISTEN_PORT,
            _ => 49152 + self.connection_index.index() as u16,
        };
        address[..2].copy_from_slice(&2u16.to_ne_bytes());
        address[2..4].copy_from_slice(&port.to_be_bytes());
        let loopback = matches!(self.grant, StreamGrant::LoopbackOperation) || crate::ethernet_ipv4_udp::SHARED_LOOPBACK && !SEPARATE_LISTENER && matches!(self.grant, StreamGrant::First);
        let host = if loopback { crate::ethernet_ipv4_udp::LOOPBACK } else if peer { ip } else { crate::ethernet_ipv4_udp::ADDRESS };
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
            client: None, nonblocking: false, tcp: TcpServer::new(LISTEN_PORT) }
    }

    // Close and deferred cleanup after exec, exit or dup2 must release
    // the same open description only after the final owner disappears.
    fn release(&mut self, out: &mut [u8], outbound: bool) -> Option<usize> {
        let tcp = matches!(self.native, LocalConnectionState::Inactive)
            && (self.client == self.tcp.stream_id() || outbound && self.tcp.stream_id().is_some());
        self.incoming.clear();
        self.native.release();
        self.outgoing = false;
        self.client = None;
        if tcp { self.tcp.stream_close(out) } else { None }
    }

    fn index(streams: &[Self], fd: u64) -> Option<usize> {
        streams.iter().position(|s| s.fd == fd && s.client.is_some())
    }

    fn readiness(&self) -> u32 {
        match self.native {
            LocalConnectionState::Connected(grant) => self.incoming.readiness(&grant.stream()),
            LocalConnectionState::Connecting(_) => 0,
            LocalConnectionState::Refused => 8 | 16,
            LocalConnectionState::Inactive => self.tcp.readiness(),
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
        if *self == Self::Listening && crate::ethernet_ipv4_udp::STREAM_PEER.is_some() {
            INBOUND.set_listening(false);
        }
        *self = Self::Closed;
    }
}
const SSH: bool = matches!(LAUNCH.linux_executable.expect("LINUX_EXECUTABLE required").as_bytes(), b"dropbearmulti");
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
#[cfg(test)]
#[path = "../../abi/unprivileged_identity.rs"]
mod unprivileged_identity;
#[cfg(not(test))]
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
    pub fn new(buffers: &'a SocketBuffers) -> Self {
        Self {
            #[cfg(linux_diagnostic)]
            console: [[0; 256]; 2],
            stdin_position: 0,
            #[cfg(linux_diagnostic)]
            tls_output: (0, true),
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
            events: crate::event_loop_descriptors::EventDescriptors::with_buffers(&buffers.pipes),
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
            listener: if SSH {
                ListenerState::Listening
            } else {
                ListenerState::Closed
            },
            listener_nonblocking: false,
            bound_loopback: false,
            native_progress: [[None; ConnectionIndex::COUNT]; 3],
            dial_completion_pending: false,
            streams: core::array::from_fn(SocketStream::vacant),
            endpoint_index: 0,
            waiting: [None; SOCKET_ENDPOINTS],
            #[cfg(test)]
            retries: [0; SOCKET_ENDPOINTS],
            notified: [false; SOCKET_ENDPOINTS],
            buffers,
            call: [0; HEADER + LIMIT],
            #[cfg(linux_diagnostic)]
            writer_holds_lock: false,
            call_len: 0,
            reply: [0; 8 + LIMIT],
        }
    }
    #[cfg(linux_diagnostic)]
    pub fn console(&self, request: &mut [u8]) -> bool {
        if TLS_CLIENT && request.len() == 16 && request.starts_with(b"tls-result") {
            request[..8].copy_from_slice(&(self.tls_output.0 as u64).to_le_bytes());
            request[8..].copy_from_slice(&u64::from(self.tls_output.1).to_le_bytes());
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
            request[36] = self.streams[..DIAL_STREAM_INDEX].iter().filter(|s| s.client.is_none() && s.tcp.stream_id().is_some()).count() as u8;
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
    pub fn set_interface_mac(&mut self, mac: [u8; 6]) { self.local_mac = Some(mac); }
    pub fn receive(&mut self, frame: &[u8], mac: &[u8; 6], out: &mut [u8]) -> Option<usize> {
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
        if SSH && i == 0 && self.streams[i].client.is_none() {
            self.streams[i].client = self.streams[i].tcp.stream_id();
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
                && (if tcp { s.tcp.stream_id().is_some() } else { s.tcp.reusable() })
                && self.stream_number_free(i));
        if let Some(i) = find_stream(true) { return Some((i, None)); }
        crate::ethernet_ipv4_udp::STREAM_PEER?;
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
        if !crate::event_loop_descriptors::PRIVATE_INET && !crate::ethernet_ipv4_udp::LOOPBACK_CLIENT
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
        let rc = self.events.loopback_socket(fd, flags, LISTEN_PORT, operation);
        if rc == 0 {
            if listener {
                Self::release_listener(&mut self.descriptors, &mut self.listener, process);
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
        self.call_len = 0;
        let len = 8 + copied;
        if !SharedMappings::socket_reply(self.endpoint_index, &self.reply[..len]) {
            self.buffers.save(self.endpoint_index, &self.reply[8..len]);
            self.waiting[self.endpoint_index] = Some(PendingMessage::Reply(status, len));
        }
    }
    fn reject(&mut self, errno: i64) -> Option<usize> {
        self.complete(-errno, 0);
        None
    }
    fn wait_or_again(&mut self, nonblocking: bool) -> Option<usize> {
        if nonblocking { return self.reject(11); }
        // Preserve the exact request length. A native connect retries its
        // address, while a TCP connect waits for completion with no body.
        self.buffers.save(self.endpoint_index, &self.call[HEADER..self.call_len]);
        self.waiting[self.endpoint_index] = Some(PendingMessage::Call(self.call[..HEADER].try_into().ok()?, self.call_len));
        self.notified[self.endpoint_index] = false;
        self.call_len = 0;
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
            Self::release_listener(&mut self.descriptors, &mut self.listener, process);
        }
        Some(())
    }

    fn inherit_process_descriptors(&mut self, parent: usize, child_table: usize) -> Option<()> {
        let fork = DescriptorFork::new(parent, child_table)?;
        Self::release_listener(&mut self.descriptors, &mut self.listener, child_table);
        self.files.inherit(fork);
        self.events.inherit(fork)?;
        fork.copy(&mut self.descriptors);
        self.descriptors[child_table].parent_pid = self.process_id(parent);
        Some(())
    }

    fn release_listener(tables: &mut [DescriptorTable], listener: &mut ListenerState, process: usize) {
        if tables[process].listener.take().is_some()
            && tables.iter().all(|d| d.listener.is_none()) {
            listener.close();
        }
    }

    // The monitor installs inherited package handles before publishing a fork.
    // Only close that shared table on exit, never during replacement.
    fn release_descriptors(&mut self, process: usize) -> Option<()> {
        self.files.reset_process(process)?;
        self.events.close_all(process)?;
        Self::release_listener(&mut self.descriptors, &mut self.listener, process);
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
            if !crate::shared_memory_mappings::guest_memory_layout::FORK_GROUP_ENABLED && generation != self.fork_generation {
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
        if !crate::shared_memory_mappings::guest_memory_layout::FORK_GROUP_ENABLED {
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

    pub fn poll(&mut self, out: &mut [u8]) -> Option<usize> {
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
        if n < 34 || out[12..14] != [8, 0] || out[30..34] != crate::ethernet_ipv4_udp::ADDRESS { return Some(n); }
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
        for grant in [StreamGrant::First, StreamGrant::Second, StreamGrant::LoopbackOperation] {
            if grant.endpoint().is_none() { continue; }
            for link in grant.connections() {
                let stream = link.stream();
                stream.rearm();
                let current = stream.progress();
                let previous = &mut self.native_progress[grant as usize][link.connection_index.index()];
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
        if SSH && !self.stream_bridge.output_closed() && SharedMappings::socket_endpoint(BASE_THREAD_CAPACITY - 1).peer.writer_closed.load(core::sync::atomic::Ordering::Acquire) != 0 {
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
        if let Some(PendingMessage::Call(header, len)) = self.waiting[self.endpoint_index].take() {
            #[cfg(test)]
            { self.retries[self.endpoint_index] += 1; }
            self.call[..HEADER].copy_from_slice(&header);
            self.buffers.restore(self.endpoint_index, &mut self.call[HEADER..len]);
            self.call_len = len;
        } else {
            let received = SharedMappings::socket_endpoint(self.endpoint_index).try_receive(&mut self.call);
            self.sync_process_descriptors()?;
            let ReceiveResult::Message(n) = received else { return None; };
            if SharedMappings::socket_endpoint(self.endpoint_index).call_cancelled() {
                return self.reject(4);
            }
            let wall_ms = SharedMappings::socket_endpoint(0).socket_control().realtime_ms.load(Relaxed);
            self.files.next_request(self.endpoint_index, wall_ms);
            self.call_len = n;
        }
        let p = &self.call[..self.call_len];
        let (nr, fd, b, c) = (word(p, 0)?, word(p, 1)?, word(p, 2)?, word(p, 3)?);
        let distinct = nr == DUP2 && c & DUP_DISTINCT != 0;
        let c = if distinct { c & !DUP_DISTINCT } else { c };
        let receive_message = nr == RECVMSG;
        let short_send = nr == SENDMSG && b & SENDMSG_TRUNCATED != 0;
        let ancillary = b >> 32;
        let receive_cloexec = b & MSG_CMSG_CLOEXEC != 0;
        let file_chunks = matches!(nr, READ | WRITE) && matches!(b, ASK_FILE_CONTINUATION | CONTINUE_FILE_IO);
        let continuation = file_chunks && b == CONTINUE_FILE_IO;
        let b = if file_chunks { 0 } else { b };
        // Validate before folding messages into ordinary stream I/O. The
        // upper half of RECVMSG carries the caller's control buffer capacity.
        let flags = u64::from(b as u32);
        let (nr, b) = match nr {
            SENDMSG if b & !(MSG_DONTWAIT | MSG_NOSIGNAL | MSG_MORE | SENDMSG_TRUNCATED) != 0 => return self.reject(95),
            RECVMSG if flags & !(MSG_DONTWAIT | MSG_CMSG_CLOEXEC) != 0 => return self.reject(95),
            RECVMSG => (READ, flags & MSG_DONTWAIT),
            SENDMSG if c == (p.len() - HEADER) as u64 => (WRITE, flags & MSG_DONTWAIT),
            SENDMSG => (SENDMSG, flags & MSG_DONTWAIT),
            READ if b & !(MSG_DONTWAIT | MSG_PEEK) != 0 => return self.reject(38),
            WRITE if b & !(MSG_DONTWAIT | MSG_NOSIGNAL) != 0 => return self.reject(38),
            WRITE => (WRITE, b & MSG_DONTWAIT),
            _ => (nr, b),
        };
        // Use the same descriptor lookup and status flags as F_SETFL.
        let (nr, b, c) = if nr == IOCTL && b == FIONBIO {
            (FCNTL, 4, if c != 0 { SOCK_NONBLOCK } else { 0 })
        } else { (nr, b, c) };
        // The service has no automounts. Linux accepts this lookup flag on fstatat.
        const AT_NO_AUTOMOUNT: u64 = 0x800;
        let c = if nr == NEWFSTATAT { c & !AT_NO_AUTOMOUNT } else { c };
        let body = &p[HEADER..];
        let mut frame = None;
        let mut copied = 0;
        let listener_fd = self.listener_fd;
        let outbound = (self.listener == ListenerState::Dialing && fd == listener_fd) || (fd == self.streams[DIAL_STREAM_INDEX].fd && self.streams[DIAL_STREAM_INDEX].client.is_some());
        let stream_writer = SSH && self.endpoint_index == BASE_THREAD_CAPACITY - 1;
        let process = usize::from(SharedMappings::socket_endpoint(self.endpoint_index).socket_control().file_table.load(core::sync::atomic::Ordering::Acquire));
        let pool = SharedMappings::packages();
        let packages = pool.table(process)?;
        self.files.select_process(process)?;
        self.events.select_process(process)?;
        // utimensat carries two timespecs followed by an optional pathname.
        let timed_path = nr == UTIMENSAT && b == 1;
        let (times, body) = if timed_path && body.len() >= 32 { body.split_at(32) } else { (&[][..], body) };
        // Linux ignores dirfd for an absolute path. For a relative path, resolve
        // the caller's own open directory before looking up the in-memory file.
        let at_path = (timed_path || matches!(nr, OPENAT | MKNODAT | UNLINKAT | NEWFSTATAT | FACCESSAT2 | CHMOD)) && !body.is_empty();
        let open_dir = (at_path && !body.starts_with(b"/")).then(|| self.files.directory_name(fd)).flatten();
        let fd = if at_path && (body.starts_with(b"/") || open_dir.is_some()) { (-100i64) as u64 } else { fd };
        if nr == CHMOD {
            if !matches!(c, 0 | 0x100) { return self.reject(22); }
            if body.is_empty() { return self.reject(2); }
            if fd as i32 != -100 { return self.reject(9); }
        }
        let directory = self.files.directory();
        let base_path = open_dir.unwrap_or(directory);
        let mut absolute = [0; LIMIT];
        let relative = !body.is_empty() && !body.starts_with(b"/") && (matches!(nr, SCRIPT_HEADER | READLINK | MKDIR | CHOWN | UNLINK)
            || at_path && fd as i32 == -100);
        if relative && base_path.is_empty() { return self.reject(2); }
        // The selected base is already a directory. Consume leading "./"
        // components without changing which directory owns the lookup.
        let body = if relative { crate::open_files::strip_current_directory(body) } else { body };
        let prefix = if base_path == b"/" { 0 } else { base_path.len() };
        let current_directory = relative && (body.is_empty() || body == b".");
        let too_long = relative && (if current_directory { base_path.len() } else { prefix + 1 + body.len() }) > LIMIT;
        let body = if current_directory && !too_long {
            absolute[..base_path.len()].copy_from_slice(base_path);
            &absolute[..base_path.len()]
        } else if relative && !too_long {
            absolute[..prefix].copy_from_slice(&base_path[..prefix]);
            absolute[prefix] = b'/';
            absolute[prefix + 1..prefix + 1 + body.len()].copy_from_slice(body);
            &absolute[..prefix + 1 + body.len()]
        } else { body };
        let mut resolved = [0; 256];
        let body = if !too_long && (matches!(nr, SCRIPT_HEADER | READLINK | CHMOD | CHOWN)
            || nr == UNLINK || (nr == UNLINKAT && fd as i32 == -100 && c == 0)
            || matches!(nr, OPENAT | NEWFSTATAT | FACCESSAT2) && fd as i32 == -100) {
            match self.files.mounted_path(body, &mut resolved) {
                Ok(path) => path,
                Err(errno) => return self.reject(-errno),
            }
        } else { body };
        // Follow one final link inside the writable mount. Never redirect a
        // pathname into a device, proc descriptor or another mount.
        let mut target = [0; 256];
        let follow = nr == OPENAT || matches!(nr, NEWFSTATAT | CHMOD) && c == 0 || nr == FACCESSAT2;
        let body = if follow && !too_long && fd as i32 == -100 {
            match self.files.follow_link(body, nr == OPENAT, c, &mut target) {
                Ok(path) => path,
                Err(errno) => return self.reject(errno),
            }
        } else { body };
        #[cfg(linux_diagnostic)]
        let diagnostic_path = if matches!(nr, OPENAT | NEWFSTATAT) {
            let mut path = [0; 40];
            let n = body.len().min(path.len());
            path[..n].copy_from_slice(&body[..n]);
            Some(path)
        } else { None };
        // Shell process substitution passes an inherited pipe by pathname.
        let pipe = if matches!(nr, OPENAT | NEWFSTATAT) && !stream_writer {
            body.strip_prefix(b"/dev/fd/")
                .filter(|digits| digits.iter().all(u8::is_ascii_digit))
                .and_then(|digits| core::str::from_utf8(digits).ok()?.parse::<u64>().ok())
                .filter(|&source| self.events.pipe_reader(source))
        } else { None };
        let alias = self.descriptors[process].alias_entry(fd).copied().flatten();
        let standard = self.descriptors[process].stdio.get(fd as usize);
        // Console writes always accept the full buffer. Redirected descriptors
        // get readiness from their backing object instead.
        let console_output = |target: u64| {
            matches!(target, 1 | 2) && !(SSH && !stream_writer && target == 1)
                && matches!(self.descriptors[process].stdio[target as usize],
                    Some(StandardDescriptor { backing: DescriptorBacking::Console, .. }))
        };
        let closed = standard.is_some_and(Option::is_none);
        let standard_file = matches!(standard, Some(Some(StandardDescriptor { backing: DescriptorBacking::File, .. })));
        // Duplicates share stream state. FD_CLOEXEC and close are descriptor-local.
        let fd = if matches!(nr, WRITE | DUP) || (nr == FCNTL && matches!(b, 3 | 4)) {
            alias.map_or(fd, |alias_entry| alias_entry.description)
        } else { fd };
        let inetd_fd = SSH && !stream_writer && matches!(fd, 0 | 1)
            && matches!(self.descriptors[process].stdio[fd as usize], Some(StandardDescriptor { backing: DescriptorBacking::Console, .. }));
        // fd 0 is the bidirectional connected socket in inetd mode.
        let fd = if inetd_fd && matches!(nr, READ | WRITE | FCNTL | GETSOCKNAME | GETPEERNAME) {
            CLIENT
        } else {
            fd
        };
        let index = if outbound {
            DIAL_STREAM_INDEX
        } else {
            SocketStream::index(&self.streams, fd).unwrap_or(usize::MAX)
        };
        let state = self.streams.get(index)
            .filter(|s| s.client.is_some() && self.descriptors[process].owns(index))
            .map_or(LocalConnectionState::Inactive, |s| s.native);
        let grant = match state { LocalConnectionState::Connected(g) => Some(g), _ => None };
        let native = grant.is_some();
        let extra = index < DIAL_STREAM_INDEX && self.streams[index].outgoing;
        let redirected_file = (3..crate::open_files::FILE_FD).contains(&fd) && self.files.status_flags(fd).is_some();
        let file_fd = redirected_file || fd >= crate::open_files::FILE_FD && fd != listener_fd && index == usize::MAX;
        let dial = if extra { index } else { DIAL_STREAM_INDEX };
        // The shell's endpoint is chosen by its own VMCS group. It cannot use
        // the SSH server's sockets, files, handles or control descriptors.

        use crate::event_loop_descriptors::EventKind;
        let kind = self.events.kind(fd);
        let is_local = kind == EventKind::Local;
        if short_send && self.events.packet_options(fd).is_some() { return self.reject(90); }
        let pipe_inode = match kind { EventKind::Pipe(inode) => Some(inode), _ => None };
        let event_fd = is_local || (crate::event_loop_descriptors::BASE..crate::event_loop_descriptors::FD_LIMIT).contains(&fd);
        let redirected_pipe = fd < crate::event_loop_descriptors::BASE && pipe_inode.is_some();
        // Only a blocking pipe writer can wait for space across RPCs.
        // Readers and nonblocking writers return their immediate byte count.
        let can_continue = file_chunks && (self.files.regular_tmpfs_handle(fd)
            || (nr == WRITE && pipe_inode.is_some() && self.events.waits_for_write(fd)));
        let owns_listener = self.descriptors[process].listener.is_some();
        let duplicable = pipe_inode.is_some() || (is_local && self.events.private_port(fd).is_none());
        let event_copy = match nr {
            OPENAT if c & !0x80000 == 0 => pipe.map(|source| (source, 0, c != 0)),
            DUP if duplicable => Some((fd, 0, false)),
            FCNTL if duplicable && matches!(b, 0 | 1030) => Some((fd, c, b == 1030)),
            _ => None,
        };
        let mut local_close = false;
        let result: i64 = match nr {
            _ if continuation && !can_continue => -9,
            DUP2 if c & !SOCK_CLOEXEC != 0 || (fd == b && (distinct || c != 0)) => -22,
            EPOLL_CREATE1 if c != 0 && b as i32 <= 0 => -22,
            FALLOCATE if body != [0; 4] => -95,
            ACCEPT if c & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 0 => -22,
            EPOLL_CTL if !matches!(b, 1..=3) => -22,
            GETSOCKOPT if body != 4u32.to_le_bytes() => -22,
            SETSOCKOPT if body.len() != 4 => -92,
            FACCESSAT2 if c & !7 != 0 => -22,
            FACCESSAT2 if b & !0x200 != 0 => -38,
            _ if too_long => -36,
            MKNODAT => self.files.make_fifo(fd, body, c as u32),
            OPENAT if self.fifo_open[self.endpoint_index].is_some() => {
                let handle = self.fifo_open[self.endpoint_index]?;
                if !self.files.blocking_fifo(handle) {
                    self.fifo_open[self.endpoint_index] = None;
                    -9
                } else if self.files.fifo_open_ready(handle) {
                    self.fifo_open[self.endpoint_index] = None;
                    handle as i64
                } else { return self.wait_or_again(false); }
            }
            READ if b & MSG_PEEK != 0 && is_local => {
                let n = self.events.peek(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                copied = n.max(0) as usize;
                n
            }
            READ if b & MSG_PEEK != 0 && self.streams.get(index).is_none_or(|s| s.client.is_none()) => -88,
            IOCTL if b == FIOASYNC => self.events.set_async(fd, c != 0),
            IOCTL => -25,
            FCNTL if b == F_SETOWN => self.events.set_async_owner(fd, c, self.process_id(process)),
            SOCKET if (crate::shared_memory_mappings::guest_memory_layout::FORK_GROUP_ENABLED || crate::shared_memory_mappings::guest_memory_layout::LAUNCH.container) && fd == 1 && c == 0 && b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) == 1 =>
                self.events.unix_socket(b & !1),
            BIND | CONNECT if self.events.private_port(fd).is_some() => -22,
            BIND | CONNECT if is_local => {
                let path = body.strip_prefix(&[1, 0]).and_then(|p| {
                    // Pathname sockets use the first NUL as terminator. Callers
                    // may pass sizeof(sockaddr_un), including trailing padding.
                    if p.len() > UNIX_ADDRESS_BYTES - 2 { return None; }
                    let end = p.iter().position(|&byte| byte == 0).unwrap_or(p.len());
                    p.starts_with(b"/").then_some(&p[..end])
                });
                match path {
                    None => -22,
                    Some(p) if nr == CONNECT => {
                        let result = self.events.unix_connect(fd, p);
                        if result == 0 { self.notified.fill(true); }
                        result
                    },
                    Some(p) => match self.files.unix_socket_mode(p) {
                        Ok(mode) => self.events.unix_bind(fd, p, mode),
                        Err(e) => e,
                    },
                }
            }
            GETSOCKNAME | GETPEERNAME if is_local =>
                match self.events.local_address(fd, nr == GETPEERNAME, &mut self.reply[8..]) {
                    Ok(n) => { copied = n; 0 }
                    Err(e) => e,
                },
            SHUTDOWN if is_local => self.events.local_shutdown(fd, b),
            LISTEN if is_local => self.events.local_listen(fd, b),
            ACCEPT if is_local => {
                let accepted = self.events.local_accept(fd, c);
                if accepted == -11 { return self.wait_or_again(self.events.nonblocking(fd)); }
                if accepted >= 0 && b != 0 {
                    copied = self.events.local_address(accepted as u64, true, &mut self.reply[8..]).ok()?;
                }
                accepted
            }
            NEWFSTATAT if fd as i32 == -100 && matches!(c, 0 | 0x100) && self.events.unix_mode(body).is_some() => {
                let (index, mode) = self.events.unix_mode(body)?;
                copied = STAT_BYTES;
                crate::open_files::OpenFiles::owned_stat(&mut self.reply[8..8+copied], 0x800 + index as u64, 0o140000 | mode, 0)
            }
            CHOWN => self.files.chown_directory(body, b as u32, c as u32),
            CHMOD => self.files.chmod_path(body, b as u32)
                .unwrap_or_else(|| self.events.unix_chmod(body, b as u32)),
            BIND | LISTEN | ACCEPT | CLOSE | FCNTL | GETSOCKNAME | SETSOCKOPT
                if fd == listener_fd && !outbound && !extra && !owns_listener && !is_local && pipe_inode.is_none() => -9,
            CLOSE | READ | WRITE | FCNTL | DUP | LSEEK if closed => -9,
            NEWFSTATAT if closed && body.is_empty() && c == 0x1000 => -9,
            DUP2 if !closed && fd == b && fd < 3 => fd as i64,
            DUP2 if !stream_writer && b >= crate::event_loop_descriptors::SOCKET_END && packages.lookup(fd).is_some() => {
                if fd == b { fd as i64 } else {
                    let result = packages.duplicate_high(fd, b, c != 0).unwrap_or(-9);
                    if result >= 0 { self.files.close(b); }
                    result
                }
            }
            // Only the SSH service can allocate the reserved shell socket.
            DUP2 if !stream_writer && (STREAM_FDS.contains(&b) || (!SSH && b == STREAM_BRIDGE_FD)
                || (CONSOLE_ALIAS_BASE..crate::open_files::FILE_FD).contains(&b))
                && SocketStream::index(&self.streams, b).is_none()
                && self.events.kind(b) == EventKind::Other && self.files.status_flags(fd).is_some() =>
            {
                let result = self.files.redirect_low(fd, b, c != 0)?;
                if let Some(alias_entry) = self.descriptors[process].alias_entry(b) { *alias_entry = None; }
                result
            }
            DUP2 => 'duplicate: {
                let pipe = !stream_writer && pipe_inode.is_some();
                // The stream pool is shared, but replacement affects only the
                // caller's descriptor. Poll releases the connection after its last owner.
                let unix = !stream_writer && is_local && self.events.private_port(fd).is_none()
                    && (b < 3 || b == LISTENER || STREAM_FDS.contains(&b));
                let fork_vm = (0..crate::shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK)
                    .any(|w| crate::shared_memory_mappings::guest_memory_layout::fork_vm_table(w) == process);
                let mut flags = c;
                let backing = if unix || (pipe && (b < 3
                    || (crate::event_loop_descriptors::BASE..crate::event_loop_descriptors::FD_LIMIT).contains(&b)
                    || (fork_vm && matches!(b, LISTENER | CLIENT)))) {
                    let result = self.events.duplicate_at(fd, b, c != 0);
                    if result < 0 || fd == b { break 'duplicate result; }
                    if b == listener_fd { Self::release_listener(&mut self.descriptors, &mut self.listener, process); }
                    if let Some(index) = SocketStream::index(&self.streams, b) {
                        self.descriptors[process].streams[index] = None;
                    }
                    if b >= 3 {
                        self.files.close(b);
                        break 'duplicate result;
                    }
                    DescriptorBacking::Event
                } else if !stream_writer && b == 0 && packages.redirect_stdin(fd).is_some() {
                    DescriptorBacking::Package
                } else if !stream_writer && b < 3 && self.files.status_flags(fd).is_some() {
                    self.files.redirect_low(fd, b, false)?;
                    flags |= u64::from(self.files.status_flags(b)?) & !SOCK_CLOEXEC;
                    DescriptorBacking::File
                } else if b < 3 && alias.is_some_and(|alias_entry| alias_entry.description == b) {
                    DescriptorBacking::Console
                } else { break 'duplicate -9; };
                self.descriptors[process].replace_standard(b, Some(StandardDescriptor { backing, flags }),
                    packages, &mut self.files, &mut self.events);
                b as i64
            }
            OPENAT | DUP | FCNTL if event_copy.is_some() => {
                let (source, minimum, cloexec) = event_copy?;
                let standard = (minimum..3).find(|&n| self.descriptors[process].stdio[n as usize].is_none());
                let target = standard.or_else(|| self.descriptors[process].free_alias(minimum, &self.events, &self.files));
                if minimum >= crate::event_loop_descriptors::FD_LIMIT { -22 }
                else if let Some(target) = target {
                    let result = self.events.duplicate_at(source, target, cloexec);
                    if result >= 0 && target < 3 {
                        let flags = if cloexec { SOCK_CLOEXEC } else { 0 };
                        self.descriptors[process].replace_standard(target,
                            Some(StandardDescriptor { backing: DescriptorBacking::Event, flags }), packages,
                            &mut self.files, &mut self.events);
                    }
                    result
                } else { -24 }
            }
            // Stdio owns descriptor flags and closes every backing handle.
            CLOSE if (event_fd || redirected_pipe) && fd >= 3 => self.events.close(fd),
            FCNTL if (redirected_pipe || (fd < 3 && is_local)) && !(fd < 3 && matches!(b, 1 | 2)) =>
                self.events.fcntl(fd, b, c),
            READ if event_fd || redirected_pipe => {
                let credentials = receive_message.then(|| self.events.packet_options(fd)).flatten();
                let overhead = if matches!(credentials, Some((true, Some(_)))) { 32 } else { 0 };
                let mut rights = [0; crate::shared_memory_mappings::guest_memory_layout::RIGHTS_LIMIT];
                let room = if receive_message { ancillary.saturating_sub(overhead + 16) as usize / 4 } else { 0 };
                let count = room.min(rights.len());
                let (used, truncated) = if c == 0 && self.events.packet_options(fd).is_none() {
                    (0, false)
                } else {
                    self.events.take_rights(&mut self.files, packages, fd, receive_cloexec, &mut rights[..count])
                };
                let n = self.events.read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                copied = n.max(0) as usize;
                // The local queue reserves space for this trailer.
                if let (0.., Some((true, Some(pid)))) = (n, credentials) {
                    let data = sender_credentials(pid);
                    self.reply[8 + copied..8 + copied + data.len()].copy_from_slice(&data);
                    copied += data.len();
                }
                for number in &rights[..used] {
                    self.reply[8 + copied..12 + copied].copy_from_slice(&number.to_le_bytes());
                    copied += 4;
                }
                if used != 0 || truncated {
                    self.reply[8 + copied] = used as u8 | if truncated { RIGHTS_TRUNCATED } else { 0 };
                    copied += 1;
                }
                n
            }
            SENDMSG if is_local && c < body.len() as u64 => {
                let (payload, rights) = body.split_at(c as usize);
                let pid = self.process_id(process);
                let n = self.events.send_rights(&mut self.files, packages, fd, payload, pid, rights);
                if n >= 0 { self.notified.fill(true); }
                n
            }
            WRITE if event_fd || redirected_pipe => {
                if c != body.len() as u64 { -22 } else {
                    let n = self.events.write_from(fd, body, self.process_id(process));
                    if n >= 0 { self.notified.fill(true); }
                    n
                }
            }
            READ if standard_file =>
                match self.files.read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]) {
                    Ok(n) => { copied = n; n as i64 }
                    Err(errno) => errno,
                },
            WRITE if standard_file && c == body.len() as u64 =>
                self.files.write(fd, body).map_or_else(|e| e, |n| n as i64),
            CLOSE if standard.is_some() => {
                self.descriptors[process].replace_standard(fd, None, packages, &mut self.files, &mut self.events);
                0
            }
            GETPEERNAME | GETSOCKNAME if inetd_fd && self.streams[0].client.is_none() => {
                return self.wait_or_again(false)
            }
            READ if TLS_CLIENT && fd == 0 => {
                let remaining = &TLS_REQUEST[self.stdin_position..];
                copied = remaining.len().min(c as usize);
                self.reply[8..8 + copied].copy_from_slice(&remaining[..copied]);
                self.stdin_position += copied;
                copied as i64
            }
            READ if (stream_writer && fd == 0) || (!stream_writer && self.has_stream_bridge && fd == STREAM_BRIDGE_FD) => {
                let n = self
                    .stream_bridge
                    .read(stream_writer, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                if n == -11 && stream_writer {
                    return self.wait_or_again(false);
                }
                if n >= 0 {
                    copied = n as usize;
                    self.notified.fill(true);
                }
                n
            }
            WRITE
                if (stream_writer && matches!(fd, 1 | 2))
                    || (!stream_writer && self.has_stream_bridge && fd == STREAM_BRIDGE_FD) =>
            {
                let n = self.stream_bridge.write(stream_writer, body);
                if n == -11 && stream_writer {
                    return self.wait_or_again(false);
                }
                self.notified.fill(true);
                n
            }
            CLOSE | SHUTDOWN if !stream_writer && self.has_stream_bridge && fd == STREAM_BRIDGE_FD => {
                self.stream_bridge.half_close(false);
                self.notified.fill(true);
                0
            }
            LSEEK if pipe_inode.is_some() || is_local || (stream_writer && fd < 3) => -29, // ESPIPE
            _ if stream_writer && !(matches!(nr, GETCWD | PRLIMIT64)
                || fd < 3 && (nr == FCNTL || nr == NEWFSTATAT && body.is_empty() && c == 0x1000)) => -9,
            SOCKET
                if SSH
                    && fd == 2
                    && b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) == 1
                    && matches!(c, 0 | 6)
                    && !self.has_stream_bridge =>
            {
                self.has_stream_bridge = true;
                STREAM_BRIDGE_FD as i64
            }
            SOCKET if SSH => -24,
            CONNECT
                if SSH
                    && self.has_stream_bridge
                    && fd == STREAM_BRIDGE_FD
                    && body.get(..8) == Some(&[2, 0, 0x1f, 0x91, 127, 0, 0, 1]) =>
            {
                self.stream_bridge.attach()
            }
            CONNECT if SSH => -13,
            FCNTL if self.has_stream_bridge && fd == STREAM_BRIDGE_FD => match b {
                1 | 2 | 4 => 0,
                3 => (2 | SOCK_NONBLOCK) as i64,
                _ => -22,
            },
            SETSOCKOPT if b == SOL_SOCKET && c == SO_PASSCRED =>
                self.events.set_passcred(fd, body != [0;4]),
            GETSOCKOPT if b == SOL_SOCKET && c == SO_PASSCRED => {
                if let Some((enabled, _)) = self.events.packet_options(fd) {
                    self.reply[8..12].copy_from_slice(&i32::from(enabled).to_le_bytes());
                    copied = 4;
                    0
                } else { -92 }
            }
            GETSOCKOPT => {
                let socket = is_local || (fd == listener_fd && self.listener != ListenerState::Closed && owns_listener)
                    || (fd == STREAM_BRIDGE_FD && self.has_stream_bridge)
                    || self.streams.get(index).is_some_and(|stream| stream.client.is_some() && self.descriptors[process].owns(index));
                match (b, c) {
                    (SOL_SOCKET, SO_TYPE | SO_ERROR | SO_ACCEPTCONN) if !socket => -9,
                    (SOL_SOCKET, SO_TYPE | SO_ERROR | SO_ACCEPTCONN) => {
                        let value: i32 = if c == SO_TYPE { if self.events.packet_options(fd).is_some() { 5 } else { 1 } }
                            else if c == SO_ACCEPTCONN { i32::from(self.events.local_listening(fd) || (fd == listener_fd && self.listener == ListenerState::Listening)) }
                            else if matches!(state, LocalConnectionState::Connecting(_)) { 115 }
                            else if matches!(state, LocalConnectionState::Refused) { 111 }
                            else if native { 0 }
                            else if outbound && self.streams[DIAL_STREAM_INDEX].tcp.reusable() { 111 }
                            else { 0 }; // SO_ERROR
                        self.reply[8..12].copy_from_slice(&value.to_le_bytes());
                        copied = 4;
                        0
                    }
                    _ => -92,
                }
            }
            SELECT if body.len() % 16 != 0 || body.len() > 2 * (FD_SET_BYTES - 8) => -22,
            SELECT => {
                let accept_ready = self.pending_accept().is_some();
                let tail = body.len() / 2;
                let width = (8 + tail).max(SELECT_MIN_BYTES);
                let mut requested: SelectSets = [[0; FD_SET_BYTES]; 2];
                for (index, low) in [fd, b].into_iter().enumerate() {
                    requested[index][..8].copy_from_slice(&low.to_le_bytes());
                    requested[index][8..8 + tail].copy_from_slice(&body[index * tail..][..tail]);
                }
                let mut invalid = false;
                let mut n = 0;
                self.reply[8..8 + 2 * width].fill(0);
                'sets: for byte in 0..width {
                    let read = requested[0][byte];
                    let write = requested[1][byte];
                    let mut watched = read | write;
                    while watched != 0 {
                        let shift = watched.trailing_zeros();
                        let i = (byte * 8) as u64 + u64::from(shift);
                        let bit = 1u8 << shift;
                        watched &= !bit;
                        let state = if let Some(state) = self.files.fifo_readiness(i).or_else(|| self.events.readiness(i)) {
                            state
                        } else if !SSH && matches!(i, 1 | 2) {
                            4 // Console output is always writable.
                        } else if TLS_CLIENT && i == 0 {
                            1
                        } else if i == listener_fd && owns_listener && matches!(self.listener, ListenerState::Created | ListenerState::Bound) {
                            // A full loopback backlog leaves the socket open for a retry.
                            0
                        } else if i == listener_fd && owns_listener && self.listener == ListenerState::Listening {
                            u32::from(accept_ready)
                        } else if i == listener_fd && owns_listener && self.listener == ListenerState::Dialing {
                            self.streams[DIAL_STREAM_INDEX].readiness()
                        } else if let Some(stream) = self.descriptors[process].stream(&self.streams, i) {
                            stream.readiness()
                        } else if SSH && i <= 1 {
                            let tcp = &self.streams[0].tcp;
                            u32::from(tcp.readable()) | (u32::from(tcp.writable() != 0) * 4)
                        } else if self.has_stream_bridge && i == STREAM_BRIDGE_FD {
                            self.stream_bridge.ready()
                        } else {
                            invalid = true;
                            break 'sets;
                        };
                        if state & (1 | 8 | 16) != 0 && read & bit != 0 {
                            self.reply[8 + byte] |= bit;
                            n += 1;
                        }
                        if state & 4 != 0 && write & bit != 0 {
                            self.reply[8 + width + byte] |= bit;
                            n += 1;
                        }
                    }
                }
                if invalid {
                    -9
                } else {
                    if n == 0 && !self.deadline_reached(c) {
                        return self.wait_or_again(false);
                    }
                    copied = 2 * width;
                    n
                }
            }
            POLL if body.len() % POLLFD_BYTES != 0 => -22,
            POLL => {
                let accept_ready = self.pending_accept().is_some();
                let count = body.len() / POLLFD_BYTES;
                let mut hits = 0;
                for (i, entry) in body.as_chunks::<POLLFD_BYTES>().0.iter().enumerate() {
                    let spec = u64::from_le_bytes(*entry);
                    let target = spec as i32;
                    let requested = (spec >> 32) as u16;
                    let state = if target < 0 {
                        0
                    } else if let Some(state) = self.files.fifo_readiness(target as u64).or_else(|| self.events.readiness(target as u64)) {
                        state
                    } else if self.files.status_flags(target as u64).is_some() || packages.lookup(target as u64).is_some() {
                        1 | 4 // Regular file I/O can proceed immediately, including reads at EOF.
                    } else if target as u64 == listener_fd && owns_listener && self.listener == ListenerState::Listening {
                        u32::from(accept_ready)
                    } else if target as u64 == listener_fd && owns_listener && self.listener == ListenerState::Dialing {
                        let tcp = &self.streams[DIAL_STREAM_INDEX].tcp;
                        if !matches!(self.streams[DIAL_STREAM_INDEX].native, LocalConnectionState::Inactive) { self.streams[DIAL_STREAM_INDEX].readiness() }
                        else if tcp.stream_id().is_some() {
                            u32::from(tcp.readable()) | (u32::from(tcp.writable() != 0) * 4)
                        } else if tcp.reusable() {
                            8 | 16
                        } else {
                            0
                        }
                    } else if let Some(stream) = self.descriptors[process].stream(&self.streams, target as u64) {
                        stream.readiness()
                    } else {
                        32 // POLLNVAL
                    };
                    let ready = state as u16 & (requested | 8 | 16 | 32);
                    hits += i64::from(ready != 0);
                    self.reply[8 + i * 2..10 + i * 2].copy_from_slice(&ready.to_ne_bytes());
                }
                if hits == 0 && !self.deadline_reached(c) {
                    return self.wait_or_again(false);
                }
                copied = 2 * count;
                hits
            }
            CONNECT if (fd == listener_fd && !outbound && !extra && !owns_listener) || ((fd == DIAL_FD || extra) && !self.descriptors[process].owns(dial)) => -9,
            CONNECT
                if ((fd == listener_fd && self.listener == ListenerState::Created) || ((fd == DIAL_FD || extra) && self.streams[dial].client == Some(0)))
                    && body.len() == 16
                    && body[..2] == [2, 0] => 'connect: {
                let ip: [u8; 4] = body[4..8].try_into().ok()?;
                let port = u16::from_be_bytes([body[2], body[3]]);
                let route = [StreamGrant::First, StreamGrant::Second].into_iter()
                    .find(|g| !(crate::ethernet_ipv4_udp::LOOPBACK_SERVER && !SEPARATE_LISTENER && matches!(g, StreamGrant::First))
                        && g.endpoint() == Some((ip, port)));
                // An exact peer grant takes precedence over service-local listeners.
                let direct = route.is_some();
                if !direct {
                    if crate::event_loop_descriptors::PRIVATE_INET && ip == crate::ethernet_ipv4_udp::LOOPBACK && port != LISTEN_PORT {
                        break 'connect self.loopback_socket(process, fd, crate::event_loop_descriptors::LoopbackOperation::Connect(port));
                    }
                    if TcpServer::local_address(ip) {
                        if self.listener != ListenerState::Listening || port != LISTEN_PORT {
                            break 'connect -111;
                        }
                    } else if [crate::ethernet_ipv4_udp::STREAM_PEER, crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER].contains(&Some(ip)) {
                        break 'connect -111;
                    } else if crate::ethernet_ipv4_udp::STREAM_PEER.is_some() {
                        break 'connect -101;
                    }
                }
                let dial = if INDEPENDENT_DIALS && fd == listener_fd && self.streams[dial].client.is_some() {
                    let Some(i) = self.spare_dial() else { break 'connect -24; };
                    i
                } else { dial };
                if let Some(grant) = route {
                    let state = self.connect_local(grant, dial);
                    if matches!(state, LocalConnectionState::Refused) { break 'connect -111; }
                    if matches!(state, LocalConnectionState::Connecting(_)) {
                        let nonblocking = if fd == listener_fd { self.listener_nonblocking }
                            else { self.streams[dial].nonblocking };
                        if !nonblocking { return self.wait_or_again(false); }
                    }
                    self.streams[dial].native = state;
                } else {
                    if extra { break 'connect -101; }
                    self.streams[dial].tcp.dial(ip, port, b);
                }
                self.streams[dial].client = Some(1);
                if fd == listener_fd {
                    self.descriptors[process].streams[dial] = self.descriptors[process].listener;
                    self.streams[dial].nonblocking = self.listener_nonblocking;
                    if INDEPENDENT_DIALS && direct {
                        // Transfer the provisional descriptor to its stream. The
                        // published port remains available for a later bind.
                        self.streams[dial].fd = fd;
                        self.streams[dial].outgoing = true;
                        Self::release_listener(&mut self.descriptors, &mut self.listener, process);
                        self.listener_fd = LISTENER;
                    } else {
                        self.listener = ListenerState::Dialing;
                    }
                }
                if direct {
                    break 'connect if matches!(self.streams[dial].native, LocalConnectionState::Connecting(_)) { -115 } else { 0 };
                }
                self.dial_completion_pending = self.streams[dial].nonblocking;
                if self.dial_completion_pending {
                    -115
                } else {
                    self.call_len = HEADER;
                    return self.wait_or_again(false);
                }
            }
            CONNECT if matches!(state, LocalConnectionState::Connecting(_)) => -114,
            CONNECT if matches!(state, LocalConnectionState::Refused) => -111,
            CONNECT if native => -106,
            CONNECT if outbound && !self.streams[DIAL_STREAM_INDEX].nonblocking && body.is_empty() => {
                let tcp = &self.streams[DIAL_STREAM_INDEX].tcp;
                if tcp.stream_id().is_some() { 0 }
                else if tcp.reusable() { -111 }
                else { return self.wait_or_again(false); }
            }
            CONNECT if outbound && body.len() == 16 && body[..2] == [2, 0] => {
                let tcp = &self.streams[DIAL_STREAM_INDEX].tcp;
                if tcp.connecting() { -114 } // EALREADY
                else if tcp.stream_id().is_some() {
                    if core::mem::take(&mut self.dial_completion_pending) { 0 } else { -106 }
                } else { -111 }
            }
            CONNECT => -22,
            // Loopback clients configure keepalive before connect. A peer
            // grant has no wire path to probe, even while the dial is pending.
            SETSOCKOPT if matches!((b, c), (SOL_SOCKET, SO_KEEPALIVE)
                | (IPPROTO_TCP, TCP_KEEPIDLE | TCP_KEEPINTVL)) => {
                let pending = crate::ethernet_ipv4_udp::LOOPBACK_CLIENT
                    && crate::ethernet_ipv4_udp::STREAM_PEER.is_some()
                    && ((fd == listener_fd && owns_listener && self.listener == ListenerState::Created)
                        || self.streams.get(index).is_some_and(|s| s.client == Some(0)
                            && self.descriptors[process].owns(index)));
                if !pending && !native && !matches!(state, LocalConnectionState::Connecting(_))
                    && self.events.private_port(fd).is_none() { -92 }
                else if b == SOL_SOCKET { 0 }
                else {
                    let seconds = i32::from_ne_bytes(body.try_into().ok()?);
                    if (1..=32767).contains(&seconds) { 0 } else { -22 }
                }
            }
            // Closed ports are immediately reusable and writes are sent immediately.
            SETSOCKOPT if matches!((b, c), (SOL_SOCKET, SO_REUSEADDR) | (IPPROTO_TCP, TCP_NODELAY)) => {
                if self.events.private_port(fd).is_some()
                    || fd == listener_fd && owns_listener && self.listener != ListenerState::Closed
                    || self.streams.get(index).is_some_and(|s| s.client.is_some() && self.descriptors[process].owns(index))
                { 0 } else { -9 }
            }
            SETSOCKOPT => -92,
            GETDENTS64 => {
                use crate::open_descriptions::DescriptorPool;
                let pids: Option<[u32; PROCESS_TABLES]> = (self.files.directory_name(fd) == Some(b"/proc"))
                    .then(|| core::array::from_fn(|table| self.process_id(table)));
                let mut aliases = packages.descriptor_numbers();
                aliases.sort_unstable();
                let end = crate::open_files::HIGH_FILE_FDS.end;
                let descriptors = (0..end).chain(aliases.into_iter().filter(|&n| n >= end))
                    .map(|n| (n, self.descriptors[process].contains(n, listener_fd, &self.streams)
                        || self.events.descriptor_flag(n).is_some() || packages.cloexec(n).is_some()));
                match self
                    .files
                    .directory_entries(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)], self.events.named_paths(), descriptors, pids.as_ref().map_or(&[], |ids| ids.as_slice()))
                {
                    Ok(n) => {
                        copied = n;
                        n as i64
                    }
                    Err(e) => e,
                }
            }
            FCNTL if matches!(b, 0 | 1030) && self.files.status_flags(fd).is_some() =>
                self.files.duplicate(fd, c, b == 1030),
            DUP if self.files.status_flags(fd).is_some() => self.files.duplicate(fd, 0, false),
            DUP | FCNTL if (!SSH || fd == 2) && !crate::shared_memory_mappings::guest_memory_layout::FILE_RECOVERY_TEST
                && (matches!(fd, 1 | 2) || (fd == 0 && !TLS_CLIENT && packages.lookup(fd).is_none() && pipe_inode.is_none() && self.files.status_flags(fd).is_none()))
                && (nr == DUP || matches!(b, 0 | 1030)) => {
                let minimum = if nr == DUP { 0 } else { c };
                if minimum >= crate::event_loop_descriptors::FD_LIMIT { -22 }
                else if let Some(target) = self.descriptors[process].free_alias(minimum, &self.events, &self.files) {
                    *self.descriptors[process].alias_entry(target)? = Some(DescriptorEntry { description: fd, cloexec: nr == FCNTL && b == 1030 });
                    target as i64
                } else { -24 }
            }
            DUP => -9,
            CLOSE if alias.is_some() => { *self.descriptors[process].alias_entry(fd)? = None; 0 }
            FCNTL if alias.is_some() && b == 1 => i64::from(alias?.cloexec),
            FCNTL if alias.is_some() && b == 2 => {
                self.descriptors[process].alias_entry(fd)?.as_mut()?.cloexec = c & 1 != 0;
                0
            }
            FCNTL if fd <= 2 && self.descriptors[process].stdio[fd as usize].is_none() => -9,
            FCNTL if fd <= 2 => {
                let flags = &mut self.descriptors[process].stdio[fd as usize].as_mut()?.flags;
                match b {
                    1 => i64::from(*flags & SOCK_CLOEXEC != 0),
                    2 => {
                        *flags = (*flags & !SOCK_CLOEXEC) | ((c & 1) * SOCK_CLOEXEC);
                        0
                    }
                    3 => self.files.status_flags(fd).map_or_else(|| i64::from(fd != 0), |value| i64::from(value & !0x800))
                        | (*flags & SOCK_NONBLOCK) as i64,
                    4 => {
                        *flags = (*flags & !SOCK_NONBLOCK) | (c & SOCK_NONBLOCK);
                        0
                    }
                    _ => -22,
                }
            }
            EPOLL_CREATE1 => self.events.create(fd),
            EVENTFD2 => self.events.counter(fd, b),
            SOCKETPAIR if fd != 1 || c != 0 => -97,
            PIPE2 | SOCKETPAIR => match if nr == PIPE2 { self.events.pipe(b) } else { self.events.socket_pair(b) } {
                Ok(fds) => {
                    for (dst, fd) in self.reply[8..16].chunks_exact_mut(4).zip(fds) {
                        dst.copy_from_slice(&fd.to_le_bytes())
                    }
                    copied = 8;
                    0
                }
                Err(e) => e,
            },
            EPOLL_CTL => self.events.ctl(
                fd,
                b,
                c,
                body,
                console_output(c) || (c == listener_fd && owns_listener && self.listener != ListenerState::Closed)
                    || self.descriptors[process].stream(&self.streams, c).is_some(),
            ),
            EPOLL_PWAIT if !(1..=i32::MAX as u64).contains(&b) => -22,
            EPOLL_PWAIT => {
                let accept_ready = self.pending_accept().is_some();
                let count = (b as usize).min(LIMIT / EPOLL_EVENT_BYTES);
                let n = self.events.wait(
                    fd,
                    &mut self.reply[8..8 + count * EPOLL_EVENT_BYTES],
                    |target| {
                        if console_output(target) { return 4; } // EPOLLOUT
                        if target == listener_fd && owns_listener {
                            return if self.listener == ListenerState::Dialing { self.streams[DIAL_STREAM_INDEX].readiness() } else { u32::from(accept_ready) };
                        }
                        self.descriptors[process].stream(&self.streams, target).map_or(0, SocketStream::readiness)
                    },
                );
                if n == 0 && !self.deadline_reached(c) {
                    return self.wait_or_again(false);
                }
                if n > 0 {
                    copied = n as usize * EPOLL_EVENT_BYTES;
                }
                n
            }
            FCNTL if packages.lookup(fd).is_some() => {
                let cloexec = packages.cloexec(fd)?;
                match b {
                    1 => i64::from(cloexec),
                    2 if c <= 1 => { packages.set_cloexec(fd, c != 0)?; 0 }
                    3 => 0x8000, // O_RDONLY | O_LARGEFILE on x86-64
                    4 if c == 0 => 0, // F_SETFL(O_RDONLY) clears mutable status flags.
                    _ => -22,
                }
            }
            FCNTL if matches!(b,5|6) && body.len() == FLOCK_BYTES => {
                let mut lock = <[u8; FLOCK_BYTES]>::try_from(body).ok()?;
                let ret = self.files.record_lock(fd, b == 5, &mut lock);
                #[cfg(linux_diagnostic)]
                if crate::shared_memory_mappings::guest_memory_layout::FILE_LOCK_CONTENTION_TEST && self.endpoint_index == 2 && b == 6 && ret == -11 &&
                    self.writer_holds_lock {
                    self.files.select_process(3)?;
                    self.files.drop_process_files();
                    self.files.select_process(self.endpoint_index)?;
                    self.writer_holds_lock = false;
                    Self::retire_writer();
                }
                if ret == 0 && b == 5 {
                    self.reply[8..8+FLOCK_BYTES].copy_from_slice(&lock);
                    copied = FLOCK_BYTES;
                }
                ret
            }
            FCNTL if event_fd => self.events.fcntl(fd, b, c),
            FCNTL if b == 3 && (redirected_file || (crate::open_files::FILE_FD..crate::shared_memory_mappings::guest_memory_layout::PACKAGE_FD).contains(&fd) || crate::open_files::HIGH_FILE_FDS.contains(&fd)) =>
                self.files.status_flags(fd).map_or(-9, i64::from),
            FCNTL if matches!(b, 3 | 4) => {
                let mode = if fd == listener_fd && !outbound && self.listener != ListenerState::Closed {
                    Some(&mut self.listener_nonblocking)
                } else {
                    self.streams
                        .get_mut(index)
                        .filter(|s| s.client.is_some() && self.descriptors[process].owns(index))
                        .map(|s| &mut s.nonblocking)
                };
                match (mode, b) {
                    (Some(flag), 3) => (2 | if *flag { SOCK_NONBLOCK } else { 0 }) as i64,
                    (Some(flag), 4) if c & !(SOCK_NONBLOCK | 0x8000 | 3) == 0 => {
                        *flag = c & SOCK_NONBLOCK != 0;
                        0
                    }
                    (None, _) => -9,
                    _ => -22,
                }
            }
            FCNTL if !matches!(b, 1 | 2) => -22,
            GETCWD if self.files.directory().is_empty() => -2,
            GETCWD if c <= self.files.directory().len() as u64 => -34,
            GETCWD => {
                let directory = self.files.directory();
                copied = directory.len() + 1;
                self.reply[8..8 + directory.len()].copy_from_slice(directory);
                self.reply[8 + directory.len()] = 0;
                copied as i64
            }
            PRLIMIT64 => match resource_limit(fd, b, c, body) {
                Ok(Some(limits)) => {
                    self.reply[8..16].copy_from_slice(&limits[0].to_le_bytes());
                    self.reply[16..24].copy_from_slice(&limits[1].to_le_bytes());
                    copied = RLIMIT_BYTES;
                    0
                }
                Ok(None) => 0,
                Err(errno) => errno,
            },
            FCNTL => {
                let flag = if file_fd {
                    self.files.cloexec(fd)
                } else if fd == listener_fd && self.listener != ListenerState::Closed {
                    self.descriptors[process].listener.as_mut()
                } else {
                    self.descriptors[process].streams.get_mut(index).and_then(Option::as_mut)
                };
                match (flag, b) {
                    (Some(flag), 1) => i64::from(*flag),
                    (Some(flag), 2) => {
                        *flag = c & 1 != 0;
                        if fd == listener_fd && self.listener == ListenerState::Dialing {
                            self.descriptors[process].streams[DIAL_STREAM_INDEX] = Some(c & 1 != 0);
                        }
                        0
                    }
                    (None, _) => -9,
                    _ => -22,
                }
            }
            FLOCK => {
                let (result, released) = self.files.flock(fd, b);
                if released { self.notified.fill(true); }
                if result == -11 && b & 4 == 0 { return self.wait_or_again(false); }
                result
            }
            FSYNC | FDATASYNC => self.files.sync(fd),
            FCHOWN => self.files.fchown(fd, b as u32, c as u32),
            FCHMOD => self.files.fchmod(fd, b as u32),
            FALLOCATE => self.files.allocate(fd, b as i64, c as i64),
            MAP_TMPFS if body.is_empty() => self.files.map_file(self.endpoint_index, fd, b as usize, c, |page| {
                SharedMappings::socket_endpoint(page % SOCKET_ENDPOINTS).socket_control()
                    .mapped_files[page / SOCKET_ENDPOINTS].load(core::sync::atomic::Ordering::Acquire) != 0
            }),
            FTRUNCATE => self.files.truncate(fd, b),
            SYMLINK => self.files.symlink(body, &self.events),
            RENAME => self.files.rename(body, &self.events),
            UNLINKAT if fd as i32 != -100 => -9,
            UNLINKAT if c == 0x200 => {
                let result = self.files.remove_directory(body, &self.events);
                if result == 0 {
                    use crate::shared_memory_mappings::guest_memory_layout::{fork_vm_endpoint_index, fork_vm_table};
                    for fork_vm in 0..self.fork_vm_generations.len() {
                        if self.files.process_directory(fork_vm_table(fork_vm)).is_none() {
                            SharedMappings::socket_endpoint(fork_vm_endpoint_index(fork_vm)).own.publish_exec_cwd(b"");
                        }
                    }
                }
                result
            }
            UNLINKAT if c != 0 => -22,
            UNLINKAT | UNLINK => self.events.unix_unlink(body).unwrap_or_else(|| self.files.unlink(body)),
            SCRIPT_HEADER => match self.files.script_header(body, &mut self.reply[8..8 + SCRIPT_BYTES.min(LIMIT)]) {
                Ok(n) => { copied = n; n as i64 }
                Err(errno) => errno,
            },
            FACCESSAT2 => self.files.access(fd, body, c),
            CHDIR | FCHDIR => {
                let result = if nr == CHDIR { self.files.change_directory(body) }
                    else { self.files.change_directory_fd(fd) };
                if result == 0 {
                    use crate::shared_memory_mappings::guest_memory_layout::{fork_vm_endpoint_index, fork_vm_table};
                    if let Some(fork_vm) = (0..self.fork_vm_generations.len()).find(|&w| fork_vm_table(w) == process) {
                        SharedMappings::socket_endpoint(fork_vm_endpoint_index(fork_vm)).own.publish_exec_cwd(self.files.directory());
                    }
                }
                result
            }
            MKDIR => self.files.mkdir(body, b as u32),
            PREAD => match self
                .files
                .pread(fd, b, &mut self.reply[8..8 + (c as usize).min(LIMIT)])
            {
                Ok(n) => {
                    copied = n;
                    n as i64
                }
                Err(e) => e,
            },
            PWRITE if c == body.len() as u64 => {
                #[cfg(linux_diagnostic)]
                let interrupt = crate::shared_memory_mappings::guest_memory_layout::FILE_RECOVERY_TEST && self.endpoint_index == 3
                    && self.files.journaled_overwrite(fd, b, body);
                let result = self.files.pwrite(fd, b, body);
                #[cfg(linux_diagnostic)]
                if interrupt && result == Ok(body.len()) {
                    // The first changed existing database page reached RAM with
                    // a hot journal. Model process death before returning to SQLite.
                    self.files.drop_process_files();
                    self.call_len = 0;
                    Self::retire_writer();
                    return None;
                }
                result.map_or_else(|e| e, |n| n as i64)
            }
            WRITE if file_fd && c == body.len() as u64 => {
                self.files.write(fd, body).map_or_else(|e| e, |n| n as i64)
            }
            READLINK if c == 0 => -22,
            READLINK => {
                let target = body.strip_prefix(b"/proc/").and_then(|rest| {
                    let slash = rest.iter().position(|&b| b == b'/')?;
                    let table = self.proc_table(process, &rest[..slash])?;
                    Some((table, &rest[slash + 1..]))
                }).and_then(|(table, suffix)| {
                    if suffix == b"exe" {
                        use core::sync::atomic::Ordering::Acquire;
                        let fork_vm = Self::exec_fork_vm(&self.fork_vm_generations, table)?;
                        let page = SharedMappings::socket_endpoint(guest_memory_layout::fork_vm_endpoint_index(fork_vm)).socket_control();
                        let program = page.fork_vm_program.load(Acquire);
                        if page.fork_generation.load(Acquire) != self.fork_vm_generations[fork_vm] { return None; }
                        return Some((self.files.program_path(program)?, false));
                    }
                    if suffix == b"cwd" { return self.files.cwd_link(table); }
                    let number = suffix.strip_prefix(b"fd/")?;
                    let fd = if number == b"0" { 0 } else { positive_decimal(number)? };
                    self.files.descriptor_path(table, u64::from(fd))
                });
                if let Some((path, deleted)) = target {
                    let suffix: &[u8] = if deleted { b" (deleted)" } else { b"" };
                    copied = (path.len() + suffix.len()).min(c as usize).min(LIMIT);
                    let n = path.len().min(copied);
                    self.reply[8..8 + n].copy_from_slice(&path[..n]);
                    self.reply[8 + n..8 + copied].copy_from_slice(&suffix[..copied - n]);
                    copied as i64
                } else {
                    match self.files.link_target(body, &mut self.reply[8..8 + (c as usize).min(LIMIT)]) {
                        Some(n) => { copied = n; n as i64 }
                        None => self.files.readlink(body),
                    }
                }
            }
            UTIMENSAT if timed_path && times.is_empty() => -22,
            UTIMENSAT if timed_path && fd as i32 != -100 => -9,
            UTIMENSAT if timed_path => self.files.update_file_time(fd, Some(body), times),
            UTIMENSAT if b == 0 => self.files.update_file_time(fd, None, body),
            UTIMENSAT => -22,
            UMASK => self.files.umask(fd as u32),
            LSEEK => {
                let package_descriptors = &packages;
                if let Some((index, pos)) = package_descriptors.lookup(fd) {
                    match self.files.package_seek_position(index, pos, b as i64, c) {
                        Ok(end) if package_descriptors.reposition(fd, index, pos, end).is_some() => i64::from(end),
                        Ok(_) => -11,
                        Err(err) => err,
                    }
                } else {
                    self.files.seek(fd, b as i64, c)
                }
            }
            #[cfg(linux_diagnostic)]
            OPENAT | NEWFSTATAT if crate::shared_memory_mappings::guest_memory_layout::FILE_LOCK_CONTENTION_TEST && self.endpoint_index == 3 && body == b"/hold" => {
                // Withhold this reply so the writer stays alive holding its transaction.
                self.writer_holds_lock = true;
                #[cfg(not(test))]
                SharedMappings::signal(crate::shared_memory_mappings::guest_memory_layout::CONTENTION_READER_SIGNAL);
                self.call_len = 0;
                return None;
            }
            OPENAT if body.starts_with(b"/proc/") && body.ends_with(b"/stat") => {
                let table = body.strip_prefix(b"/proc/").and_then(|p| p.strip_suffix(b"/stat"))
                    .and_then(|name| self.proc_table(process, name));
                match table {
                    Some(i) => self.files.open_process_stat(self.process_id(i), self.descriptors[i].parent_pid, c),
                    None => -2,
                }
            }
            OPENAT if guest_memory_layout::LAUNCH.has_fork_pool() && body.starts_with(b"/proc/") && body.ends_with(b"/cmdline") => {
                let index = body.strip_prefix(b"/proc/").and_then(|p| p.strip_suffix(b"/cmdline"))
                    .and_then(|name| self.proc_table(process, name))
                    .and_then(|table| Self::exec_fork_vm(&self.fork_vm_generations, table).map(|_| self.process_id(table)))
                    .and_then(guest_memory_layout::command_index);
                match index {
                    None => -2,
                    Some(_) if c & !(SOCK_CLOEXEC | 0x8000) != 0 => -13,
                    Some(index) => packages.open(index as u64, c & SOCK_CLOEXEC != 0).map_or(-24, |fd| fd as i64),
                }
            }
            OPENAT => match process_maps_open(self.process_id(process), fd, body, c)
                .or_else(|| self.files.package_open(fd, body, c)) {
                Some(Ok(index)) => packages.open(index, c & SOCK_CLOEXEC != 0).map_or(-24, |fd| fd as i64),
                Some(Err(errno)) => errno,
                None => self.files.create_temp(fd, body, c, b as u32).unwrap_or_else(|| self.files.open(fd, body, c)),
            },
            NEWFSTATAT => {
                let pid = self.process_id(process);
                let out = &mut self.reply[8..8 + STAT_BYTES];
                use crate::open_descriptions::DescriptorPool;
                // Follow numeric proc links through the caller's live fd table.
                let target = body.strip_prefix(b"/proc/self/fd/")
                    .filter(|s| matches!(c, 0 | 0x100) && s.iter().all(u8::is_ascii_digit))
                    .and_then(|s| core::str::from_utf8(s).ok()?.parse::<u16>().ok()).map(u64::from);
                let nofollow = c == 0x100;
                let (fd, body, c) = target.map_or((fd, body, c), |n| (n, &[][..], 0x1000));
                let table = &self.descriptors[process];
                let native = table.contains(fd, listener_fd, &self.streams);
                let event = self.events.descriptor_flag(fd).is_some();
                let ret = match packages.lookup(fd) {
                    None if target.is_some() && !native && !event && self.files.descriptor_flag(fd).is_none() => -2,
                    _ if target.is_some() && nofollow =>
                        crate::open_files::OpenFiles::write_stat(out, 5, 0x10000 + fd, 0o120700, 0),
                    // A task directory has one subdirectory per live thread.
                    _ if matches!(body, b"/proc/self/task" | b"/proc/self/task/") && matches!(c, 0 | 0x100) => {
                        let status = crate::open_files::OpenFiles::write_stat(out, 5, pid as u64, 0o40555, 0);
                        out[16..24].copy_from_slice(&(2 + u64::from(b as u32)).to_ne_bytes());
                        status
                    }
                    Some((index, _)) if body.is_empty() && c == 0x1000 => {
                        if index >= guest_memory_layout::CMDLINE_BASE { crate::open_files::OpenFiles::process_maps_stat(out) }
                        else { self.files.package_stat(index as u64, out) }
                    }
                    Some(_) => -22,
                    None if target.is_some() && event => match self.events.kind(fd) {
                        EventKind::Pipe(inode) => crate::open_files::OpenFiles::pipe_stat(inode, out),
                        EventKind::Local => crate::open_files::OpenFiles::write_stat(out, 5, fd, 0o140600, 0),
                        EventKind::Other => crate::open_files::OpenFiles::write_stat(out, 5, fd, 0o600, 0),
                    },
                    None if target.is_some() && native && fd >= 3 => {
                        let socket = fd == listener_fd || table.stream(&self.streams, fd).is_some();
                        crate::open_files::OpenFiles::write_stat(out, 5, fd, if socket { 0o140600 } else { 0o10600 }, 0)
                    }
                    None if body.is_empty() && c == 0x1000 && ((crate::event_loop_descriptors::BASE..crate::event_loop_descriptors::FD_LIMIT).contains(&fd) || pipe_inode.is_some()) =>
                        pipe_inode.map_or(-9, |inode| crate::open_files::OpenFiles::pipe_stat(inode, out)),
                    None if pipe.is_some() && c == 0 =>
                        crate::open_files::OpenFiles::pipe_stat(self.events.pipe_inode(pipe?)?, out),
                    None => self.files.stat(fd, body, c, out),
                };
                if ret == 0 {
                    copied = STAT_BYTES;
                }
                ret
            }
            CLOSE if packages.lookup(fd).is_some() => {
                local_close = true;
                if packages.close(fd) { 0 } else { -9 }
            }
            CLOSE if file_fd => {
                local_close = self.files.directory_name(fd).is_some();
                self.files.close(fd)
            }
            READ if file_fd => {
                match self
                    .files
                    .read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)])
                {
                    Ok(n) => {
                        copied = n;
                        n as i64
                    }
                    Err(e) => e,
                }
            }
            WRITE if matches!(fd, 1 | 2) && body.len() as u64 == c => {
                #[cfg(linux_diagnostic)]
                {
                    if TLS_CLIENT && fd == 1 {
                        // Compare the complete s_client stdout, including its HTTP header.
                        const HEADER: &[u8] = b"HTTP/1.0 200 ok\r\nContent-type: text/plain\r\n\r\n";
                        for &byte in body {
                            let offset = self.tls_output.0;
                            let expected = HEADER.get(offset).copied().or_else(|| {
                                let i = offset.checked_sub(HEADER.len())?;
                                (i < 128 * 1024).then(|| ((i / 4) as u32).wrapping_mul(0x9e3779b1).to_le_bytes()[i % 4])
                            });
                            self.tls_output.1 &= expected == Some(byte);
                            self.tls_output.0 = offset.saturating_add(1);
                        }
                    }
                    if fd == 2 {
                        let available = &STARTUP_STDERR[self.startup_stderr_len..];
                        let n = available.len().min(body.len());
                        for (dst, &byte) in available.iter().zip(body) { dst.store(byte, Relaxed); }
                        self.startup_stderr_len += n;
                    }
                    let stream = (fd - 1) as usize;
                    for &byte in body {
                        if self.console_len[stream] == 256 {
                            self.console[stream].copy_within(1.., 0);
                            self.console_len[stream] -= 1;
                        }
                        self.console[stream][self.console_len[stream]] = byte;
                        self.console_len[stream] += 1;
                    }
                }
                body.len() as i64
            }
            SOCKET
                if fd != 2 || b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) != 1 || !matches!(c, 0 | 6) =>
            {
                -97
            }
            SOCKET if matches!(self.listener, ListenerState::Listening | ListenerState::Dialing)
                || (crate::ethernet_ipv4_udp::LOOPBACK_CLIENT && self.listener == ListenerState::Created) => {
                if let Some((stream_index, number)) = self.outbound_socket() {
                    if stream_index != DIAL_STREAM_INDEX { self.events.forget(number); }
                    let stream = &mut self.streams[stream_index];
                    stream.fd = number;
                    stream.outgoing = stream_index != DIAL_STREAM_INDEX;
                    if stream_index == DIAL_STREAM_INDEX { stream.tcp = TcpServer::new(0); }
                    stream.client = Some(0);
                    stream.nonblocking = b & SOCK_NONBLOCK != 0;
                    self.descriptors[process].streams[stream_index] = Some(b & SOCK_CLOEXEC != 0);
                    number as i64
                } else { -24 }
            }
            SOCKET if self.listener != ListenerState::Closed => -24,
            SOCKET => 'open: {
                let occupied = |fd| SocketStream::index(&self.streams, fd).is_some();
                let listener_fd = if self.events.kind(LISTENER) != EventKind::Other || occupied(LISTENER) {
                    let Some(fd) = self.events.free_socket_number(occupied) else { break 'open -24; };
                    fd
                } else { LISTENER };
                self.listener_fd = listener_fd;
                self.events.forget(listener_fd);
                self.listener = ListenerState::Created;
                self.bound_loopback = false;
                self.listener_nonblocking = b & SOCK_NONBLOCK != 0;
                self.descriptors[process].listener = Some(b & SOCK_CLOEXEC != 0);
                listener_fd as i64
            }
            BIND if crate::event_loop_descriptors::PRIVATE_INET && c == 16 && body.len() == 16
                && ((fd == listener_fd && self.listener == ListenerState::Created)
                    || ((fd == DIAL_FD || extra) && self.streams[dial].client == Some(0)))
                && body[..2] == [2, 0] && body[4..8] == crate::ethernet_ipv4_udp::LOOPBACK
                && body[2..4] != LISTEN_PORT.to_be_bytes() => {
                let port = u16::from_be_bytes([body[2], body[3]]);
                self.loopback_socket(process, fd, crate::event_loop_descriptors::LoopbackOperation::Bind(port))
            }
            BIND | LISTEN | ACCEPT if fd != listener_fd || self.listener == ListenerState::Closed => -9,
            BIND if self.listener != ListenerState::Created || c != 16 || body.len() != 16 => -22,
            BIND if body[..2] != [2, 0] || body[2..4] != LISTEN_PORT.to_be_bytes()
                || !(body[4..8] == [0; 4] || !crate::ethernet_ipv4_udp::LOOPBACK_SERVER && body[4..8] == crate::ethernet_ipv4_udp::ADDRESS
                    || crate::ethernet_ipv4_udp::SHARED_LOOPBACK && body[4..8] == crate::ethernet_ipv4_udp::LOOPBACK) =>
            {
                -99
            }
            BIND => {
                self.bound_loopback = body[4..8] == crate::ethernet_ipv4_udp::LOOPBACK;
                self.listener = ListenerState::Bound;
                0
            }
            LISTEN if !matches!(self.listener, ListenerState::Bound | ListenerState::Listening) => -22,
            LISTEN => {
                #[cfg(not(test))]
                let first = self.listener == ListenerState::Bound;
                self.listener = ListenerState::Listening;
                if crate::ethernet_ipv4_udp::STREAM_PEER.is_some() && !crate::ethernet_ipv4_udp::LOOPBACK_CLIENT { INBOUND.set_listening(true); }
                #[cfg(not(test))]
                if first && process == 0 && crate::shared_memory_mappings::guest_memory_layout::EXEC_AFTER_LISTEN {
                    SharedMappings::signal(crate::shared_memory_mappings::guest_memory_layout::LISTENER_READY_SIGNAL);
                }
                0
            }
            ACCEPT if self.listener != ListenerState::Listening => -22,
            ACCEPT => {
                let Some((i, incoming_native)) = self.pending_accept() else {
                    return self.wait_or_again(self.listener_nonblocking);
                };
                // A peer can withdraw between observing readiness and accepting.
                // Do not install a descriptor unless the handshake succeeded.
                if incoming_native.is_some_and(|link| !link.stream().accept()) {
                    return self.wait_or_again(self.listener_nonblocking);
                }
                let stream = &mut self.streams[i];
                stream.fd = STREAM_FDS[i];
                if let Some(link) = incoming_native {
                    stream.native = LocalConnectionState::Connected(link);
                    stream.client = Some(1);
                } else { stream.client = stream.tcp.stream_id(); }
                stream.nonblocking = c & SOCK_NONBLOCK != 0;
                self.descriptors[process].streams[i] = Some(c & SOCK_CLOEXEC != 0);

                if b == 1 {
                    copied = SOCKADDR_BYTES;
                    let address = if let LocalConnectionState::Connected(grant) = stream.native { grant.address(false, true)? } else { stream.tcp.address(true) };
                    self.reply[8..8 + copied].copy_from_slice(&address);
                }
                if self
                    .streams
                    .iter()
                    .all(|s| s.client.is_some() || s.tcp.stream_id().is_none())
                {
                    self.events.drained(listener_fd, 1);
                }
                STREAM_FDS[i] as i64
            }
            GETSOCKNAME | GETPEERNAME if native => {
                copied = SOCKADDR_BYTES;
                self.reply[8..8 + copied].copy_from_slice(&grant?.address(outbound || extra, nr == GETPEERNAME)?);
                0
            }
            GETSOCKNAME if fd == listener_fd && self.listener != ListenerState::Closed => {
                copied = SOCKADDR_BYTES;
                self.reply[8..8 + copied].copy_from_slice(&self.streams[0].tcp.address(false));
                if self.bound_loopback { self.reply[12..16].copy_from_slice(&crate::ethernet_ipv4_udp::LOOPBACK); }
                0
            }
            READ | WRITE if matches!(state, LocalConnectionState::Connecting(_)) => -11,
            READ | WRITE if matches!(state, LocalConnectionState::Refused) => -111,
            READ | WRITE if native && (nr == READ || c == body.len() as u64) => {
                use crate::shared_memory_mappings::guest_memory_layout::local_stream::StreamError;
                let stream = grant?.stream();
                let socket = &mut self.streams[index];
                let result = if nr == READ {
                    let max = (c as usize).min(LIMIT);
                    socket.incoming.read(&stream, &mut self.reply[8..8+max], b & MSG_PEEK != 0)
                } else {
                    stream.write(body)
                };
                match result {
                    Ok(n) => {
                        let event = if nr == READ { copied = n; 1 } else { 4 };
                        if socket.incoming.readiness(&stream) & event == 0 { self.events.drained(fd, event); }
                        n as i64
                    }
                    Err(StreamError::WouldBlock) => {
                        let nonblocking = socket.nonblocking || b & MSG_DONTWAIT != 0;
                        return self.wait_or_again(nonblocking);
                    }
                    Err(StreamError::BrokenPipe) => -32,
                    Err(StreamError::InvalidCursor) => -5,
                }
            }
            SHUTDOWN if native && b <= 2 => {
                if b != 1 { self.streams[index].incoming.clear(); grant?.stream().shutdown_read(); }
                if b != 0 { grant?.stream().shutdown_write(); }
                0
            }
            CLOSE if fd == listener_fd && !outbound && owns_listener => {
                Self::release_listener(&mut self.descriptors, &mut self.listener, process);
                0
            }
            GETPEERNAME | GETSOCKNAME | CLOSE | READ | WRITE | SHUTDOWN
                if !self.descriptors[process].owns(index) || self.streams[index].client.is_none() =>
            {
                -9
            }
            GETSOCKNAME | GETPEERNAME => {
                copied = SOCKADDR_BYTES;
                self.reply[8..8 + copied]
                    .copy_from_slice(&self.streams[index].tcp.address(nr == GETPEERNAME));
                0
            }
            SHUTDOWN if b != 1 => -22,
            SHUTDOWN => {
                let s = &mut self.streams[index];
                if s.tcp.closing() {
                    0
                } else if s.client != s.tcp.stream_id() {
                    -107
                } else {
                    frame = s.tcp.stream_close(out);
                    0
                }
            }
            READ if self.streams[index].tcp.closing() => {
                if self.streams[index].tcp.readable() {
                    0
                } else {
                    return self
                        .wait_or_again(self.streams[index].nonblocking || b & MSG_DONTWAIT != 0);
                }
            }
            CLOSE => {
                self.descriptors[process].streams[index] = None;
                if fd == listener_fd { Self::release_listener(&mut self.descriptors, &mut self.listener, process); }
                if self.descriptors.iter().all(|d| !d.owns(index)) {
                    self.events.forget(fd);
                    frame = self.streams[index].release(out, outbound);
                }
                0
            }
            READ | WRITE if outbound && self.streams[index].tcp.connecting() => -11,
            READ | WRITE if self.streams[index].client != self.streams[index].tcp.stream_id() => {
                -104
            }
            READ if c == 0 => 0,
            READ => {
                let max = (c as usize).min(LIMIT);
                let s = &mut self.streams[index];
                let destination = &mut self.reply[8..8 + max];
                let peek = b & MSG_PEEK != 0;
                let received = if peek { s.tcp.stream_peek(destination) } else { s.tcp.stream_read(destination) };
                let Some(n) = received else {
                    return self
                        .wait_or_again(self.streams[index].nonblocking || b & MSG_DONTWAIT != 0);
                };
                if n != 0 && !peek {
                    frame = self.streams[index].tcp.window_update(out);
                }
                if !self.streams[index].tcp.readable() {
                    self.events.drained(fd, 1);
                }
                copied = n;
                copied as i64
            }
            WRITE if body.len() as u64 != c => -22,
            WRITE => {
                let s = &mut self.streams[index];
                let n = body.len().min(s.tcp.writable());
                if n == 0 && !body.is_empty() {
                    let nonblocking = s.nonblocking || b == MSG_DONTWAIT;
                    return self.wait_or_again(nonblocking);
                }
                if n != 0 {
                    frame = s.tcp.stream_write(&body[..n], now(), out);
                    if s.tcp.writable() == 0 {
                        self.events.drained(fd, 4);
                    }
                }
                n as i64
            }
            _ => -38,
        };
        #[cfg(linux_diagnostic)]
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
        #[cfg(linux_diagnostic)]
        if let Some(path) = diagnostic_path {
            let base = if nr == OPENAT { 0 } else { 64 };
            let row = &mut self.last_file[base..base + 64];
            row.fill(0);
            for (dst, arg) in row[..24].chunks_exact_mut(8).zip([fd, c, result as u64]) {
                dst.copy_from_slice(&arg.to_le_bytes());
            }
            row[24..].copy_from_slice(&path);
        }
        if nr == OPENAT && result >= 0 && self.files.blocking_fifo(result as u64) {
            self.notified.fill(true);
            if !self.files.fifo_open_ready(result as u64) {
                self.fifo_open[self.endpoint_index] = Some(result as u64);
                return self.wait_or_again(false);
            }
        }
        if matches!(nr, READ | WRITE) && self.files.blocking_fifo(fd) && result == -11 {
            return self.wait_or_again(false);
        }
        if matches!(nr, OPENAT | READ | WRITE) && result >= 0 && self.files.is_fifo(if nr == OPENAT { result as u64 } else { fd }) {
            self.notified.fill(true);
        }
        if matches!(nr, WRITE | SENDMSG) && result == -11 && b & MSG_DONTWAIT == 0 && self.events.waits_for_write(fd) {
            return self.wait_or_again(false);
        }
        if (nr == READ && result > 0 && b & MSG_PEEK == 0 && (is_local || pipe_inode.is_some()))
            || (nr == SHUTDOWN && result == 0 && is_local) {
            self.notified.fill(true);
        }
        if nr == READ && result == -11 && b & MSG_DONTWAIT == 0 && self.events.waits_for_read(fd) {
            return self.wait_or_again(false);
        }
        if nr == CLOSE && result == 0 {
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
        let result = if can_continue && result == LIMIT as i64 {
            FULL_FILE_CHUNK
        } else { result };
        self.complete(result, copied);
        frame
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
    use crate::shared_memory_mappings::guest_memory_layout::{FORK_GROUP_ENABLED, PROC_MAPS_INDEX};
    if !FORK_GROUP_ENABLED || pid == 0 || dir as i32 != -100 { return None; }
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
    use crate::shared_memory_mappings::guest_memory_layout::{FORK_GROUP_ENABLED, PROC_MAPS_INDEX};
    let cwd = -100i64 as u64;
    for (process, own, peer) in [(1, b"/proc/1/maps".as_slice(), b"/proc/2/maps".as_slice()),
        (2, b"/proc/2/maps", b"/proc/1/maps"), (4, b"/proc/4/maps", b"/proc/1/maps"),
        (5, b"/proc/5/maps", b"/proc/2/maps"), (65536, b"/proc/65536/maps", b"/proc/5/maps")] {
        let expected = FORK_GROUP_ENABLED.then_some(Ok(PROC_MAPS_INDEX as u64));
        assert_eq!(process_maps_open(process, cwd, own, 0), expected);
        assert_eq!(process_maps_open(process, cwd, b"/proc/self/maps", 0x80000), expected);
        assert_eq!(process_maps_open(process, cwd, peer, 0), None);
        assert_eq!(process_maps_open(process, cwd, own, 2), FORK_GROUP_ENABLED.then_some(Err(-13)));
        assert_eq!(process_maps_open(process, 3, own, 0), None);
    }
}
