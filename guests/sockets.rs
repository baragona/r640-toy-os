#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
#[path = "kernel_requests.rs"]
mod abi;
use super::{link::Link, tcp::Server};
use crate::link::channel::{Received, PROCESS_TABLES, SOCKET_ENDPOINTS, THREAD_SLOTS};
use abi::*;
use core::sync::atomic::Ordering::Relaxed;

// One listener and a bounded set of independent accepted streams. Descriptors and the bind policy
// belong to the kernel VM; the Linux binary receives only syscall results.
const fn port(value: Option<&str>, default: u16) -> u16 {
    match value {
        Some(text) if !text.is_empty() => match u16::from_str_radix(text, 10) {
            Ok(port) if port > 0 => port,
            _ => panic!("service port must be 1..65535"),
        },
        _ => default,
    }
}
pub(super) const LISTEN_PORT: u16 = port(option_env!("LINUX_LISTEN_PORT"), 8080);
pub(super) const STREAM_PEER_PORT: u16 = port(option_env!("STREAM_PEER_PORT"), LISTEN_PORT);
const TLS_CLIENT: bool = matches!(env!("LINUX_MODE").as_bytes(), b"tls-client" | b"tls-client-wrong");
const TLS_REQUEST: &[u8] = b"GET /transfer.bin HTTP/1.0\r\n\r\n";
// The single kernel vCPU appends to this diagnostic buffer. Keep it off
// its fixed stack, which also holds the live descriptor and inode tables.
#[cfg(linux_diagnostic)]
static STARTUP_STDERR: [core::sync::atomic::AtomicU8; 4096] =
    [const { core::sync::atomic::AtomicU8::new(0) }; 4096];
// A blocked write retains its bytes until the pipe or stream becomes writable.
// The kernel owns one instance in private static storage outside its fixed stack.
const _: () = assert!(crate::events::PIPE_BYTES >= LIMIT);
pub struct SocketBuffers {
    pending: [[core::sync::atomic::AtomicU8; LIMIT]; SOCKET_ENDPOINTS],
    pipes: crate::events::PipeBuffers,
}
impl SocketBuffers {
    pub const fn new() -> Self {
        Self { pending: [const { [const { core::sync::atomic::AtomicU8::new(0) }; LIMIT] }; SOCKET_ENDPOINTS], pipes: crate::events::PipeBuffers::new() }
    }
    fn save(&self, slot: usize, bytes: &[u8]) {
        for (cell, &byte) in self.pending[slot][..bytes.len()].iter().zip(bytes) { cell.store(byte, Relaxed); }
    }
    fn restore(&self, slot: usize, bytes: &mut [u8]) {
        for (cell, byte) in self.pending[slot][..bytes.len()].iter().zip(bytes) { *byte = cell.load(Relaxed); }
    }
}
// Keep call metadata only. Arguments may point into private workload data.
#[cfg(linux_diagnostic)]
static SOCKET_HISTORY: [[core::sync::atomic::AtomicU64; 32]; SOCKET_ENDPOINTS] =
    [const { [const { core::sync::atomic::AtomicU64::new(0) }; 32] }; SOCKET_ENDPOINTS];
pub struct Sockets<'a> {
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
    files: crate::files::Files,
    events: crate::events::Events<'a>,
    console_aliases: [[Option<(u64, bool)>; 8]; PROCESS_TABLES],
    closed_stdio: [u8; PROCESS_TABLES],
    package_cloexec: [u8; PROCESS_TABLES],
    service_generation: u32,
    exited_generation: u32,
    manager_exec_exits: u32,
    fork_generation: u32,
    worker_generations: [u32; crate::link::channel::WORKER_VMS],
    subprocess_generation: u32,
    subprocess_parent: usize,
    stdio_flags: [[u64; 3]; PROCESS_TABLES],
    shell_io: crate::shell_io::ShellIo,
    shell_fd: bool,
    local_mac: Option<[u8; 6]>,
    listener: Listener,
    listener_cloexec: bool,
    listener_owners: u16,
    listener_nonblocking: bool,
    streams: [Stream; 3],
    native_ready: u32,
    dial_completion_pending: bool,
    slot: usize,
    waiting: [Option<[u8; HEADER]>; SOCKET_ENDPOINTS],
    notified: [bool; SOCKET_ENDPOINTS],
    buffers: &'a SocketBuffers,
    call: [u8; HEADER + LIMIT],
    #[cfg(linux_diagnostic)]
    writer_holds_lock: bool,
    call_len: usize,
    reply: [u8; 8 + LIMIT],
    reply_len: usize,
}
// A private grant names one server port and one client endpoint. Use a stable
// ephemeral port for the lifetime of this single connection.
fn native_address(outbound: bool, peer: bool) -> [u8; SOCKADDR_BYTES] {
    let mut address = [0; SOCKADDR_BYTES];
    let port = match (outbound, peer) {
        (true, true) => STREAM_PEER_PORT,
        (false, false) => LISTEN_PORT,
        _ => 49152,
    };
    address[..2].copy_from_slice(&2u16.to_ne_bytes());
    address[2..4].copy_from_slice(&port.to_be_bytes());
    address[4..8].copy_from_slice(&if peer { crate::net::STREAM_PEER.unwrap_or([0; 4]) } else { crate::net::ADDRESS });
    address
}

fn native_stream() -> crate::link::channel::local_stream::Stream<'static> {
    crate::link::channel::local_stream::Stream { own: &crate::link::TX_PAGE, peer: &crate::link::RX_PAGE }
}

struct Stream {
    native: bool,
    client: Option<u64>,
    // None means this process has no descriptor for the connection.
    cloexec: [Option<bool>; PROCESS_TABLES],
    nonblocking: bool,
    tcp: Server,
}
impl Stream {
    fn readiness(&self) -> u32 {
        if self.native { native_stream().readiness() } else { self.tcp.readiness() }
    }
    fn owned(&self, process: usize) -> bool {
        self.client.is_some() && self.cloexec[process].is_some()
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Listener {
    Closed,
    Created,
    Dialing,
    Bound,
    Listening,
}
impl Listener {
    fn close(&mut self) {
        if *self == Self::Listening && crate::net::STREAM_PEER.is_some() {
            native_stream().set_listening(false);
        }
        *self = Self::Closed;
    }
}
const SSH: bool = matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"dropbearmulti");
const LISTENER: u64 = 3;
const CLIENT: u64 = 4;
const DIAL_SLOT: usize = 2; // The first two slots accept inbound connections.
// Linux integer socket options supported by this service.
const SOL_SOCKET: u64 = 1;
const IPPROTO_TCP: u64 = 6;
const SO_REUSEADDR: u64 = 2;
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_ACCEPTCONN: u64 = 30;
const TCP_NODELAY: u64 = 1;
const DIAL_FD: u64 = CLIENT + DIAL_SLOT as u64;
const SHELL_FD: u64 = 7;
const CONSOLE_ALIAS_BASE: u64 = SHELL_FD + 1;
impl<'a> Sockets<'a> {
    #[cfg(linux_diagnostic)]
    fn retire_writer() {
        #[cfg(not(test))]
        assert_eq!(core::arch::x86_64::__cpuid_count(crate::link::channel::RETIRE_LEAF,
            crate::link::channel::WRITER_RETIRE_HANDLE).eax, 0);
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
            files: crate::files::Files::new(),
            events: crate::events::Events::with_buffers(&buffers.pipes),
            console_aliases: [[None; 8]; PROCESS_TABLES],
            closed_stdio: [0; PROCESS_TABLES],
            package_cloexec: [0; PROCESS_TABLES],
            service_generation: 0,
            exited_generation: 0,
            manager_exec_exits: 0,
            fork_generation: 0,
            worker_generations: [0; crate::link::channel::WORKER_VMS],
            subprocess_generation: 0,
            subprocess_parent: 0,
            stdio_flags: [[0; 3]; PROCESS_TABLES],
            shell_io: crate::shell_io::ShellIo::new(),
            shell_fd: false,
            local_mac: None,
            listener: if SSH {
                Listener::Listening
            } else {
                Listener::Closed
            },
            listener_cloexec: false,
            listener_owners: 0,
            listener_nonblocking: false,
            native_ready: 0,
            dial_completion_pending: false,
            streams: core::array::from_fn(|_| Stream {
                native: false,
                client: None,
                cloexec: [None; PROCESS_TABLES],
                nonblocking: false,
                tcp: Server::new(LISTEN_PORT),
            }),
            slot: 0,
            waiting: [None; SOCKET_ENDPOINTS],
            notified: [false; SOCKET_ENDPOINTS],
            buffers,
            call: [0; HEADER + LIMIT],
            #[cfg(linux_diagnostic)]
            writer_holds_lock: false,
            call_len: 0,
            reply: [0; 8 + LIMIT],
            reply_len: 0,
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
            let slot = usize::from(request[14]);
            let Some(history) = SOCKET_HISTORY.get(slot) else { return false; };
            let start = self.history_cursor[slot];
            for (i, dst) in request.chunks_exact_mut(8).enumerate() {
                dst.copy_from_slice(&history[(start + i) % history.len()].load(Relaxed).to_le_bytes());
            }
            return true;
        }
        if request.starts_with(b"endpoint-wait") {
            let slot = usize::from(request[13]);
            let Some(wait) = self.waiting.get(slot) else { return false; };
            let process = usize::from(Link::socket_endpoint(slot).socket_control().file_table.load(Relaxed));
            request.fill(0);
            request[32] = process as u8;
            request[33] = self.notified[slot] as u8;
            request[34] = self.listener_owners as u8;
            request[37] = (self.listener_owners >> 8) as u8;
            request[35] = (self.listener == Listener::Listening) as u8;
            request[36] = self.streams[..DIAL_SLOT].iter().filter(|s| s.client.is_none() && s.tcp.stream_id().is_some()).count() as u8;
            if let Some(header) = wait {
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
        if self.streams[DIAL_SLOT].client.is_some() {
            if let Some(n) = self.streams[DIAL_SLOT].tcp.receive(frame, mac, out) {
                self.notified.fill(true);
                return Some(n);
            }
        }
        if self.listener != Listener::Listening {
            return None;
        }
        let i = self.streams[..DIAL_SLOT]
            .iter()
            .position(|s| s.tcp.matches_peer(frame))
            .or_else(|| {
                self.streams[..DIAL_SLOT]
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
    fn deadline_reached(&self, deadline: u64) -> bool {
        Link::socket_endpoint(self.slot)
            .socket_control()
            .monotonic_ms
            .load(Relaxed)
            >= deadline
    }
    fn wait_or_again(&mut self, nonblocking: bool) -> Option<usize> {
        if nonblocking {
            self.reply[..8].copy_from_slice(&(-11i64).to_le_bytes());
            self.reply_len = 8;
        } else {
            // Poll, accept and read wait here. Their request is entirely scalar.
            self.waiting[self.slot] = self.call[..HEADER].try_into().ok();
            self.notified[self.slot] = false;
        }
        self.call_len = 0;
        None
    }
    // Only a quiescent prefork service can start a new generation. Drop the
    // exited processes' handles while retaining this kernel's filesystem.
    fn reset_service(&mut self, generation: u32) -> Option<()> {
        for process in 0..PROCESS_TABLES {
            self.events.close_all(process)?;
            self.files.reset_process(process)?;
        }
        self.closed_stdio.fill(0);
        self.package_cloexec.fill(0);
        self.console_aliases.fill([None; 8]);
        self.stdio_flags.fill([0; 3]);
        self.listener = Listener::Closed;
        self.listener_owners = 0;
        self.listener_nonblocking = false;
        self.listener_cloexec = false;
        for stream in &mut self.streams {
            *stream = Stream { native: false, client: None, cloexec: [None; PROCESS_TABLES], nonblocking: false, tcp: Server::new(LISTEN_PORT) };
        }
        self.waiting.fill(None);
        self.notified.fill(true);
        self.fork_generation = 0;
        self.worker_generations.fill(0);
        self.subprocess_generation = 0;
        self.service_generation = generation;
        Some(())
    }

    fn close_on_exec(&mut self, process: usize) -> Option<()> {
        let pool = &Link::socket_endpoint(0).own.packages;
        for alias in &mut self.console_aliases[process] {
            if alias.is_some_and(|(_, cloexec)| cloexec) { *alias = None; }
        }
        self.events.close_on_exec(process)?;
        for stream in &mut self.streams {
            if stream.cloexec[process] == Some(true) { stream.cloexec[process] = None; }
        }
        self.files.select_process(process)?;
        for fd in 0..3 {
            if self.stdio_flags[process][fd] & SOCK_CLOEXEC != 0 {
                pool.table(process)?.close(fd as u64);
                self.files.close(fd as u64);
                self.events.select_process(process)?;
                self.events.close(fd as u64);
                self.closed_stdio[process] |= 1 << fd;
                self.stdio_flags[process][fd] = 0;
            }
        }
        for fd in (crate::files::FILE_FD..crate::link::channel::PACKAGE_FD).chain(crate::files::HIGH_FILE_FDS) {
            if self.files.cloexec(fd).is_some_and(|flag| *flag) { self.files.close(fd); }
        }
        for bit in 0..8 {
            if self.package_cloexec[process] & (1 << bit) != 0 {
                pool.table(process)?.close(crate::link::channel::PACKAGE_FD + bit);
            }
        }
        self.package_cloexec[process] = 0;
        if self.listener_cloexec {
            self.listener_owners &= !(1 << process);
            if self.listener_owners == 0 { self.listener.close(); }
        }
        Some(())
    }

    fn inherit_process_descriptors(&mut self, parent: usize, child: usize) -> Option<()> {
        for stream in &mut self.streams { stream.cloexec[child] = stream.cloexec[parent]; }
        self.files.inherit_descriptors(parent, child);
        self.events.inherit(parent, child)?;
        self.closed_stdio[child] = self.closed_stdio[parent];
        self.console_aliases[child] = self.console_aliases[parent];
        self.stdio_flags[child] = self.stdio_flags[parent];
        self.package_cloexec[child] = self.package_cloexec[parent];
        self.listener_owners &= !(1 << child);
        if self.listener_owners & (1 << parent) != 0 { self.listener_owners |= 1 << child; }
        Some(())
    }

    fn process_id(&self, table: usize) -> u32 {
        let generation = match table {
            0 => self.service_generation.max(1),
            crate::link::channel::SUBPROCESS_TABLE => self.subprocess_generation,
            _ if table == THREAD_SLOTS - 1 => self.fork_generation,
            _ => self.worker_generations.iter().enumerate().find_map(|(index, &value)|
                (crate::link::channel::worker_table(index) == table).then_some(value)).unwrap_or(0),
        };
        generation & !crate::link::channel::EXEC_GENERATION
    }
    fn sync_worker_descriptors(&mut self) -> Option<()> {
        let pool = &Link::socket_endpoint(0).own.packages;
        for worker in 0..self.worker_generations.len() {
            use crate::link::channel::{worker_mailbox, worker_table, EXEC_GENERATION};
            let current = Link::socket_endpoint(worker_mailbox(worker)).socket_control().fork_generation.load(core::sync::atomic::Ordering::Acquire);
            let previous = self.worker_generations[worker];
            if current == previous { continue; }
            let table = worker_table(worker);
            if (current ^ previous) & !EXEC_GENERATION != 0 {
                self.files.select_process(table)?;
                self.files.drop_process_files();
                self.events.close_all(table)?;
                for stream in &mut self.streams { stream.cloexec[table] = None; }
                self.listener_owners &= !(1 << table);
                if current != 0 {
                    let parent = usize::from(Link::socket_endpoint(worker_mailbox(worker)).socket_control().fork_parent_table.load(Relaxed));
                    if parent >= crate::link::channel::PROCESS_TABLES || parent == table { return None; }
                    self.inherit_process_descriptors(parent, table)?;
                } else {
                    pool.table(table)?.close_all();
                    self.console_aliases[table].fill(None);
                    self.package_cloexec[table] = 0;
                    if self.listener_owners == 0 { self.listener.close(); }
                }
            }
            if current & EXEC_GENERATION != 0 { self.close_on_exec(table)?; }
            self.worker_generations[worker] = current;
            if current != 0 {
                Link::socket_endpoint(worker_mailbox(worker)).own.inherited_pid.store(
                    current & !EXEC_GENERATION, core::sync::atomic::Ordering::Release);
            }
            self.notified.fill(true);
        }
        Some(())
    }

    fn sync_subprocess_descriptors(&mut self, worker: usize) -> Option<()> {
        let pool = &Link::socket_endpoint(0).own.packages;
        let child = crate::link::channel::SUBPROCESS_TABLE;
        let main_generation = Link::socket_endpoint(0).socket_control().vfork_generation.load(core::sync::atomic::Ordering::Acquire);
        let (parent, current) = if worker == 0 || main_generation != 0 { (0, main_generation) } else {
            (worker, Link::socket_endpoint(worker).socket_control().vfork_generation.load(core::sync::atomic::Ordering::Acquire))
        };
        let parent_changed = self.subprocess_parent != parent;
        self.subprocess_parent = parent;
        if parent_changed || (current ^ self.subprocess_generation) & !crate::link::channel::EXEC_GENERATION != 0 {
            self.files.select_process(child)?;
            self.files.drop_process_files();
            self.events.close_all(child)?;
            for stream in &mut self.streams { stream.cloexec[child] = None; }
            if current == 0 {
                pool.table(child)?.close_all();
            }
            self.package_cloexec[child] = 0;
            self.console_aliases[child].fill(None);
            self.listener_owners &= !(1 << child);
            if current != 0 {
                self.inherit_process_descriptors(parent, child)?;
            }
        }
        if (parent_changed || current != self.subprocess_generation) && current & crate::link::channel::EXEC_GENERATION != 0 {
            self.close_on_exec(child)?;
        }
        if parent_changed || current != self.subprocess_generation {
            // Closing inherited pipe ends can finish a poll with no further syscall from the child.
            self.notified.fill(true);
            self.subprocess_generation = current;
        }
        Some(())
    }

    fn sync_process_descriptors(&mut self) -> Option<()> {
        if crate::link::channel::CONTAINER_PROCESS {
            let generation = Link::socket_endpoint(0).socket_control().fork_generation.load(core::sync::atomic::Ordering::Acquire);
            if !crate::link::channel::PREFORK && generation != self.fork_generation {
                self.close_on_exec(0)?;
                self.fork_generation = generation;
            }
            let table = crate::link::channel::exec_thread_mailbox(0);
            let exits = Link::socket_endpoint(table).socket_control().exited_generation.load(core::sync::atomic::Ordering::Acquire);
            if exits != self.manager_exec_exits {
                self.files.reset_process(table)?;
                self.events.close_all(table)?;
                for stream in &mut self.streams { stream.cloexec[table] = None; }
                Link::socket_endpoint(0).own.packages.table(table)?.close_all();
                self.listener_owners &= !(1 << table);
                if self.listener_owners == 0 { self.listener.close(); }
                self.console_aliases[table].fill(None);
                self.package_cloexec[table] = 0;
                self.closed_stdio[table] = 0;
                self.stdio_flags[table] = [0; 3];
                self.notified.fill(true);
                self.manager_exec_exits = exits;
            }
        }
        if !crate::link::channel::PREFORK {
            if crate::link::channel::CONTAINER_PROCESS {
                self.sync_subprocess_descriptors(0)?;
                self.sync_worker_descriptors()?;
            }
            return Some(());
        }
        let exited = Link::socket_endpoint(0).socket_control().exited_generation.load(core::sync::atomic::Ordering::Acquire);
        let generation = Link::socket_endpoint(0).socket_control().service_generation.load(core::sync::atomic::Ordering::Acquire);
        if generation != self.service_generation { self.reset_service(generation)?; }
        let pool = &Link::socket_endpoint(0).own.packages;
        let generation = Link::socket_endpoint(0).socket_control().fork_generation.load(core::sync::atomic::Ordering::Acquire);
        if generation == 0 && self.fork_generation != 0 {
            let worker = THREAD_SLOTS - 1;
            self.files.select_process(worker)?;
            self.files.drop_process_files();
            self.events.close_all(worker)?;
            for stream in &mut self.streams { stream.cloexec[worker] = None; }
            pool.table(worker)?.close_all();
            self.console_aliases[worker].fill(None);
            self.listener_owners &= !(1 << worker);
            if self.listener_owners == 0 { self.listener.close(); }
            self.notified.fill(true);
        } else if (generation ^ self.fork_generation) & !crate::link::channel::EXEC_GENERATION != 0 {
            let worker = THREAD_SLOTS - 1;
            self.inherit_process_descriptors(0, worker)?;
        }
        if generation != self.fork_generation && generation & crate::link::channel::EXEC_GENERATION != 0 {
            self.close_on_exec(THREAD_SLOTS - 1)?;
        }
        self.fork_generation = generation;
        let worker = THREAD_SLOTS - 1;
        self.sync_subprocess_descriptors(worker)?;
        self.sync_worker_descriptors()?;
        // A daemonizing parent may exit immediately after publishing its child.
        // Install every inherited table above before releasing the parent's handles.
        if exited == self.service_generation.max(1) && exited != self.exited_generation {
            self.files.select_process(0)?;
            self.files.drop_process_files();
            self.events.close_all(0)?;
            for stream in &mut self.streams { stream.cloexec[0] = None; }
            pool.table(0)?.close_all();
            self.closed_stdio[0] = 7;
            self.console_aliases[0].fill(None);
            self.package_cloexec[0] = 0;
            self.listener_owners &= !1;
            if self.listener_owners == 0 { self.listener.close(); }
            self.exited_generation = exited;
            self.notified.fill(true);
        }
        Some(())
    }

    pub fn poll(&mut self, out: &mut [u8]) -> Option<usize> {
        let mut n = self.poll_socket(out)?;
        if n < 34 || out[12..14] != [8, 0] || out[30..34] != crate::net::ADDRESS { return Some(n); }
        // Deliver local TCP through the same receive path, without touching the NIC.
        let mac: [u8; 6] = out[..6].try_into().ok()?;
        let physical_mac = self.local_mac;
        let mut packet = [0; crate::link::channel::FRAME_CAPACITY];
        while n != 0 {
            packet.get_mut(..n)?.copy_from_slice(&out[..n]);
            n = self.receive(&packet[..n], &mac, out).unwrap_or(0);
        }
        self.local_mac = physical_mac;
        None
    }
    fn poll_socket(&mut self, out: &mut [u8]) -> Option<usize> {
        if crate::net::STREAM_PEER.is_some() {
            let ready = native_stream().readiness() | (u32::from(native_stream().accept_pending()) << 31);
            if self.native_ready != ready { self.native_ready = ready; self.notified.fill(true); }
        }
        // Exec and exit release descriptors without an output frame. Send the
        // final FIN here, once every process has dropped its reference.
        for stream in &mut self.streams {
            if stream.client.is_some() && stream.cloexec.iter().all(Option::is_none) {
                if stream.native {
                    native_stream().shutdown_write();
                    native_stream().shutdown_read();
                    stream.native = false;
                }
                let connected = stream.client == stream.tcp.stream_id();
                stream.client = None;
                if connected { if let Some(n) = stream.tcp.stream_close(out) { return Some(n); } }
            }
        }
        if SSH && !self.shell_io.output_closed() && Link::socket_endpoint(THREAD_SLOTS - 1).peer.writer_closed.load(core::sync::atomic::Ordering::Acquire) != 0 {
            self.shell_io.half_close(true);
            self.notified.fill(true);
        }
        let now = (0..SOCKET_ENDPOINTS)
            .map(|i| Link::socket_endpoint(i).socket_control().monotonic_ms.load(Relaxed))
            .max()
            .unwrap_or(0);
        if self.streams[DIAL_SLOT].client.is_some() {
            if let Some(n) = self
                .local_mac.or_else(|| self.streams[DIAL_SLOT].tcp.local_dial().then_some([2, 0, 0, 0, 0, 1]))
                .and_then(|mac| self.streams[DIAL_SLOT].tcp.dial_packet(mac, now, out))
            {
                return Some(n);
            }
        }
        if let Some(n) = self
            .streams
            .iter_mut()
            .find_map(|s| s.tcp.retransmit(now, out))
        {
            if n == 0 {
                self.notified.fill(true);
                return None;
            }
            return Some(n);
        }
        if self.reply_len != 0 {
            if Link::socket_reply(self.slot, &self.reply[..self.reply_len]) {
                self.reply_len = 0;
            }
            return None;
        }
        self.slot = (self.slot + 1) % SOCKET_ENDPOINTS;
        if self.slot == 0 || self.waiting[self.slot].is_some() { self.sync_process_descriptors()?; }
        if let Some(header) = self.waiting[self.slot] {
            let expired = matches!(word(&header, 0), Some(POLL | EPOLL_PWAIT | SELECT))
                && word(&header, 3).is_some_and(|deadline| self.deadline_reached(deadline));
            let endpoint = Link::socket_endpoint(self.slot);
            if endpoint.call_cancelled() || (word(&header, 0) == Some(READ) && endpoint.read_interrupted()) {
                self.fifo_open[self.slot] = None;
                self.waiting[self.slot] = None;
                self.reply[..8].copy_from_slice(&(-4i64).to_le_bytes());
                self.reply_len = 8;
                return None;
            }
            if !self.notified[self.slot] && !expired {
                return None;
            }
            self.waiting[self.slot] = None;
            self.call[..HEADER].copy_from_slice(&header);
            self.call_len = HEADER;
            if matches!(word(&header, 0), Some(WRITE | SELECT)) {
                let n = if word(&header, 0) == Some(SELECT) { 16 } else { (word(&header, 3)? as usize).min(LIMIT) };
                self.buffers.restore(self.slot, &mut self.call[HEADER..HEADER + n]);
                self.call_len += n;
            }
        } else {
            let Received::Message(n) = Link::socket_endpoint(self.slot).try_receive(&mut self.call)
            else {
                return None;
            };
            if Link::socket_endpoint(self.slot).call_cancelled() {
                self.reply[..8].copy_from_slice(&(-4i64).to_le_bytes());
                self.reply_len = 8;
                return None;
            }
            self.call_len = n;
            self.sync_process_descriptors()?;
        }
        let p = &self.call[..self.call_len];
        let (nr, fd, b, c) = (word(p, 0)?, word(p, 1)?, word(p, 2)?, word(p, 3)?);
        // Use the same descriptor lookup and status flags as F_SETFL.
        let (nr, b, c) = if nr == IOCTL && b == FIONBIO {
            (FCNTL, 4, if c != 0 { SOCK_NONBLOCK } else { 0 })
        } else { (nr, b, c) };
        // The service has no automounts. Linux accepts this lookup flag on fstatat.
        const AT_NO_AUTOMOUNT: u64 = 0x800;
        let c = if nr == NEWFSTATAT { c & !AT_NO_AUTOMOUNT } else { c };
        let file_chunks = matches!(nr, READ | WRITE) && matches!(b, ASK_FILE_CONTINUATION | CONTINUE_FILE_IO);
        let continuation = file_chunks && b == CONTINUE_FILE_IO;
        let b = if file_chunks { 0 } else { b };
        let body = &p[HEADER..];
        let mut frame = None;
        let mut copied = 0;
        let incoming_native = crate::net::STREAM_PEER.is_some() && native_stream().accept_pending();
        let available = self.streams[..DIAL_SLOT]
            .iter()
            .position(|s| s.client.is_none() && s.tcp.stream_id().is_some())
            .or_else(|| incoming_native.then(|| self.streams[..DIAL_SLOT].iter().position(|s| s.client.is_none() && s.tcp.reusable())).flatten());
        let outbound = (self.listener == Listener::Dialing && fd == LISTENER) || (fd == DIAL_FD && self.streams[DIAL_SLOT].client.is_some());
        let shell = SSH && self.slot == THREAD_SLOTS - 1;
        let process = usize::from(Link::socket_endpoint(self.slot).socket_control().file_table.load(core::sync::atomic::Ordering::Acquire));
        let pool = &Link::socket_endpoint(0).own.packages;
        let packages = pool.table(process)?;
        self.files.select_process(process)?;
        self.events.select_process(process)?;
        // Linux ignores dirfd for an absolute path. For a relative path, resolve
        // the caller's own open directory before looking up the in-memory file.
        let at_path = matches!(nr, OPENAT | MKNODAT | UNLINKAT | NEWFSTATAT | FACCESSAT2) && !body.is_empty();
        let runtime_dir = (at_path && !body.starts_with(b"/")).then(|| self.files.runtime_directory_name(fd)).flatten();
        let fd = if at_path && (body.starts_with(b"/") || runtime_dir.is_some()) { (-100i64) as u64 } else { fd };
        let directory = self.files.directory();
        let base_path = runtime_dir.unwrap_or(directory);
        let mut absolute = [0; LIMIT];
        let relative = !body.is_empty() && !body.starts_with(b"/") && (matches!(nr, READLINK | MKDIR | CHMOD | CHOWN | UNLINK)
            || matches!(nr, OPENAT | MKNODAT | UNLINKAT | NEWFSTATAT | FACCESSAT2) && fd as i32 == -100);
        // The selected base is already a directory. Consume leading "./"
        // components without changing which directory owns the lookup.
        let body = if relative { crate::files::strip_current_directory(body) } else { body };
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
        // Shell process substitution passes an inherited pipe by pathname.
        let pipe = if matches!(nr, OPENAT | NEWFSTATAT) && !shell {
            body.strip_prefix(b"/dev/fd/")
                .filter(|digits| digits.iter().all(u8::is_ascii_digit))
                .and_then(|digits| core::str::from_utf8(digits).ok()?.parse::<u64>().ok())
                .filter(|&source| self.events.pipe_reader(source))
        } else { None };
        let standard = (fd < 3).then(|| 1u8 << fd);
        let closed = standard.is_some_and(|bit| self.closed_stdio[process] & bit != 0);
        let alias_index = fd.wrapping_sub(CONSOLE_ALIAS_BASE) as usize;
        let alias = self.console_aliases[process].get(alias_index).copied().flatten();
        // Duplicates share stream state. FD_CLOEXEC and close are descriptor-local.
        let fd = if matches!(nr, WRITE | DUP) || (nr == FCNTL && matches!(b, 3 | 4)) {
            alias.map_or(fd, |(stream, _)| stream)
        } else { fd };
        let inetd_fd = SSH && !shell && matches!(fd, 0 | 1);
        // fd 0 is the bidirectional connected socket in inetd mode.
        let fd = if inetd_fd && matches!(nr, READ | WRITE | FCNTL | GETSOCKNAME | GETPEERNAME) {
            CLIENT
        } else {
            fd
        };
        let index = if outbound {
            DIAL_SLOT
        } else {
            fd.wrapping_sub(CLIENT) as usize
        };
        let native = self.streams.get(index).is_some_and(|s| s.native && s.owned(process));
        // The shell's mailbox is chosen by its own VMCS group. It cannot use
        // the SSH server's sockets, files, handles or control descriptors.

        let unix_alias = fd == LISTENER && self.events.is_unix(fd);
        let owns_listener = self.listener_owners & (1 << process) != 0;
        let pipe_copy = match nr {
            OPENAT if c & !0x80000 == 0 => pipe.map(|source| (source, 0, c != 0)),
            FCNTL if matches!(b, 0 | 1030) && self.events.pipe_inode(fd).is_some() =>
                Some((fd, c, b == 1030)),
            _ => None,
        };
        let result: i64 = match nr {
            _ if continuation && !self.files.regular_tmpfs_handle(fd) => -9,
            _ if too_long => -36,
            MKNODAT => self.files.make_fifo(fd, body, c as u32),
            OPENAT if self.fifo_open[self.slot].is_some() => {
                let handle = self.fifo_open[self.slot]?;
                if !self.files.blocking_fifo(handle) {
                    self.fifo_open[self.slot] = None;
                    -9
                } else if self.files.fifo_open_ready(handle) {
                    self.fifo_open[self.slot] = None;
                    handle as i64
                } else { return self.wait_or_again(false); }
            }
            READ if b & MSG_PEEK != 0 && self.events.is_unix(fd) => {
                let n = self.events.peek(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                copied = n.max(0) as usize;
                n
            }
            READ if b & MSG_PEEK != 0 && self.streams.get(index).is_none_or(|s| s.client.is_none()) => -88,
            IOCTL if b == FIOASYNC => self.events.set_async(fd, c != 0),
            FCNTL if b == F_SETOWN => self.events.set_async_owner(fd, c, self.process_id(process)),
            SOCKET if (crate::link::channel::PREFORK || crate::link::channel::CONTAINER_PROCESS) && fd == 1 && c == 0 && b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) == 1 =>
                self.events.unix_socket(b & !1),
            BIND | CONNECT if self.events.is_unix(fd) => {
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
            GETSOCKNAME | GETPEERNAME if self.events.is_unix(fd) =>
                match self.events.unix_address(fd, nr == GETPEERNAME, &mut self.reply[8..]) {
                    Ok(n) => { copied = n; 0 }
                    Err(e) => e,
                },
            SHUTDOWN if self.events.is_unix(fd) => self.events.unix_shutdown(fd, b),
            LISTEN if self.events.is_unix(fd) => self.events.unix_listen(fd),
            ACCEPT if self.events.is_unix(fd) => {
                let accepted = self.events.unix_accept(fd, c);
                if accepted >= 0 && b != 0 {
                    self.reply[8..10].copy_from_slice(&[1, 0]);
                    copied = 2;
                }
                accepted
            }
            NEWFSTATAT if fd as i32 == -100 && matches!(c, 0 | 0x100) && self.events.unix_mode(body).is_some() => {
                let (index, mode) = self.events.unix_mode(body)?;
                copied = STAT_BYTES;
                crate::files::Files::owned_stat(&mut self.reply[8..8+copied], 0x800 + index as u64, 0o140000 | mode, 0)
            }
            CHOWN => self.files.chown_directory(body, b as u32, c as u32),
            CHMOD => self.files.chmod_path(body, b as u32)
                .unwrap_or_else(|| self.events.unix_chmod(body, b as u32)),
            BIND | LISTEN | ACCEPT | CLOSE | FCNTL | GETSOCKNAME | SETSOCKOPT
                if crate::link::channel::PREFORK && fd == LISTENER && !owns_listener && !unix_alias && self.events.pipe_inode(fd).is_none() => -9,
            CLOSE | READ | WRITE | FCNTL | DUP | LSEEK if closed => -9,
            NEWFSTATAT if closed && body.is_empty() && c == 0x1000 => -9,
            DUP2 if !shell && b == LISTENER && self.events.is_unix(fd) => {
                let result = self.events.duplicate_stream_on_listener_fd(fd);
                if result >= 0 && owns_listener {
                    self.listener_owners &= !(1 << process);
                    if self.listener_owners == 0 { self.listener.close(); }
                }
                result
            }
            DUP2 if !closed && fd == b && fd < 3 => fd as i64,
            DUP2 if !shell && b == 0 && packages.redirect_stdin(fd).is_some() => {
                self.files.close(0);
                self.events.close(0);
                self.closed_stdio[process] &= !1;
                self.stdio_flags[process][0] = 0;
                0
            }
            DUP2 if !shell && b < 3 && self.files.status_flags(fd).is_some() => {
                let result = self.files.redirect_standard(fd, b)?;
                packages.close(b);
                self.events.close(b);
                self.closed_stdio[process] &= !(1 << b);
                self.stdio_flags[process][b as usize] = u64::from(self.files.status_flags(b)?);
                result
            }
            DUP2 if !shell && self.events.pipe_inode(fd).is_some() && matches!(b, LISTENER | CLIENT)
                && crate::link::channel::WORKER_VMS != 0 && (0..crate::link::channel::WORKER_VMS).any(|w| crate::link::channel::worker_table(w) == process) => {
                let result = self.events.redirect_pipe(fd, b);
                if result >= 0 && b == CLIENT { self.streams[0].cloexec[process] = None; }
                if result >= 0 && b == LISTENER && owns_listener {
                    self.listener_owners &= !(1 << process);
                    if self.listener_owners == 0 { self.listener.close(); }
                }
                result
            }
            DUP2 if !shell && self.events.pipe_inode(fd).is_some() && b < 3 => {
                let result = self.events.redirect_pipe(fd, b);
                if result >= 0 { packages.close(b); self.files.close(b); self.closed_stdio[process] &= !(1 << b); }
                result
            }
            // Restore a saved standard stream after a shell redirection.
            DUP2 if b < 3 && alias.is_some_and(|(stream, _)| stream == b) => {
                packages.close(b);
                self.events.close(b);
                self.files.close(b);
                self.closed_stdio[process] &= !(1 << b);
                self.stdio_flags[process][b as usize] &= !SOCK_CLOEXEC;
                b as i64
            }
            DUP2 => -9,
            OPENAT | FCNTL if pipe_copy.is_some() => {
                let (source, minimum, cloexec) = pipe_copy?;
                let standard = (minimum..3).find(|&n| self.closed_stdio[process] & (1 << n) != 0);
                let target = standard.or_else(|| {
                    (minimum.max(CONSOLE_ALIAS_BASE)..crate::files::FILE_FD).find(|&n| {
                        self.console_aliases[process][(n - CONSOLE_ALIAS_BASE) as usize].is_none()
                            && self.events.pipe_inode(n).is_none()
                    })
                });
                if minimum >= crate::events::FD_LIMIT { -22 }
                else if let Some(target) = target {
                    let result = self.events.redirect_pipe(source, target);
                    if result >= 0 {
                        if target < 3 { self.closed_stdio[process] &= !(1 << target); }
                        if cloexec { self.events.fcntl(target, 2, 1); }
                    }
                    result
                } else { -24 }
            }
            CLOSE if (matches!(fd, LISTENER | CLIENT) || (CONSOLE_ALIAS_BASE..crate::files::FILE_FD).contains(&fd)) && self.events.pipe_inode(fd).is_some() => self.events.close(fd),
            READ | WRITE | FCNTL if fd < crate::events::BASE && self.events.pipe_inode(fd).is_some() => {
                match nr {
                    FCNTL => self.events.fcntl(fd, b, c),
                    WRITE if c == body.len() as u64 => {
                        let ret = self.events.write(fd, body);
                        if ret >= 0 { self.notified.fill(true); }
                        ret
                    }
                    READ => {
                        let ret = self.events.read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                        copied = ret.max(0) as usize;
                        ret
                    }
                    _ => -22,
                }
            }
            READ if standard.is_some() && self.files.status_flags(fd).is_some() =>
                match self.files.read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]) {
                    Ok(n) => { copied = n; n as i64 }
                    Err(errno) => errno,
                },
            WRITE if standard.is_some() && self.files.status_flags(fd).is_some() && c == body.len() as u64 =>
                self.files.write(fd, body).map_or_else(|e| e, |n| n as i64),
            CLOSE if standard.is_some() => {
                packages.close(fd);
                self.files.close(fd);
                self.events.close(fd);
                self.closed_stdio[process] |= standard.unwrap_or(0);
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
            READ if (shell && fd == 0) || (!shell && self.shell_fd && fd == SHELL_FD) => {
                let n = self
                    .shell_io
                    .read(shell, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                if n == -11 && shell {
                    return self.wait_or_again(false);
                }
                if n >= 0 {
                    copied = n as usize;
                    self.notified.fill(true);
                }
                n
            }
            WRITE
                if (shell && matches!(fd, 1 | 2))
                    || (!shell && self.shell_fd && fd == SHELL_FD) =>
            {
                let n = self.shell_io.write(shell, body);
                if n == -11 && shell {
                    self.buffers.save(self.slot, body);
                    return self.wait_or_again(false);
                }
                self.notified.fill(true);
                n
            }
            CLOSE | SHUTDOWN if !shell && self.shell_fd && fd == SHELL_FD => {
                self.shell_io.half_close(false);
                self.notified.fill(true);
                0
            }
            LSEEK if shell && fd < 3 => -29, // ESPIPE
            _ if shell && !(matches!(nr, UNAME | GETCWD | PRLIMIT64)
                || fd < 3 && (nr == FCNTL || nr == NEWFSTATAT && body.is_empty() && c == 0x1000)) => -9,
            SOCKET
                if SSH
                    && fd == 2
                    && b & !(SOCK_CLOEXEC | SOCK_NONBLOCK) == 1
                    && matches!(c, 0 | 6)
                    && !self.shell_fd =>
            {
                self.shell_fd = true;
                SHELL_FD as i64
            }
            SOCKET if SSH => -24,
            CONNECT
                if SSH
                    && self.shell_fd
                    && fd == SHELL_FD
                    && body.get(..8) == Some(&[2, 0, 0x1f, 0x91, 127, 0, 0, 1]) =>
            {
                self.shell_io.attach()
            }
            CONNECT if SSH => -13,
            FCNTL if self.shell_fd && fd == SHELL_FD => match b {
                1 | 2 | 4 => 0,
                3 => (2 | SOCK_NONBLOCK) as i64,
                _ => -22,
            },
            GETSOCKOPT => {
                let socket = self.events.is_unix(fd) || (fd == LISTENER && self.listener != Listener::Closed && owns_listener)
                    || (fd == SHELL_FD && self.shell_fd)
                    || self.streams.get(index).is_some_and(|stream| stream.owned(process));
                match (b, c) {
                    (SOL_SOCKET, SO_TYPE | SO_ERROR | SO_ACCEPTCONN) if !socket => -9,
                    (SOL_SOCKET, SO_TYPE | SO_ERROR | SO_ACCEPTCONN) if body.is_empty() => {
                        let value: i32 = if c == SO_TYPE { 1 } // SOCK_STREAM
                            else if c == SO_ACCEPTCONN { i32::from(self.events.unix_listening(fd) || (fd == LISTENER && self.listener == Listener::Listening)) }
                            else if native { 0 }
                            else if outbound && self.streams[DIAL_SLOT].tcp.reusable() { 111 }
                            else { 0 }; // SO_ERROR
                        self.reply[8..12].copy_from_slice(&value.to_le_bytes());
                        copied = 4;
                        0
                    }
                    (SOL_SOCKET, SO_TYPE | SO_ERROR | SO_ACCEPTCONN) => -22,
                    _ => -92,
                }
            }
            SELECT if !body.is_empty() && body.len() != 16 => -22,
            SELECT => {
                let high = if body.is_empty() { &[0u8; 16][..] } else { body };
                let read = u128::from(fd) | (u128::from(word(high, 0)?) << 64);
                let write = u128::from(b) | (u128::from(word(high, 1)?) << 64);
                let mut ready = [0u128; 2];
                let mut watched = read | write;
                let mut invalid = false;
                while watched != 0 {
                    let i = watched.trailing_zeros() as u64;
                    let bit = 1u128 << i;
                    watched &= !bit;
                    let state = if let Some(state) = self.files.fifo_readiness(i).or_else(|| self.events.readiness(i)) {
                        state
                    } else if !SSH && matches!(i, 1 | 2) {
                        4 // Console output is always writable.
                    } else if TLS_CLIENT && i == 0 {
                        1
                    } else if i == LISTENER && owns_listener && self.listener == Listener::Listening {
                        u32::from(available.is_some())
                    } else if i == LISTENER && owns_listener && self.listener == Listener::Dialing {
                        self.streams[DIAL_SLOT].readiness()
                    } else if let Some(stream) = self.streams.get(i.wrapping_sub(CLIENT) as usize).filter(|s| s.owned(process)) {
                        stream.readiness()
                    } else if SSH && i <= 1 {
                        let tcp = &self.streams[0].tcp;
                        u32::from(tcp.readable()) | (u32::from(tcp.writable() != 0) * 4)
                    } else if self.shell_fd && i == SHELL_FD {
                        self.shell_io.ready()
                    } else {
                        invalid = true;
                        break;
                    };
                    if state & (1 | 8 | 16) != 0 {
                        ready[0] |= read & bit;
                    }
                    if state & 4 != 0 {
                        ready[1] |= write & bit;
                    }
                }
                if invalid {
                    -9
                } else {
                    let n = ready[0].count_ones() + ready[1].count_ones();
                    if n == 0 && !self.deadline_reached(c) {
                        self.buffers.save(self.slot, high);
                        return self.wait_or_again(false);
                    }
                    self.reply[8..24].copy_from_slice(&ready[0].to_le_bytes());
                    self.reply[24..40].copy_from_slice(&ready[1].to_le_bytes());
                    copied = 32;
                    n as i64
                }
            }
            POLL => {
                let count = if b == u64::MAX { 1 } else { 2 };
                let mut hits = 0;
                for (i, spec) in [fd, b].into_iter().take(count).enumerate() {
                    let target = spec as i32;
                    let requested = (spec >> 32) as u16;
                    let state = if target < 0 {
                        0
                    } else if let Some(state) = self.files.fifo_readiness(target as u64).or_else(|| self.events.readiness(target as u64)) {
                        state
                    } else if self.files.status_flags(target as u64).is_some() || packages.lookup(target as u64).is_some() {
                        1 | 4 // Regular file I/O can proceed immediately, including reads at EOF.
                    } else if target as u64 == LISTENER && owns_listener && self.listener == Listener::Listening {
                        u32::from(available.is_some())
                    } else if target as u64 == LISTENER && owns_listener && self.listener == Listener::Dialing {
                        let tcp = &self.streams[DIAL_SLOT].tcp;
                        if self.streams[DIAL_SLOT].native { native_stream().readiness() }
                        else if tcp.stream_id().is_some() {
                            u32::from(tcp.readable()) | (u32::from(tcp.writable() != 0) * 4)
                        } else if tcp.reusable() {
                            8 | 16
                        } else {
                            0
                        }
                    } else if let Some(stream) = self.streams.get((target as u64).wrapping_sub(CLIENT) as usize).filter(|s| s.owned(process)) {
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
            CONNECT if (fd == LISTENER && !owns_listener) || (fd == DIAL_FD && !self.streams[DIAL_SLOT].owned(process)) => -9,
            CONNECT if body.len() == 16 && body[..2] == [2, 0]
                && ((fd == LISTENER && self.listener == Listener::Created)
                    || (fd == DIAL_FD && self.streams[DIAL_SLOT].client == Some(0)))
                && Server::local_address(body[4..8].try_into().ok()?)
                && (self.listener != Listener::Listening || body[2..4] != LISTEN_PORT.to_be_bytes()) => -111,
            CONNECT
                if ((fd == LISTENER && self.listener == Listener::Created) || (fd == DIAL_FD && self.streams[DIAL_SLOT].client == Some(0)))
                    && body.len() == 16
                    && body[..2] == [2, 0] => 'connect: {
                let ip: [u8; 4] = body[4..8].try_into().ok()?;
                let port = u16::from_be_bytes([body[2], body[3]]);
                let direct = crate::net::STREAM_PEER == Some(ip);
                if crate::net::STREAM_PEER.is_some() && !direct && !Server::local_address(ip) {
                    break 'connect -101;
                }
                if direct {
                    if port != STREAM_PEER_PORT || native_stream().connect().is_err() {
                        break 'connect -111;
                    }
                    self.streams[DIAL_SLOT].native = true;
                } else {
                    self.streams[DIAL_SLOT].tcp.dial(ip, port, b);
                }
                self.streams[DIAL_SLOT].client = Some(1);
                if fd == LISTENER {
                    self.streams[DIAL_SLOT].cloexec[process] = Some(self.listener_cloexec);
                    self.streams[DIAL_SLOT].nonblocking = self.listener_nonblocking;
                    self.listener = Listener::Dialing;
                }
                self.dial_completion_pending = self.streams[DIAL_SLOT].nonblocking;
                if direct { self.dial_completion_pending = false; 0 }
                else if self.dial_completion_pending {
                    -115
                } else {
                    return self.wait_or_again(false);
                }
            }
            CONNECT if native => -106,
            CONNECT if outbound && !self.streams[DIAL_SLOT].nonblocking && body.is_empty() => {
                let tcp = &self.streams[DIAL_SLOT].tcp;
                if tcp.stream_id().is_some() { 0 }
                else if tcp.reusable() { -111 }
                else { return self.wait_or_again(false); }
            }
            CONNECT if outbound && body.len() == 16 && body[..2] == [2, 0] => {
                let tcp = &self.streams[DIAL_SLOT].tcp;
                if tcp.connecting() { -114 } // EALREADY
                else if tcp.stream_id().is_some() {
                    if core::mem::take(&mut self.dial_completion_pending) { 0 } else { -106 }
                } else { -111 }
            }
            CONNECT => -22,
            SETSOCKOPT
                if fd == LISTENER
                    && self.listener != Listener::Closed
                    && b == SOL_SOCKET
                    && c == SO_REUSEADDR
                    && body.len() == 4 =>
            {
                0
            } // SO_REUSEADDR on the sole listener
            // Each successful stream write emits a segment immediately.
            SETSOCKOPT if b == IPPROTO_TCP && c == TCP_NODELAY && body.len() == 4
                && (fd == LISTENER && self.listener != Listener::Closed ||
                    self.streams.get(index).is_some_and(|s| s.owned(process))) => 0,
            SETSOCKOPT if matches!((b, c), (SOL_SOCKET, SO_REUSEADDR) | (IPPROTO_TCP, TCP_NODELAY)) => -9,
            SETSOCKOPT => -92,
            GETDENTS64 => {
                match self
                    .files
                    .directory_entries(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)], self.events.named_paths())
                {
                    Ok(n) => {
                        copied = n;
                        n as i64
                    }
                    Err(e) => e,
                }
            }
            FCNTL if crate::files::HIGH_FILE_FDS.contains(&fd) && matches!(b, 0 | 1030) =>
                self.files.duplicate(fd, c, b == 1030),
            DUP if self.files.status_flags(fd).is_some() => self.files.duplicate(fd, 0, false),
            DUP | FCNTL if !SSH && !crate::link::channel::SQL_RECOVERY_TEST
                && (matches!(fd, 1 | 2) || (fd == 0 && !TLS_CLIENT && packages.lookup(fd).is_none() && self.events.pipe_inode(fd).is_none() && self.files.status_flags(fd).is_none()))
                && (nr == DUP || matches!(b, 0 | 1030)) => {
                let minimum = if nr == DUP { 0 } else { c };
                if minimum >= crate::events::FD_LIMIT { -22 } else if let Some(target) = (minimum.max(CONSOLE_ALIAS_BASE)..crate::files::FILE_FD)
                    .find(|&n| self.console_aliases[process][(n - CONSOLE_ALIAS_BASE) as usize].is_none()
                        && self.events.pipe_inode(n).is_none()) {
                    self.console_aliases[process][(target - CONSOLE_ALIAS_BASE) as usize] = Some((fd, nr == FCNTL && b == 1030));
                    target as i64
                } else { -24 }
            }
            DUP => -9,
            CLOSE if alias.is_some() => { self.console_aliases[process][alias_index] = None; 0 }
            FCNTL if alias.is_some() && b == 1 => i64::from(alias?.1),
            FCNTL if alias.is_some() && b == 2 => {
                self.console_aliases[process][alias_index] = Some((alias?.0, c & 1 != 0));
                0
            }
            FCNTL if fd <= 2 => {
                let flags = &mut self.stdio_flags[process][fd as usize];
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
            SOCKETPAIR if fd != 1 || c != 0 || b & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 1 => -22,
            PIPE2 | SOCKETPAIR => match if nr == PIPE2 { self.events.pipe(b) } else { self.events.socket_pair(b & !1) } {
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
                (c == LISTENER && owns_listener && self.listener != Listener::Closed)
                    || self
                        .streams
                        .get(c.wrapping_sub(CLIENT) as usize)
                        .is_some_and(|s| s.owned(process)),
            ),
            EPOLL_PWAIT => {
                let count = (b as usize).min(LIMIT / EPOLL_EVENT_BYTES);
                let n = self.events.wait(
                    fd,
                    &mut self.reply[8..8 + count * EPOLL_EVENT_BYTES],
                    |target| {
                        if target == LISTENER {
                            return if self.listener == Listener::Dialing { self.streams[DIAL_SLOT].readiness() } else { u32::from(available.is_some()) };
                        }
                        self.streams
                            .get(target.wrapping_sub(CLIENT) as usize)
                            .filter(|s| s.owned(process))
                            .map_or(0, |s| {
                                s.readiness()
                            })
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
                let bit = 1u8 << (fd - crate::link::channel::PACKAGE_FD);
                match b {
                    1 => i64::from(self.package_cloexec[process] & bit != 0),
                    2 if c <= 1 => {
                        self.package_cloexec[process] = (self.package_cloexec[process] & !bit) | (c as u8 * bit);
                        0
                    }
                    3 => 0x8000, // O_RDONLY | O_LARGEFILE on x86-64
                    4 if c == 0 => 0, // F_SETFL(O_RDONLY) clears mutable status flags.
                    _ => -22,
                }
            }
            FCNTL if matches!(b,5|6) && body.len() == FLOCK_BYTES => {
                let mut lock = <[u8; FLOCK_BYTES]>::try_from(body).ok()?;
                let ret = self.files.record_lock(fd, b == 5, &mut lock);
                #[cfg(linux_diagnostic)]
                if crate::link::channel::SQL_CONTENTION && self.slot == 2 && b == 6 && ret == -11 &&
                    self.writer_holds_lock {
                    self.files.select_process(3)?;
                    self.files.drop_process_files();
                    self.files.select_process(self.slot)?;
                    self.writer_holds_lock = false;
                    Self::retire_writer();
                }
                if ret == 0 && b == 5 {
                    self.reply[8..8+FLOCK_BYTES].copy_from_slice(&lock);
                    copied = FLOCK_BYTES;
                }
                ret
            }
            FCNTL if unix_alias || (crate::events::BASE..crate::events::FD_LIMIT).contains(&fd) => self.events.fcntl(fd, b, c),
            CLOSE if unix_alias || (crate::events::BASE..crate::events::FD_LIMIT).contains(&fd) => self.events.close(fd),
            READ if unix_alias || (crate::events::BASE..crate::events::FD_LIMIT).contains(&fd) => {
                let n = self
                    .events
                    .read(fd, &mut self.reply[8..8 + (c as usize).min(LIMIT)]);
                if n > 0 {
                    copied = n as usize
                }
                n
            }
            WRITE if (unix_alias || (crate::events::BASE..crate::events::FD_LIMIT).contains(&fd)) && c == body.len() as u64 => {
                let n = self.events.write(fd, body);
                if n >= 0 {
                    self.notified.fill(true)
                }
                n
            }
            FCNTL if b == 3 && ((crate::files::FILE_FD..crate::link::channel::PACKAGE_FD).contains(&fd) || crate::files::HIGH_FILE_FDS.contains(&fd)) =>
                self.files.status_flags(fd).map_or(-9, i64::from),
            FCNTL if matches!(b, 3 | 4) => {
                let mode = if fd == LISTENER && self.listener != Listener::Closed {
                    Some(&mut self.listener_nonblocking)
                } else {
                    self.streams
                        .get_mut(index)
                        .filter(|s| s.owned(process))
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
            GETCWD if c <= directory.len() as u64 => -34,
            GETCWD => {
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
                let flag = if fd >= crate::files::FILE_FD {
                    self.files.cloexec(fd)
                } else if fd == LISTENER && self.listener != Listener::Closed {
                    Some(&mut self.listener_cloexec)
                } else {
                    self.streams
                        .get_mut(index)
                        .filter(|s| s.owned(process))
                        .and_then(|s| s.cloexec[process].as_mut())
                };
                match (flag, b) {
                    (Some(flag), 1) => i64::from(*flag),
                    (Some(flag), 2) => {
                        *flag = c & 1 != 0;
                        0
                    }
                    (None, _) => -9,
                    _ => -22,
                }
            }
            UNAME => {
                self.reply[8..8 + UTS_BYTES].fill(0);
                for (slot, value) in self.reply[8..8 + UTS_BYTES].chunks_exact_mut(65).zip([
                    b"Linux".as_slice(),
                    b"toy",
                    b"5.10.0",
                    b"toy ABI",
                    b"x86_64",
                    b"",
                ]) {
                    slot[..value.len()].copy_from_slice(value);
                }
                copied = UTS_BYTES;
                0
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
            FTRUNCATE => self.files.truncate(fd, b),
            RENAME => self.files.rename(body, &self.events),
            UNLINKAT if fd as i32 != -100 => -9,
            UNLINKAT if c == 0x200 => self.files.remove_directory(body, &self.events),
            UNLINKAT if c != 0 => -22,
            UNLINKAT | UNLINK => self.events.unix_unlink(body).unwrap_or_else(|| self.files.unlink(body)),
            FACCESSAT2 => self.files.access(fd, body, c),
            CHDIR => self.files.change_directory(body),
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
                let interrupt = crate::link::channel::SQL_RECOVERY_TEST && self.slot == 3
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
            WRITE if fd >= crate::files::FILE_FD && c == body.len() as u64 => {
                self.files.write(fd, body).map_or_else(|e| e, |n| n as i64)
            }
            READLINK => self.files.readlink(body),
            UTIMENSAT => self.files.update_file_time(fd, body),
            UMASK => self.files.umask(fd as u32),
            LSEEK => {
                let slots = &packages;
                if let Some((index, pos)) = slots.lookup(fd) {
                    match self.files.package_seek_position(index, pos, b as i64, c) {
                        Ok(end) if slots.reposition(fd, index, pos, end).is_some() => i64::from(end),
                        Ok(_) => -11,
                        Err(err) => err,
                    }
                } else {
                    self.files.seek(fd, b as i64, c)
                }
            }
            #[cfg(linux_diagnostic)]
            OPENAT | NEWFSTATAT if crate::link::channel::SQL_CONTENTION && self.slot == 3 && body == b"/hold" => {
                // Withhold this reply so the writer stays alive holding its transaction.
                self.writer_holds_lock = true;
                #[cfg(not(test))]
                Link::signal(crate::link::channel::CONTENTION_READER_SIGNAL);
                self.call_len = 0;
                return None;
            }
            OPENAT => match process_maps_open(self.process_id(process), fd, body, c)
                .or_else(|| self.files.package_open(fd, body, c)) {
                Some(Ok(index)) => packages.open(index).map_or(-24, |fd| {
                    let bit = 1u8 << (fd - crate::link::channel::PACKAGE_FD);
                    if c & 0x80000 != 0 {
                        self.package_cloexec[process] |= bit;
                    } else {
                        self.package_cloexec[process] &= !bit;
                    }
                    fd as i64
                }),
                Some(Err(errno)) => errno,
                None => self.files.create_temp(fd, body, c, b as u32).unwrap_or_else(|| self.files.open(fd, body, c)),
            },
            NEWFSTATAT => {
                let out = &mut self.reply[8..8 + STAT_BYTES];
                let ret = match packages.lookup(fd) {
                    Some((index, _)) if body.is_empty() && c == 0x1000 => {
                        if index == crate::link::channel::PROC_MAPS_INDEX { crate::files::Files::process_maps_stat(out) }
                        else { self.files.package_stat(index as u64, out) }
                    }
                    Some(_) => -22,
                    None if body.is_empty() && c == 0x1000 && ((crate::events::BASE..crate::events::FD_LIMIT).contains(&fd) || self.events.pipe_inode(fd).is_some()) =>
                        self.events.pipe_inode(fd).map_or(-9, |inode| crate::files::Files::pipe_stat(inode, out)),
                    None if pipe.is_some() && c == 0 =>
                        crate::files::Files::pipe_stat(self.events.pipe_inode(pipe?)?, out),
                    None => self.files.stat(fd, body, c, out),
                };
                if ret == 0 {
                    copied = STAT_BYTES;
                }
                ret
            }
            CLOSE if (crate::link::channel::PACKAGE_FD..crate::events::BASE).contains(&fd) =>
                if packages.close(fd) { 0 } else { -9 },
            CLOSE if fd >= crate::files::FILE_FD => self.files.close(fd),
            READ if fd >= crate::files::FILE_FD => {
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
            SOCKET if self.listener == Listener::Listening && self.streams[DIAL_SLOT].client.is_none() => {
                let stream = &mut self.streams[DIAL_SLOT];
                stream.tcp = Server::new(0);
                stream.client = Some(0);
                stream.nonblocking = b & SOCK_NONBLOCK != 0;
                stream.cloexec[process] = Some(b & SOCK_CLOEXEC != 0);
                DIAL_FD as i64
            }
            SOCKET if self.listener != Listener::Closed || self.events.is_unix(LISTENER) => -24,
            SOCKET => {
                self.events.forget(LISTENER);
                self.listener_owners = 1 << process;
                self.listener = Listener::Created;
                self.listener_nonblocking = b & SOCK_NONBLOCK != 0;
                self.listener_cloexec = b & SOCK_CLOEXEC != 0;
                LISTENER as i64
            }
            BIND | LISTEN | ACCEPT if fd != LISTENER || self.listener == Listener::Closed => -9,
            BIND if self.listener != Listener::Created || c != 16 || body.len() != 16 => -22,
            BIND if body[..2] != [2, 0] || body[2..4] != LISTEN_PORT.to_be_bytes()
                || !(body[4..8] == [0; 4] || body[4..8] == crate::net::ADDRESS) =>
            {
                -99
            }
            BIND => {
                self.listener = Listener::Bound;
                0
            }
            LISTEN if !matches!(self.listener, Listener::Bound | Listener::Listening) => -22,
            LISTEN => {
                #[cfg(not(test))]
                let first = self.listener == Listener::Bound;
                self.listener = Listener::Listening;
                if crate::net::STREAM_PEER.is_some() { native_stream().set_listening(true); }
                #[cfg(not(test))]
                if first && process == 0 && crate::link::channel::EXEC_AFTER_LISTEN {
                    Link::signal(crate::link::channel::LISTENER_READY_SIGNAL);
                }
                0
            }
            ACCEPT if self.listener != Listener::Listening => -22,
            ACCEPT => {
                let Some(i) = available else {
                    return self.wait_or_again(self.listener_nonblocking);
                };
                let stream = &mut self.streams[i];
                if incoming_native && stream.tcp.stream_id().is_none() && native_stream().accept() {
                    stream.native = true;
                    stream.client = Some(1);
                } else { stream.client = stream.tcp.stream_id(); }
                stream.nonblocking = c & SOCK_NONBLOCK != 0;
                stream.cloexec[process] = Some(c & SOCK_CLOEXEC != 0);

                if b == 1 {
                    copied = SOCKADDR_BYTES;
                    let address = if stream.native { native_address(false, true) } else { stream.tcp.address(true) };
                    self.reply[8..8 + copied].copy_from_slice(&address);
                }
                if self
                    .streams
                    .iter()
                    .all(|s| s.client.is_some() || s.tcp.stream_id().is_none())
                {
                    self.events.drained(LISTENER, 1);
                }
                (CLIENT + i as u64) as i64
            }
            GETSOCKNAME | GETPEERNAME if native => {
                copied = SOCKADDR_BYTES;
                self.reply[8..8 + copied].copy_from_slice(&native_address(outbound, nr == GETPEERNAME));
                0
            }
            GETSOCKNAME if fd == LISTENER && self.listener != Listener::Closed => {
                copied = SOCKADDR_BYTES;
                self.reply[8..8 + copied].copy_from_slice(&self.streams[0].tcp.address(false));
                0
            }
            READ if native => {
                let max = (c as usize).min(LIMIT);
                match native_stream().read(&mut self.reply[8..8+max], b & MSG_PEEK != 0) {
                    Ok(n) => { copied = n; if native_stream().readiness() & 1 == 0 { self.events.drained(fd, 1); } n as i64 }
                    Err(crate::link::channel::local_stream::StreamError::WouldBlock) =>
                        return self.wait_or_again(self.streams[index].nonblocking || b & MSG_DONTWAIT != 0),
                    Err(_) => -5,
                }
            }
            WRITE if native && c == body.len() as u64 => match native_stream().write(body) {
                Ok(n) => { if native_stream().readiness() & 4 == 0 { self.events.drained(fd, 4); } n as i64 }
                Err(crate::link::channel::local_stream::StreamError::WouldBlock) => {
                    let nonblocking = self.streams[index].nonblocking || b & MSG_DONTWAIT != 0;
                    if !nonblocking { self.buffers.save(self.slot, body); }
                    return self.wait_or_again(nonblocking);
                }
                Err(crate::link::channel::local_stream::StreamError::BrokenPipe) => -32,
                Err(_) => -5,
            },
            SHUTDOWN if native && b <= 2 => {
                if b != 1 { native_stream().shutdown_read(); }
                if b != 0 { native_stream().shutdown_write(); }
                0
            }
            CLOSE if native => {
                let s = &mut self.streams[index];
                s.cloexec[process] = None;
                if s.cloexec.iter().all(Option::is_none) {
                    native_stream().shutdown_write();
                    native_stream().shutdown_read();
                    s.native = false;
                    s.client = None;
                    if fd == LISTENER { self.listener = Listener::Closed; }
                }
                0
            }
            CLOSE if outbound && self.streams[DIAL_SLOT].cloexec[process].is_none() => -9,
            CLOSE if outbound => {
                let s = &mut self.streams[DIAL_SLOT];
                s.cloexec[process] = None;
                if s.cloexec.iter().all(Option::is_none) {
                    if s.tcp.stream_id().is_some() { frame = s.tcp.stream_close(out); }
                    s.client = None;
                    if fd == LISTENER { self.listener = Listener::Closed; }
                }
                0
            }
            CLOSE if fd == LISTENER && self.listener != Listener::Closed => {
                self.listener_owners &= !(1 << process);
                if self.listener_owners == 0 { self.listener.close(); }
                0
            }
            GETPEERNAME | GETSOCKNAME | CLOSE | READ | WRITE | SHUTDOWN
                if self.streams.get(index).is_none_or(|s| !s.owned(process)) =>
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
                let s = &mut self.streams[index];
                s.cloexec[process] = None;
                if s.cloexec.iter().all(Option::is_none) {
                    if s.client == s.tcp.stream_id() { frame = s.tcp.stream_close(out); }
                    s.client = None;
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
                    if !nonblocking {
                        self.buffers.save(self.slot, body);
                    }
                    return self.wait_or_again(nonblocking);
                }
                if n != 0 {
                    frame = s.tcp.stream_write(&body[..n], now, out);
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
                let history = &SOCKET_HISTORY[self.slot];
                let cursor = &mut self.history_cursor[self.slot];
                let entry = (1 << 63) | (nr << 48) | ((fd & 0xffff) << 32) | u64::from(result as u32);
                history[*cursor].store(entry, Relaxed);
                *cursor = (*cursor + 1) % history.len();
            }
        }
        #[cfg(linux_diagnostic)]
        if matches!(nr, OPENAT | NEWFSTATAT) {
            let base = if nr == OPENAT { 0 } else { 64 };
            let row = &mut self.last_file[base..base + 64];
            row.fill(0);
            for (dst, arg) in row[..24].chunks_exact_mut(8).zip([fd, c, result as u64]) {
                dst.copy_from_slice(&arg.to_le_bytes());
            }
            let n = body.len().min(40);
            row[24..24 + n].copy_from_slice(&body[..n]);
        }
        if nr == OPENAT && result >= 0 && self.files.blocking_fifo(result as u64) {
            self.notified.fill(true);
            if !self.files.fifo_open_ready(result as u64) {
                self.fifo_open[self.slot] = Some(result as u64);
                return self.wait_or_again(false);
            }
        }
        if matches!(nr, READ | WRITE) && self.files.blocking_fifo(fd) && result == -11 {
            if nr == WRITE { self.buffers.save(self.slot, body); }
            return self.wait_or_again(false);
        }
        if matches!(nr, OPENAT | READ | WRITE) && result >= 0 && self.files.is_fifo(if nr == OPENAT { result as u64 } else { fd }) {
            self.notified.fill(true);
        }
        if nr == WRITE && result == -11 && b & MSG_DONTWAIT == 0 && self.events.waits_for_write(fd) {
            self.buffers.save(self.slot, body);
            return self.wait_or_again(false);
        }
        if (nr == READ && result > 0 && b & MSG_PEEK == 0 && (self.events.is_unix(fd) || self.events.pipe_inode(fd).is_some()))
            || (nr == SHUTDOWN && result == 0 && self.events.is_unix(fd)) {
            self.notified.fill(true);
        }
        if nr == READ && result == -11 && b & MSG_DONTWAIT == 0 && self.events.waits_for_read(fd) {
            return self.wait_or_again(false);
        }
        if nr == CLOSE && result == 0 {
            // A Unix alias can have the same number as a different process's
            // listener. Keep the TCP watch until the last listener reference closes.
            if fd < crate::events::BASE && (fd != LISTENER || self.listener == Listener::Closed) {
                self.events.forget(fd);
            }
            // A later open may reuse the same number before this waiter runs.
            for (slot, header) in self.waiting.iter_mut().enumerate() {
                let Some(header) = header else { continue };
                let caller = Link::socket_endpoint(slot).socket_control().file_table.load(core::sync::atomic::Ordering::Acquire);
                if usize::from(caller) == process && self.fifo_open[slot] == Some(fd) {
                    self.fifo_open[slot] = Some(u64::MAX);
                }
                if usize::from(caller) == process && word(header, 1) == Some(fd) {
                    header[8..16].copy_from_slice(&u64::from(i32::MAX as u32).to_le_bytes());
                }
            }
            self.notified.fill(true);
        }
        let result = if file_chunks && result == LIMIT as i64 && self.files.regular_tmpfs_handle(fd) {
            FULL_FILE_CHUNK
        } else { result };
        self.reply[..8].copy_from_slice(&result.to_le_bytes());
        self.reply_len = 8 + copied;
        self.call_len = 0;
        frame
    }
}

fn resource_limit(pid: u64, resource: u64, want_old: u64, new: &[u8]) -> Result<Option<[u64; 2]>, i64> {
    const STACK: u64 = 3;
    const NOFILE: u64 = 7;
    if pid != 0 || want_old > 1 { return Err(-38); }
    let limits = match resource {
        STACK => [512 * 1024, u64::MAX],
        NOFILE => [crate::files::HIGH_FILE_FDS.end; 2],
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

fn process_maps_open(pid: u32, dir: u64, path: &[u8], flags: u64) -> Option<Result<u64, i64>> {
    use crate::link::channel::{PREFORK, PROC_MAPS_INDEX};
    if !PREFORK || pid == 0 || dir as i32 != -100 { return None; }
    if path != b"/proc/self/maps" {
        let name = path.strip_prefix(b"/proc/")?.strip_suffix(b"/maps")?;
        if !matches!(name.first(), Some(b'1'..=b'9')) || core::str::from_utf8(name).ok()?.parse::<u32>().ok()? != pid {
            return None;
        }
    }
    Some(if flags & !(0x80000 | 0x8000) == 0 { Ok(PROC_MAPS_INDEX as u64) } else { Err(-13) })
}

#[test]
fn prefork_maps_descriptors_are_read_only_and_scoped_to_the_caller() {
    use crate::link::channel::{PREFORK, PROC_MAPS_INDEX};
    let cwd = -100i64 as u64;
    for (process, own, peer) in [(1, b"/proc/1/maps".as_slice(), b"/proc/2/maps".as_slice()),
        (2, b"/proc/2/maps", b"/proc/1/maps"), (4, b"/proc/4/maps", b"/proc/1/maps"),
        (5, b"/proc/5/maps", b"/proc/2/maps"), (65536, b"/proc/65536/maps", b"/proc/5/maps")] {
        let expected = PREFORK.then_some(Ok(PROC_MAPS_INDEX as u64));
        assert_eq!(process_maps_open(process, cwd, own, 0), expected);
        assert_eq!(process_maps_open(process, cwd, b"/proc/self/maps", 0x80000), expected);
        assert_eq!(process_maps_open(process, cwd, peer, 0), None);
        assert_eq!(process_maps_open(process, cwd, own, 2), PREFORK.then_some(Err(-13)));
        assert_eq!(process_maps_open(process, 3, own, 0), None);
    }
}
