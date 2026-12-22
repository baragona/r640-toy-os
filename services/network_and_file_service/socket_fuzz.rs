#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Socket fuzz test: a host test crate that drives the real socket, file and TCP code with random syscall requests
// and Ethernet frames, plus scripted scenarios for pipes, directories and local listeners.
#![allow(dead_code)]
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
use toy_ipc::service_request_encoding;
mod event_loop_descriptors;
mod file_storage;
mod descriptor_layout;
mod open_descriptions;
mod open_files;
use shared_memory_mappings;
mod ethernet_ipv4_udp;
mod ipv4_route_config;
mod stream_bridge;
mod sockets;
mod tcp;

use core::sync::atomic::Ordering::Relaxed;
use shared_memory_mappings::guest_memory_layout::{self, RpcDirection, RpcEndpoint, ReceiveResult, BASE_THREAD_CAPACITY};

struct PacketGenerator(u64);
impl PacketGenerator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn field(&mut self) -> u64 {
        let value = self.next();
        match value & 3 {
            0 => u64::MAX,
            1 => value >> 2,
            _ => (value >> 2) % 128,
        }
    }
}

fn poll_one(service: &mut sockets::SocketService, endpoint_index: usize, fd: u64, events: u64) -> (i64, Vec<u8>) {
    request(service, endpoint_index, [service_request_encoding::POLL, u64::MAX, u64::MAX, 0], &(fd | (events << 32)).to_le_bytes())
}

fn request(
    service: &mut sockets::SocketService,
    endpoint_index: usize,
    args: [u64; 4],
    body: &[u8],
) -> (i64, Vec<u8>) {
    let endpoint = RpcEndpoint {
        outbound: RpcDirection::SocketCall,
        own: &shared_memory_mappings::SOCKET_CALL[endpoint_index],
        peer: &shared_memory_mappings::SOCKET_RETURN[endpoint_index],
    };
    let mut packet = Vec::from_iter(args.into_iter().flat_map(u64::to_le_bytes));
    packet.extend_from_slice(body);
    assert!(endpoint.send(&packet));
    let mut frame = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 8 + service_request_encoding::LIMIT];
    for _ in 0..2 * shared_memory_mappings::guest_memory_layout::SOCKET_ENDPOINTS {
        service.poll(&mut frame);
        if let ReceiveResult::Message(n) = endpoint.receive(&mut reply) {
            return (
                i64::from_le_bytes(reply[..8].try_into().unwrap()),
                reply[8..n].to_vec(),
            );
        }
    }
    panic!("no reply to operation {}", args[0]);
}

// Visit every endpoint and allow one poll per reply publication.
fn poll_rpc_endpoints(service: &mut sockets::SocketService, frame: &mut [u8; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY]) {
    for _ in 0..2 * shared_memory_mappings::guest_memory_layout::SOCKET_ENDPOINTS { service.poll(frame); }
}

fn checksums(frame: &mut [u8]) {
    frame[24..26].fill(0);
    let ip_sum = ethernet_ipv4_udp::checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ip_sum.to_be_bytes());
    frame[50..52].fill(0);
    let mut pseudo = vec![0; 12 + frame.len() - 34];
    pseudo[..8].copy_from_slice(&frame[26..34]);
    pseudo[9] = 6;
    pseudo[10..12].copy_from_slice(&((frame.len() - 34) as u16).to_be_bytes());
    pseudo[12..].copy_from_slice(&frame[34..]);
    frame[50..52].copy_from_slice(&ethernet_ipv4_udp::checksum(&pseudo).to_be_bytes());
}

// Exercise separate server and client file tables over the actual service ABI.
fn local_listener_round_trip(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let mut address = vec![1, 0];
    address.extend_from_slice(b"/tmp/local-service");
    address.push(0);
    let mut padded = address.clone();
    padded.resize(UNIX_ADDRESS_BYTES, 0xa5);
    let server = request(service, 0, [SOCKET, 1, 1, 0], &[]).0 as u64;
    let client = request(service, 2, [SOCKET, 1, 1, 0], &[]).0 as u64;
    assert_eq!(request(service, 0, [BIND, server, 0, padded.len() as u64], &padded).0, 0);
    let (status, metadata) = request(service, 0, [NEWFSTATAT, (-100i64) as u64, 0, 0x100], b"/tmp/local-service");
    assert_eq!(status, 0);
    assert_eq!(u32::from_ne_bytes(metadata[24..28].try_into().unwrap()) & 0o170000, 0o140000);
    assert_eq!(u32::from_ne_bytes(metadata[28..32].try_into().unwrap()), 65534);
    assert_eq!(u32::from_ne_bytes(metadata[32..36].try_into().unwrap()), 65534);
    assert_eq!(request(service, 0, [LISTEN, server, 1, 0], &[]).0, 0);
    let ep = request(service, 0, [EPOLL_CREATE1, 0, 0, 0], &[]).0 as u64;
    let mut event = [0; 12];
    event[..4].copy_from_slice(&1u32.to_le_bytes());
    event[4..].copy_from_slice(&server.to_le_bytes());
    assert_eq!(request(service, 0, [EPOLL_CTL, ep, 1, server], &event).0, 0);

    let waiter = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[1], peer: &shared_memory_mappings::SOCKET_RETURN[1] };
    let wait = [EPOLL_PWAIT, ep, 1, u64::MAX].map(u64::to_le_bytes).concat();
    assert!(waiter.send(&wait));
    let mut frame = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    poll_rpc_endpoints(service, &mut frame);
    let mut reply = [0; 20];
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    assert_eq!(request(service, 2, [CONNECT, client, 0, address.len() as u64], &address).0, 0);
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(20));
    assert_eq!(&reply[8..], &event);
    let (accepted, peer) = request(service, 0, [ACCEPT, server, 1, SOCK_CLOEXEC], &[]);
    assert!(accepted >= 0);
    assert_eq!(peer, [1, 0]);
    let read = [READ, accepted as u64, 0, 3].map(u64::to_le_bytes).concat();
    assert!(waiter.send(&read));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    assert_eq!(request(service, 2, [WRITE, client, 0, 3], b"abc").0, 3);
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(11));
    assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), 3);
    assert_eq!(&reply[8..11], b"abc");
    assert_eq!(request(service, 0, [READ, accepted as u64, MSG_PEEK | MSG_DONTWAIT, 1], &[]).0, -11);
    assert_eq!(request(service, 2, [WRITE, client, 0, 1], b"p").0, 1);
    assert_eq!(request(service, 0, [READ, accepted as u64, MSG_PEEK, 1], &[]), (1, b"p".to_vec()));
    assert_eq!(request(service, 0, [READ, accepted as u64, 0, 1], &[]), (1, b"p".to_vec()));
    // Fill the receive buffer, then let the reader free space for a blocked writer.
    assert_eq!(request(service, 2, [WRITE, client, 0, 256], &[42; 256]).0, 256);
    // A one-shot nonblocking send must leave the next ordinary write blocking.
    assert_eq!(request(service, 2, [WRITE, client, MSG_DONTWAIT, 1], &[7]).0, -11);
    let writer = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[2], peer: &shared_memory_mappings::SOCKET_RETURN[2] };
    let mut pending = [WRITE, client, 0, 1].map(u64::to_le_bytes).concat();
    pending.push(7);
    assert!(writer.send(&pending));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(writer.receive(&mut reply), ReceiveResult::Empty);
    assert_eq!(request(service, 0, [READ, accepted as u64, 0, 256], &[]), (256, vec![42; 256]));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(writer.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), 1);
    assert_eq!(request(service, 0, [READ, accepted as u64, 0, 1], &[]), (1, vec![7]));
    for enabled in [1, 0] {
        assert_eq!(request(service, 2, [IOCTL, client, FIONBIO, enabled], &[]).0, 0);
        let flags = request(service, 2, [FCNTL, client, 3, 0], &[]).0;
        assert!(flags >= 0);
        assert_eq!(flags as u64 & SOCK_NONBLOCK, enabled * SOCK_NONBLOCK);
    }
    // The proxy uses an edge-triggered, nonblocking upstream. A short write
    // must produce a new writable edge once Passenger consumes some bytes.
    assert_eq!(request(service, 2, [FCNTL, client, 4, SOCK_NONBLOCK], &[]).0, 0);
    let upstream_ep = request(service, 2, [EPOLL_CREATE1, 0, 0, 0], &[]).0 as u64;
    let mut writable = [0; 12];
    writable[..4].copy_from_slice(&(4u32 | (1 << 31)).to_le_bytes());
    writable[4..].copy_from_slice(&client.to_le_bytes());
    assert_eq!(request(service, 2, [EPOLL_CTL, upstream_ep, 1, client], &writable).0, 0);
    let poll = [EPOLL_PWAIT, upstream_ep, 1, 0];
    let mut ready = writable;
    ready[..4].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(request(service, 2, poll, &[]), (1, ready.to_vec()));
    assert_eq!(request(service, 2, [WRITE, client, 0, 300], &[42; 300]).0, 256);
    assert_eq!(request(service, 2, [WRITE, client, 0, 44], &[7; 44]).0, -11);
    assert_eq!(request(service, 0, [READ, accepted as u64, 0, 44], &[]), (44, vec![42; 44]));
    assert_eq!(request(service, 2, poll, &[]), (1, ready.to_vec()));
    assert_eq!(request(service, 2, [WRITE, client, 0, 44], &[7; 44]).0, 44);
    assert_eq!(request(service, 2, [CLOSE, upstream_ep, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 2, [CLOSE, server, 0, 0], &[]).0, -9);
    for (endpoint_index, fd) in [(0, ep), (0, accepted as u64), (2, client), (0, server)] {
        assert_eq!(request(service, endpoint_index, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
    assert_eq!(request(service, 0, [UNLINK, 0, 0, 0], &address[2..address.len()-1]).0, 0);
    let old = request(service, 0, [SOCKET, 1, 1, 0], &[]).0 as u64;
    assert_eq!(request(service, 0, [BIND, old, 0, address.len() as u64], &address).0, 0);
    assert_eq!(request(service, 0, [MKDIR, 0, 0o700, 0], b"/tmp/before-restart").0, 0);
    let generation = &shared_memory_mappings::SOCKET_CALL[0].service_generation;
    let original = generation.swap(7, std::sync::atomic::Ordering::AcqRel);
    assert_eq!(request(service, 0, [CLOSE, old, 0, 0], &[]).0, -9);
    assert_eq!(request(service, 0, [MKDIR, 0, 0o700, 0], b"/tmp/before-restart").0, -17);
    let fresh = request(service, 0, [SOCKET, 1, 1, 0], &[]).0 as u64;
    assert_eq!(request(service, 0, [CONNECT, fresh, 0, address.len() as u64], &address).0, -111);
    assert_eq!(request(service, 0, [UNLINK, 0, 0, 0], &address[2..address.len()-1]).0, 0);
    assert_eq!(request(service, 0, [BIND, fresh, 0, address.len() as u64], &address).0, 0);
    assert_eq!(request(service, 0, [CLOSE, fresh, 0, 0], &[]).0, 0);
    // The next fixture expects the initial process identity.
    generation.store(original, std::sync::atomic::Ordering::Release);
}

fn check_process_stat(service: &mut sockets::SocketService, path: &[u8], prefix: &str) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    for (mode, result) in [(0, 0), (4, 0), (1, -13)] {
        assert_eq!(request(service, 0, [FACCESSAT2, cwd, 0, mode], path), (result, vec![]));
    }
    let expected = format!("{prefix}{}\n", " 0".repeat(52 - 4));
    let expected = expected.as_bytes();
    let open = [OPENAT, (-100i64) as u64, 0, 0x80000];
    let fd = u64::try_from(request(service, 0, open, path).0).unwrap();
    let metadata = request(service, 0, [NEWFSTATAT, fd, 0, 0x1000], &[]);
    assert_eq!(metadata.0, 0);
    for flags in [0, 0x100] {
        let stat = [NEWFSTATAT, open[1], 0, flags];
        assert_eq!(request(service, 0, stat, path), metadata);
    }
    let directory = path.strip_suffix(b"/stat").unwrap();
    for flags in [0x10000, 0x210000] {
        let dir = request(service, 0, [OPENAT, cwd, 0, flags], directory).0;
        assert!(dir >= 0, "opening process directory returned {dir}");
        let dir = u64::try_from(dir).unwrap();
        let stat = request(service, 0, [NEWFSTATAT, cwd, 0, 0], directory);
        assert_eq!(stat.0, 0);
        assert_eq!(request(service, 0, [NEWFSTATAT, dir, 0, 0x1000], b""), stat);
        assert_eq!(request(service, 0, [NEWFSTATAT, dir, 0, 0], b"stat"), metadata);
        let stat_fd = request(service, 0, [OPENAT, dir, 0, 0], b"stat").0;
        let stat_fd = u64::try_from(stat_fd).unwrap();
        assert_eq!(request(service, 0, [READ, stat_fd, 0, 256], b"").1, expected);
        assert_eq!(request(service, 0, [CLOSE, stat_fd, 0, 0], b"").0, 0);
        let entries = request(service, 0, [GETDENTS64, dir, 0, 256], b"");
        if flags == 0x10000 {
            assert!(entries.1.windows(5).any(|name| name == b"stat\0"));
        } else {
            assert_eq!(entries.0, -9);
        }
        assert_eq!(request(service, 0, [CLOSE, dir, 0, 0], b"").0, 0);
    }
    let mut data = Vec::new();
    loop {
        let (n, bytes) = request(service, 0, [READ, fd, 0, 5], &[]);
        assert_eq!(n, bytes.len() as i64);
        if n == 0 { break; }
        data.extend(bytes);
        assert!(data.len() <= expected.len());
    }
    assert_eq!(data, expected);
    assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
}

fn list_open_descriptors(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let open = |base| [OPENAT, base, 0, 0x90000];
    let root = u64::try_from(request(service, 0, open((-100i64) as u64), b"/proc").0).unwrap();
    let mut pids = Vec::new();
    loop {
        let (count, entry) = request(service, 0, [GETDENTS64, root, 0, 32], &[]);
        if count == 0 { break; }
        assert_eq!(count as usize, entry.len());
        let name = entry[19..].split(|b| *b == 0).next().unwrap();
        if let Ok(pid) = std::str::from_utf8(name).unwrap().parse::<u32>() {
            assert_eq!(entry[18], 4);
            assert_ne!(pid, 0);
            assert!(!pids.contains(&pid));
            pids.push(pid);
        }
    }
    assert!(pids.contains(&1));
    let stat_pid = [NEWFSTATAT, (-100i64) as u64, 0, 0];
    for name in [b"/proc/1".as_slice(), b"/proc/1/"] {
        service.take_progress();
        let (rc, metadata) = request(service, 0, stat_pid, name);
        assert!(service.take_progress());
        assert!(!service.take_progress());
        assert_eq!(rc, 0, "{name:?}");
        assert_eq!(u64::from_le_bytes(metadata[8..16].try_into().unwrap()), 0x20001);
        assert_eq!(u32::from_le_bytes(metadata[24..28].try_into().unwrap()), 0o40555);
    }
    for name in [b"/proc/0".as_slice(), b"/proc/01", b"/proc/4294967296"] {
        assert_eq!(request(service, 0, stat_pid, name).0, -2);
    }
    for (pid, flags, error) in [(0, 0, -22), (1, 1, -22), (2147483647, 0, -3)] {
        assert_eq!(request(service, 0, [434, pid, flags, 0], &[]).0, error);
    }
    let pidfd = u64::try_from(request(service, 0, [434, 1, 0, 0], &[]).0).unwrap();
    assert_eq!(request(service, 0, [FCNTL, pidfd, 1, 0], &[]).0, 1);
    assert_eq!(poll_one(service, 0, pidfd, 1).0, 0);
    assert_eq!(request(service, 0, [CLOSE, pidfd, 0, 0], &[]).0, 0);
    check_process_stat(service, b"/proc/self/stat", "1 (app) R 0");
    check_process_stat(service, b"/proc/1/stat", "1 (app) R 0");
    assert_eq!(request(service, 0, [OPENAT, (-100i64) as u64, 0, 0], b"/proc/0/stat").0, -2);
    let cwd = request(service, 0, [GETCWD, 0, 0, 256], &[]).1;
    let target = cwd.strip_suffix(&[0]).unwrap();
    for path in [b"/proc/self/cwd".as_slice(), b"/proc/1/cwd"] {
        for limit in [1, 256] {
            let (rc, link) = request(service, 0, [READLINK, 0, 0, limit], path);
            let len = target.len().min(limit as usize);
            assert_eq!(rc, len as i64);
            assert_eq!(link, &target[..len]);
        }
        assert_eq!(request(service, 0, [READLINK, 0, 0, 0], path).0, -22);
    }
    for path in [b"/proc/0/cwd".as_slice(), b"/proc/01/cwd", b"/proc/4294967296/cwd"] {
        assert_eq!(request(service, 0, [READLINK, 0, 0, 256], path).0, -2);
    }
    let listing = u64::try_from(request(service, 0, open(root), b"self/fd/").0).unwrap();
    let closed = u64::try_from(request(service, 0, open(root), b"self/fd/").0).unwrap();
    assert_eq!(request(service, 0, [CLOSE, closed, 0, 0], &[]).0, 0);
    let mut found = Vec::new();
    loop {
        let (count, entry) = request(service, 0, [GETDENTS64, listing, 0, 32], &[]);
        if count == 0 { break; }
        assert_eq!(count as usize, entry.len());
        let name = entry[19..].split(|b| *b == 0).next().unwrap();
        if name.starts_with(b".") { continue; }
        assert_eq!(entry[18], 10);
        let fd = std::str::from_utf8(name).unwrap().parse::<u64>().unwrap();
        let (rc, stat) = request(service, 0, [NEWFSTATAT, listing, 0, 0], name);
        assert_eq!(rc, 0, "stat proc link {fd}");
        if fd == root || fd == listing {
            assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()) & 0o170000, 0o040000);
        }
        assert!(!found.contains(&fd));
        found.push(fd);
    }
    assert_eq!(request(service, 0, [NEWFSTATAT, listing, 0, 0], closed.to_string().as_bytes()).0, -2);
    assert!(found.contains(&root) && found.contains(&listing) && !found.contains(&closed));
    for fd in [root, listing] { assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0); }
}

fn tmpfs_space_accounting(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let stats = |s: &mut sockets::SocketService, fd, path: &[u8]| {
        let flags = if path.is_empty() { 0x1000 } else { 0 };
        let (rc, record) = request(s, 0, [NEWFSTATAT, fd, STAT_FILESYSTEM, flags], path);
        assert_eq!((rc, record.len()), (0, STATFS_BYTES));
        let field = |n: usize| u64::from_ne_bytes(record[n*8..n*8+8].try_into().unwrap());
        assert_eq!(field(0), 0x01021994);
        assert_eq!(field(3), field(4));
        assert!(field(2) >= field(3) && field(5) >= field(6));
        (field(3), field(6))
    };
    let before = stats(service, cwd, b"/dev/shm");
    let path = b"/tmp/space-check";
    let fd = request(service, 0, [OPENAT, cwd, 0o600, 0xc2], path).0;
    let fd = u64::try_from(fd).unwrap();
    assert_eq!(request(service, 0, [WRITE, fd, 0, 1], b"x").0, 1);
    let used = (before.0 - 1, before.1 - 1);
    assert_eq!(stats(service, cwd, path), used);
    assert_eq!(request(service, 0, [UNLINKAT, cwd, 0, 0], path).0, 0);
    assert_eq!(stats(service, fd, b""), used);
    assert_eq!(request(service, 0, [NEWFSTATAT, cwd, STAT_FILESYSTEM, 0], path).0, -2);
    assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    assert_eq!(stats(service, cwd, b"/tmp"), before);
}

fn root_directory_cleanup(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let root = request(service, 0, [OPENAT, cwd, 0, 0x90000], b"/").0;
    let root = u64::try_from(root).unwrap();
    let path = b"tmp/root-child";
    let file = request(service, 0, [OPENAT, root, 0o600, 0xc2], path).0;
    let file = u64::try_from(file).unwrap_or_else(|_| panic!("open relative to root returned {file}"));
    assert_eq!(request(service, 0, [CLOSE, file, 0, 0], &[]).0, 0);
    let stat = [NEWFSTATAT, cwd, 0, 0];
    assert_eq!(request(service, 0, stat, b"/tmp/root-child").0, 0);
    assert_eq!(request(service, 0, [UNLINKAT, root, 0, 0], path).0, 0);
    assert_eq!(request(service, 0, stat, b"/tmp/root-child").0, -2);
    assert_eq!(request(service, 0, [CLOSE, root, 0, 0], &[]).0, 0);
}

// Recursive removal keeps the ancestor descriptors open and scans a duplicate
// at the leaf. Cross the low descriptor range and reuse the slots on each pass.
fn recursive_directory_cleanup(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let components = ["tree", "workspace", "project", ".git", "objects", "01", "a", "b", "c"];
    for _ in 0..32 {
        let mut path = String::from("/tmp");
        let mut parent = cwd;
        let mut stack = Vec::new();
        for name in components {
            path.push('/');
            path.push_str(name);
            assert_eq!(request(service, 0, [MKDIR, 0, 0o700, 0], path.as_bytes()).0, 0);
            let relative = if parent == cwd { path.as_str() } else { name };
            let fd = request(service, 0, [OPENAT, parent, 0, 0x90000], relative.as_bytes()).0;
            assert!(fd >= 0, "open {path}: {fd}");
            stack.push((parent, relative.to_owned()));
            parent = fd as u64;
        }
        let file = request(service, 0, [OPENAT, parent, 0o600, 0xc2], b"leaf").0;
        assert!(file >= 0);
        assert_eq!(request(service, 0, [CLOSE, file as u64, 0, 0], &[]).0, 0);
        let copy = request(service, 0, [FCNTL, parent, 1030, 0], &[]).0;
        assert!(copy >= 0, "duplicate directory: {copy}");
        let (_, entries) = request(service, 0, [GETDENTS64, copy as u64, 0, 256], &[]);
        assert!(entries.windows(5).any(|name| name == b"leaf\0"));
        assert_eq!(request(service, 0, [CLOSE, copy as u64, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [UNLINKAT, parent, 0, 0], b"leaf").0, 0);
        while let Some((dir, name)) = stack.pop() {
            assert_eq!(request(service, 0, [CLOSE, parent, 0, 0], &[]).0, 0);
            assert_eq!(request(service, 0, [UNLINKAT, dir, 0, 0x200], name.as_bytes()).0, 0);
            parent = dir;
        }
    }
}

// scandir(fd) duplicates its input and rewinds the shared cursor on close.
fn scan_directory_by_descriptor(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let path = b"/tmp/copy";
    let file = request(service, 0, [OPENAT, cwd, 0o600, 0xc2], path).0;
    assert!(file >= 0);
    let link = format!("/proc/1/fd/{file}");
    assert_eq!(request(service, 0, [READLINK, 0, 0, 256], link.as_bytes()), (path.len() as i64, path.to_vec()));
    assert_eq!(request(service, 0, [READLINK, 0, 0, 4], link.as_bytes()), (4, b"/tmp".to_vec()));
    for bad in ["/proc/0/fd/1", "/proc/self/fd/+1", "/proc/self/fd/4294967296"] {
        assert_eq!(request(service, 0, [READLINK, 0, 0, 256], bad.as_bytes()).0, -2);
    }
    assert_eq!(request(service, 0, [CLOSE, file as u64, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [READLINK, 0, 0, 256], link.as_bytes()).0, -2);
    let mut packet = vec![0; 32];
    packet[16..24].copy_from_slice(&123i64.to_ne_bytes());
    packet.extend_from_slice(path);
    assert_eq!(request(service, 0, [UTIMENSAT, cwd, 1, 0], &packet).0, 0);
    let (ret, stat) = request(service, 0, [NEWFSTATAT, cwd, 0, 0], path);
    assert_eq!(ret, 0);
    assert_eq!(&stat[88..96], &123i64.to_ne_bytes());
    let held = u64::try_from(request(service, 0, [OPENAT, cwd, 0, 0], path).0).unwrap();
    assert_eq!(request(service, 0, [UNLINK, 0, 0, 0], path).0, 0);
    assert_eq!(request(service, 0, [UTIMENSAT, cwd, 1, 0], &packet).0, -2);
    let deleted = format!("/proc/self/fd/{held}");
    assert_eq!(request(service, 0, [READLINK, 0, 0, 256], deleted.as_bytes()).1, b"/tmp/copy (deleted)");
    assert_eq!(request(service, 0, [CLOSE, held, 0, 0], &[]).0, 0);
    let dir = b"/tmp/scan";
    assert_eq!(request(service, 0, [MKDIR, 0, 0o700, 0], dir).0, 0);
    let fd = request(service, 0, [OPENAT, cwd, 0, 0x90000], dir).0;
    assert!(fd >= 0);
    let fd = fd as u64;
    assert_eq!(request(service, 0, [MKDIR, fd, 0o750, 0], b"subdir").0, 0);
    assert_eq!(request(service, 0, [CHOWN, fd, 65534, (0x100 << 32) | 65534], b"subdir").0, 0);
    assert_eq!(request(service, 0, [CHOWN, fd, 0, 65534], b"subdir").0, -1);
    assert_eq!(request(service, 0, [CHMOD, fd, 0o750, 0], b"subdir/./").0, 0);
    let mut times = [0; 41];
    times[32..].copy_from_slice(b"subdir/./");
    assert_eq!(request(service, 0, [UTIMENSAT, fd, 1, 0], &times).0, 0);
    assert_eq!(request(service, 0, [UNLINKAT, cwd, 0, 0x200], b"/tmp/scan/subdir").0, 0);
    assert_eq!(request(service, 0, [MKDIR, u64::MAX, 0o750, 0], b"invalid").0, -9);
    let copy = request(service, 0, [FCNTL, fd, 1030, 0], &[]).0;
    assert!(copy >= 0, "F_DUPFD_CLOEXEC returned {copy}");
    let copy = copy as u64;
    let before = request(service, 0, [GETCWD, 0, 0, 256], &[]).1;
    assert_eq!(request(service, 0, [FCHDIR, copy, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [GETCWD, 0, 0, 256], &[]).1, b"/tmp/scan\0");
    assert_eq!(request(service, 0, [UTIMENSAT, copy, 0, 0], &packet[..32]).0, 0);
    let (rc, stat) = request(service, 0, [NEWFSTATAT, cwd, 0, 0], dir);
    assert_eq!(rc, 0);
    assert_eq!(&stat[88..96], &123i64.to_ne_bytes());
    assert_eq!(request(service, 0, [CHDIR, 0, 0, 0], &before[..before.len()-1]).0, 0);
    assert_ne!(fd, copy);
    assert_eq!(request(service, 0, [FCNTL, copy, 1, 0], &[]).0, 1);
    let first = request(service, 0, [GETDENTS64, copy, 0, 128], &[]);
    assert!(first.0 > 0);
    assert_eq!(request(service, 0, [GETDENTS64, fd, 0, 128], &[]).0, 0);
    assert_eq!(request(service, 0, [LSEEK, copy, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, copy, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [GETDENTS64, fd, 0, 128], &[]), first);
    assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CHDIR, 0, 0, 0], dir).0, 0);
    assert_eq!(request(service, 0, [UNLINKAT, cwd, 0, 0x200], dir).0, 0);
    assert_eq!(request(service, 0, [GETCWD, 0, 0, 256], &[]).0, -2);
    assert_eq!(request(service, 0, [READLINK, 0, 0, 256], b"/proc/self/cwd").1, b"/tmp/scan (deleted)");
    assert_eq!(request(service, 0, [READLINK, 0, 0, 12], b"/proc/self/cwd").1, b"/tmp/scan (d");
    assert_eq!(request(service, 0, [CHDIR, 0, 0, 0], &before[..before.len()-1]).0, 0);
}

// Passenger keeps a directory handle and opens its worker's response relative to it.
fn response_file_under_directory_fd(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let dir = b"/tmp/spawn-response";
    assert_eq!(request(service, 0, [MKDIR, 0, 0o700, 0], dir).0, 0);
    let fd = request(service, 0, [OPENAT, cwd, 0, 0x10000 | 0x20000], dir).0;
    assert!(fd >= 0, "opening runtime directory returned {fd}");
    let fd = fd as u64;
    let mut journey = Vec::new();
    for step in 0..28 {
        let path = format!("/tmp/spawn-step-{step}");
        assert_eq!(request(service, 0, [MKDIR, 0, 0o700, 0], path.as_bytes()).0, 0);
        let directory = request(service, 0, [OPENAT, cwd, 0, 0x90000], path.as_bytes()).0 as u64;
        assert!(open_files::HIGH_FILE_FDS.contains(&directory));
        assert_eq!(request(service, 0, [FCNTL, directory, 1, 0], &[]).0, 1);
        assert_eq!(request(service, 0, [NEWFSTATAT, directory, 0, 0x1000], &[]).0, 0);
        journey.push(directory);
    }
    let output = request(service, 0, [OPENAT, fd, 0o600, 0x41], b"properties").0;
    assert!(output >= 0);
    assert_eq!(request(service, 0, [FCHOWN, output as u64, 65534, 65534], &[]).0, 0);
    assert_eq!(request(service, 2, [FCHOWN, output as u64, 65534, 65534], &[]).0, -9);
    assert_eq!(request(service, 0, [FCHOWN, output as u64, 0, 65534], &[]).0, -1);
    assert_eq!(request(service, 0, [WRITE, output as u64, 0, 2], b"ok").0, 2);
    assert_eq!(request(service, 0, [CLOSE, output as u64, 0, 0], &[]).0, 0);
    for directory in journey { assert_eq!(request(service, 0, [CLOSE, directory, 0, 0], &[]).0, 0); }
    let input = request(service, 0, [OPENAT, fd, 0, 0x20000], b"properties").0;
    assert!(input >= 0);
    assert_eq!(request(service, 0, [READ, input as u64, 0, 2], &[]), (2, b"ok".to_vec()));
    assert_eq!(request(service, 0, [CLOSE, input as u64, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [MKNODAT, fd, 0, 0o020600], b"device").0, -1);
    assert_eq!(request(service, 0, [MKNODAT, fd, 0, 0o010600], b"finish").0, 0);
    let path = b"/tmp/spawn-response/finish";
    assert_eq!(request(service, 2, [OPENAT, cwd, 0, 0x801], path).0, -6);
    let reader = request(service, 0, [OPENAT, fd, 0, 0x800], b"finish").0;
    assert!(reader >= 0);
    let writer = request(service, 2, [OPENAT, cwd, 0, 1], path).0;
    assert!(writer >= 0);
    assert_eq!(request(service, 0, [READ, reader as u64, 0, 1], &[]).0, -11);
    assert_eq!(request(service, 2, [WRITE, writer as u64, 0, 1], b"1").0, 1);
    assert_eq!(request(service, 2, [CLOSE, writer as u64, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [READ, reader as u64, 0, 1], &[]), (1,b"1".to_vec()));
    assert_eq!(request(service, 0, [READ, reader as u64, 0, 1], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, reader as u64, 0, 0], &[]).0, 0);
    let waiter = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[0], peer: &shared_memory_mappings::SOCKET_RETURN[0] };
    let mut open = [OPENAT, fd, 0, 0x20000].map(u64::to_le_bytes).concat();
    open.extend_from_slice(b"finish");
    assert!(waiter.send(&open));
    let mut frame = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 8];
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    let writer = request(service, 2, [OPENAT, cwd, 0, 1], path).0;
    assert!(writer >= 0);
    assert_eq!(request(service, 2, [WRITE, writer as u64, 0, 1], b"1").0, 1);
    assert_eq!(request(service, 2, [CLOSE, writer as u64, 0, 0], &[]).0, 0);
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(8));
    let reader = u64::from_le_bytes(reply);
    assert_eq!(request(service, 0, [READ, reader, 0, 1], &[]), (1,b"1".to_vec()));
    assert_eq!(request(service, 0, [CLOSE, reader, 0, 0], &[]).0, 0);
    // GNU rm holds a duplicate while getdents64 advances the shared cursor,
    // then removes the children relative to that duplicate.
    let duplicate = request(service, 0, [FCNTL, fd, 1030, 3], &[]).0 as u64;
    assert!(open_files::HIGH_FILE_FDS.contains(&duplicate) && duplicate != fd);
    assert_eq!(request(service, 0, [CHMOD, duplicate, 0o640, 0x100], b"properties").0, 0);
    let (rc, record) = request(service, 0, [NEWFSTATAT, fd, 0, 0], b"properties");
    assert_eq!(rc, 0);
    assert_eq!(u32::from_ne_bytes(record[24..28].try_into().unwrap()) & 0o777, 0o640);
    assert_eq!(request(service, 0, [CHMOD, u32::MAX.into(), 0o644, 0], b"properties").0, -9);
    assert_eq!(request(service, 0, [CHMOD, duplicate, 0o644, 0x80], b"properties").0, -22);
    assert_eq!(request(service, 0, [NEWFSTATAT, cwd, 0, 0x100], b"/").0, 0);
    assert_eq!(request(service, 0, [UNLINKAT, cwd, 0, 0x200], dir).0, -39);
    let (bytes, contents) = request(service, 0, [GETDENTS64, fd, 0, 96], &[]);
    assert!(bytes > 0);
    assert!(contents.windows(11).any(|name| name == b"properties\0"));
    assert_eq!(request(service, 0, [UNLINKAT, duplicate, 0, 0], b"properties").0, 0);
    let (_, rest) = request(service, 0, [GETDENTS64, duplicate, 0, 96], &[]);
    assert!(rest.windows(7).any(|name| name == b"finish\0") || contents.windows(7).any(|name| name == b"finish\0"));
    assert_eq!(request(service, 0, [UNLINKAT, duplicate, 0, 0], b"finish").0, 0);
    assert_eq!(request(service, 0, [UNLINKAT, cwd, 0, 0x200], dir).0, 0);
    assert_eq!(request(service, 0, [MKDIR, 0, 0o700, 0], dir).0, 0);
    assert_eq!(request(service, 0, [UNLINKAT, duplicate, 0, 0], b"next").0, -9);
    assert_eq!(request(service, 0, [CLOSE, duplicate, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
}

// A shell may close stderr before duplicating a pipe at the lowest free descriptor.
fn pipe_can_replace_closed_stderr(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let endpoint_index = 2;
    let (result, pair) = request(service, endpoint_index, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(result, 0);
    let reader = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    let saved = request(service, endpoint_index, [FCNTL, 2, 0, 10], &[]).0 as u64;
    assert_eq!(saved, 10.max(sockets::CONSOLE_ALIAS_BASE));
    assert_eq!(request(service, endpoint_index, [CLOSE, 2, 0, 0], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [FCNTL, writer, 0, 2], &[]).0, 2);
    assert_eq!(request(service, endpoint_index, [WRITE, 2, 0, 2], b"ok").0, 2);
    assert_eq!(request(service, endpoint_index, [READ, reader, 0, 2], &[]), (2, b"ok".to_vec()));
    assert_eq!(request(service, endpoint_index, [DUP2, saved, 2, 0], &[]).0, 2);
    for fd in [saved, writer] { assert_eq!(request(service, endpoint_index, [CLOSE, fd, 0, 0], &[]).0, 0); }
    assert_eq!(request(service, endpoint_index, [READ, reader, 0, 2], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [CLOSE, reader, 0, 0], &[]).0, 0);
}

fn console_duplicates_belong_to_each_process(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let last = crate::open_files::FILE_FD - 1;
    assert_eq!(request(service, 0, [FCNTL, 2, 0, last], &[]).0, last as i64);
    assert_eq!(request(service, 0, [FCNTL, 2, 0, last], &[]).0, -24);
    assert_eq!(request(service, 0, [CLOSE, last, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [FCNTL, 2, 0, last], &[]).0, last as i64);
    assert_eq!(request(service, 0, [CLOSE, last, 0, 0], &[]).0, 0);
    let fd = request(service, 0, [FCNTL, 2, 1030, 10], &[]).0;
    assert_eq!(fd, 10.max(sockets::CONSOLE_ALIAS_BASE as i64));
    assert_eq!(request(service, 0, [FCNTL, fd as u64, 1, 0], &[]).0, 1);
    assert_eq!(request(service, 2, [FCNTL, 1, 0, 10], &[]).0, fd);
    assert_eq!(request(service, 2, [CLOSE, fd as u64, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [FCNTL, fd as u64, 1, 0], &[]).0, 1);
    assert_eq!(request(service, 0, [CLOSE, fd as u64, 0, 0], &[]).0, 0);
}

fn save_stdin_for_here_document(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let saved = request(service, 0, [FCNTL, 0, 0, 10], &[]).0;
    assert_eq!(saved, 10.max(sockets::CONSOLE_ALIAS_BASE as i64));
    let saved = saved as u64;
    assert_eq!(request(service, 0, [FCNTL, saved, 2, 1], &[]).0, 0);
    let (result, pair) = request(service, 0, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(result, 0);
    let reader = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    assert_eq!(request(service, 0, [WRITE, writer, 0, 3], b"abc").0, 3);
    assert_eq!(request(service, 0, [CLOSE, writer, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [DUP2, reader, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, reader, 0, 0], &[]).0, 0);
    // A reader probing stdin's current offset must still be able to drain it.
    assert_eq!(request(service, 0, [LSEEK, 0, 0, 1], &[]).0, -29);
    assert_eq!(request(service, 0, [LSEEK, reader, 0, 1], &[]).0, -9);
    assert_eq!(request(service, 0, [READ, 0, 0, 3], &[]), (3, b"abc".to_vec()));
    assert_eq!(request(service, 0, [DUP2, saved, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [FCNTL, 0, 1, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, saved, 0, 0], &[]).0, 0);
}

fn reopen_inherited_pipe(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let (ret, pair) = request(service, 0, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(ret, 0);
    let reader = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    let path = format!("/dev/fd/{reader}");
    let cwd = -100i64 as u64;
    let stat = request(service, 0, [NEWFSTATAT, cwd, 0, 0], path.as_bytes());
    assert_eq!(stat.0, 0);
    assert_eq!(stat, request(service, 0, [NEWFSTATAT, reader, 0, 0x1000], &[]));
    let copy = request(service, 0, [OPENAT, cwd, 0, 0x80000], path.as_bytes()).0;
    assert!(copy >= 0);
    let copy = copy as u64;
    assert_eq!(request(service, 0, [FCNTL, copy, 1, 0], &[]).0, 1);
    assert_eq!(request(service, 0, [CLOSE, reader, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [OPENAT, cwd, 0, 0], path.as_bytes()).0, -2);
    assert_eq!(request(service, 0, [WRITE, writer, 0, 2], b"ok").0, 2);
    assert_eq!(request(service, 0, [READ, copy, 0, 2], &[]), (2, b"ok".to_vec()));
    for fd in [copy, writer] { assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0); }
}

fn blocking_pipe_read_waits_for_data(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let (result, bytes) = request(service, 0, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(result, 0);
    let reader = u32::from_le_bytes(bytes[..4].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(bytes[4..].try_into().unwrap()) as u64;
    let waiter = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[0], peer: &shared_memory_mappings::SOCKET_RETURN[0] };
    assert!(waiter.send(&[READ, reader, 0, 1].map(u64::to_le_bytes).concat()));
    let mut frame = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 9];
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    // Two calls from the same peer force the cursor past the blocked
    // reader on wraparound. One scan and one reply suffice for each.
    let peer = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[1], peer: &shared_memory_mappings::SOCKET_RETURN[1] };
    for _ in 0..2 {
        assert!(peer.send(&[IOCTL, 1, u64::MAX, 0].map(u64::to_le_bytes).concat()));
        service.poll(&mut frame);
        service.poll(&mut frame);
        assert_eq!(peer.receive(&mut reply), ReceiveResult::Message(8));
        assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), -25);
    }
    waiter.interrupt_read();
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), -4);
    // Termination can arrive before the service accepts a call or after it parks.
    // The next request on this endpoint must still receive its own response.
    for service_already_polled in [false, true] {
        assert!(waiter.send(&[READ, reader, 0, 1].map(u64::to_le_bytes).concat()));
        if service_already_polled {
            poll_rpc_endpoints(service, &mut frame);
            assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
        }
        waiter.cancel_call();
        poll_rpc_endpoints(service, &mut frame);
        assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(8));
        assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), -4);
    }
    assert!(waiter.send(&[READ, reader, 0, 1].map(u64::to_le_bytes).concat()));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    assert_eq!(request(service, 1, [WRITE, writer, 0, 1], b"x").0, 1);
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(9));
    assert_eq!(reply, [1, 0, 0, 0, 0, 0, 0, 0, b'x']);
    // A blocking write larger than one IPC message must wait for the reader
    // and deliver the tail. A read returns the available prefix immediately.
    let block = [42; LIMIT];
    let write = [WRITE, writer, ASK_FILE_CONTINUATION, LIMIT as u64];
    let read = [READ, reader, ASK_FILE_CONTINUATION, LIMIT as u64];
    assert_eq!(request(service, 0, write, &block).0, FULL_FILE_CHUNK);
    let mut tail = [WRITE, writer, CONTINUE_FILE_IO, 3].map(u64::to_le_bytes).concat();
    tail.extend_from_slice(b"end");
    assert!(waiter.send(&tail));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    assert_eq!(request(service, 1, read, &[]), (LIMIT as i64, block.to_vec()));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(&reply[..8], &3i64.to_le_bytes());
    assert_eq!(request(service, 1, read, &[]), (3, b"end".to_vec()));
    assert_eq!(request(service, 0, [FCNTL, writer, 4, 0x800], &[]).0, 0);
    assert_eq!(request(service, 0, write, &block).0, LIMIT as i64);
    assert_eq!(request(service, 0, [WRITE, writer, 0, 1], b"x").0, -11);
    assert_eq!(request(service, 1, read, &[]), (LIMIT as i64, block.to_vec()));
    assert_eq!(request(service, 0, [FCNTL, reader, 4, 0x800], &[]).0, 0);
    assert_eq!(request(service, 0, [READ, reader, 0, 1], &[]).0, -11);
    assert_eq!(request(service, 0, [CLOSE, writer, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [READ, reader, 0, 1], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, reader, 0, 0], &[]).0, 0);
}

// A subprocess can close the final writer by exiting without sending a socket request.
fn subprocess_exit_wakes_pipe_poll(service: &mut sockets::SocketService, endpoint_index: usize) {
    use service_request_encoding::*;
    let fork_vm = &shared_memory_mappings::SOCKET_CALL[endpoint_index];
    fork_vm.file_table.store(endpoint_index as u16, Relaxed);
    let (ret, fds) = request(service, endpoint_index, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(ret, 0);
    let reader = u32::from_le_bytes(fds[..4].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(fds[4..].try_into().unwrap()) as u64;
    fork_vm.vfork_generation.store(65536, std::sync::atomic::Ordering::Release);
    assert_eq!(request(service, endpoint_index, [CLOSE, writer, 0, 0], &[]).0, 0);
    let waiter = RpcEndpoint { outbound: RpcDirection::SocketCall, own: fork_vm, peer: &shared_memory_mappings::SOCKET_RETURN[endpoint_index] };
    assert!(waiter.send(&[POLL, u64::MAX, u64::MAX, u64::MAX, reader | (1 << 32)].map(u64::to_le_bytes).concat()));
    let mut frame = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 10];
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    if endpoint_index != 0 {
        // Imports in another process must leave this pipe waiter parked.
        let before = service.retries[endpoint_index];
        let dir = request(service, 0, [OPENAT, (-100i64) as u64, 0, 0], b"/proc").0;
        assert!(dir >= 3);
        assert_eq!(request(service, 0, [CLOSE, dir as u64, 0, 0], &[]).0, 0);
        poll_rpc_endpoints(service, &mut frame);
        assert_eq!(service.retries[endpoint_index], before);
    }
    fork_vm.vfork_generation.store(0, std::sync::atomic::Ordering::Release);
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(10));
    assert_ne!(u16::from_le_bytes(reply[8..].try_into().unwrap()) & 16, 0);
    assert_eq!(request(service, endpoint_index, [CLOSE, reader, 0, 0], &[]).0, 0);
    fork_vm.file_table.store(0, Relaxed);
}

fn daemon_parent_exit_releases_its_pipe_writer(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let (ret, fds) = request(service, 0, [PIPE2, 0, 0x800, 0], &[]);
    assert_eq!(ret, 0);
    let reader = u64::from(u32::from_le_bytes(fds[..4].try_into().unwrap()));
    let writer = u64::from(u32::from_le_bytes(fds[4..].try_into().unwrap()));
    let endpoint_index = shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(0);
    let fork_endpoint = &shared_memory_mappings::SOCKET_CALL[endpoint_index];
    fork_endpoint.file_table.store(shared_memory_mappings::guest_memory_layout::fork_vm_table(0) as u16, Relaxed);
    fork_endpoint.fork_generation.store(100, std::sync::atomic::Ordering::Release);
    assert_eq!(request(service, endpoint_index, [CLOSE, writer, 0, 0], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [READ, reader, 0, 1], &[]).0, -11);
    shared_memory_mappings::SOCKET_CALL[0].exited_generation.store(1, std::sync::atomic::Ordering::Release);
    assert_eq!(request(service, endpoint_index, [READ, reader, 0, 1], &[]).0, 0);
    fork_endpoint.fork_generation.store(0, Relaxed);
    shared_memory_mappings::SOCKET_CALL[0].exited_generation.store(0, Relaxed);
}

fn daemon_can_redirect_its_standard_streams(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let endpoint_index = 2;
    let (null, _) = request(service, endpoint_index, [OPENAT, (-100i64) as u64, 0, 2 | 0x400], b"/dev/null");
    assert!(null >= 3);
    for target in [0, 1] {
        assert_eq!(request(service, endpoint_index, [DUP2, null as u64, target, 0], &[]).0, target as i64);
    }
    // Replace a file with a pipe and back. Failed replacement must leave
    // the writer usable. Successful replacement drops its final reference.
    let (result, pair) = request(service, endpoint_index, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(result, 0);
    let reader = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    assert_eq!(request(service, endpoint_index, [DUP2, writer, 1, SOCK_CLOEXEC], &[]).0, 1);
    assert_eq!(request(service, endpoint_index, [CLOSE, writer, 0, 0], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [DUP2, u64::MAX, 1, 0], &[]).0, -9);
    assert_eq!(request(service, endpoint_index, [WRITE, 1, 0, 2], b"ok").0, 2);
    assert_eq!(request(service, endpoint_index, [READ, reader, 0, 2], &[]), (2, b"ok".to_vec()));
    assert_eq!(request(service, endpoint_index, [DUP2, null as u64, 1, 0], &[]).0, 1);
    assert_eq!(request(service, endpoint_index, [FCNTL, 1, 1, 0], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [READ, reader, 0, 2], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [CLOSE, reader, 0, 0], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [CLOSE, null as u64, 0, 0], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [READ, 0, 0, 4], &[]).0, 0);
    assert_eq!(request(service, endpoint_index, [WRITE, 1, 0, 4], b"test").0, 4);
    for fd in [0, 1] { assert_eq!(request(service, endpoint_index, [CLOSE, fd, 0, 0], &[]).0, 0); }
}

fn fork_vm_processes_share_inherited_pipe(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    use shared_memory_mappings::guest_memory_layout::{fork_vm_endpoint_index, fork_vm_table, SUBPROCESS_TABLE};
    let parent = SUBPROCESS_TABLE;
    let (result, descriptors) = request(service, parent, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(result, 0);
    let reader = u32::from_le_bytes(descriptors[..4].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(descriptors[4..].try_into().unwrap()) as u64;
    for fork_vm in [1, 2] {
        let page = &shared_memory_mappings::SOCKET_CALL[fork_vm_endpoint_index(fork_vm)];
        page.file_table.store(fork_vm_table(fork_vm) as u16, Relaxed);
        page.fork_parent_table.store(parent as u16, Relaxed);
        page.fork_generation.store(100 + fork_vm as u32, std::sync::atomic::Ordering::Release);
        if fork_vm == 1 {
            // A new child can wait for inheritance before making any call.
            service.poll(&mut [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY]);
            assert_eq!(shared_memory_mappings::SOCKET_RETURN[fork_vm_endpoint_index(fork_vm)].inherited_pid.load(Relaxed), 101);
        }
    }
    assert_eq!(request(service, parent, [CLOSE, writer, 0, 0], &[]).0, 0);
    shared_memory_mappings::SOCKET_CALL[fork_vm_endpoint_index(1)].fork_generation.store(0, std::sync::atomic::Ordering::Release);
    let fork_endpoint = fork_vm_endpoint_index(2);
    let path = b"/tmp/worker.log";
    let file = request(service, fork_endpoint, [OPENAT, (-100i64) as u64, 0o600, 0x41], path).0;
    assert!(file >= 3);
    for fd in [1, 2] {
        assert_eq!(request(service, fork_endpoint, [DUP2, file as u64, fd, 0], &[]).0, fd as i64);
        let link = format!("/proc/102/fd/{fd}");
        assert_eq!(request(service, parent, [READLINK, 0, 0, 256], link.as_bytes()), (path.len() as i64, path.to_vec()));
        assert_eq!(request(service, fork_endpoint, [CLOSE, fd, 0, 0], &[]).0, 0);
        assert_eq!(request(service, parent, [READLINK, 0, 0, 256], link.as_bytes()).0, -2);
    }
    assert_eq!(request(service, fork_endpoint, [CLOSE, file as u64, 0, 0], &[]).0, 0);
    assert_eq!(request(service, fork_endpoint, [UNLINK, 0, 0, 0], path).0, 0);
    for (source, target) in [(reader,3), (writer,4), (3,0), (4,1), (4,2)] {
        assert_eq!(request(service, fork_endpoint, [DUP2, source, target, 0], &[]).0, target as i64);
    }
    for fd in [3,4] { assert_eq!(request(service, fork_endpoint, [CLOSE, fd, 0, 0], &[]).0, 0); }
    assert_eq!(request(service, fork_endpoint, [WRITE, 1, 0, 1], b"w").0, 1);
    assert_eq!(request(service, parent, [READ, reader, 0, 1], &[]), (1, b"w".to_vec()));
    // Reuse the first child VM as a child of the second. Its parent now
    // has a higher VM number and a different set of standard descriptors.
    let utility = fork_vm_endpoint_index(1);
    shared_memory_mappings::SOCKET_CALL[utility].fork_parent_table.store(fork_vm_table(2) as u16, Relaxed);
    shared_memory_mappings::SOCKET_CALL[utility].file_table.store(fork_vm_table(1) as u16, Relaxed);
    shared_memory_mappings::SOCKET_CALL[utility].fork_generation.store(206, std::sync::atomic::Ordering::Release);
    assert_eq!(request(service, utility, [WRITE, 2, 0, 1], b"u").0, 1);
    let stat_pid = [NEWFSTATAT, (-100i64) as u64, 0, 0x100];
    assert_eq!(request(service, utility, stat_pid, b"/proc/206").0, 0);
    assert_eq!(request(service, 0, stat_pid, b"/proc/101").0, -2);
    check_process_stat(service, b"/proc/206/stat", "206 (app) R 102");
    let pidfd = u64::try_from(request(service, 0, [434, 206, 0, 0], &[]).0).unwrap();
    let open = [OPENAT, (-100i64) as u64, 0, 0];
    assert_eq!(request(service, 0, open, b"/proc/101/stat").0, -2);
    if shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() {
        let exe = b"/proc/206/exe";
        let link = [READLINK, 0, 0, 256];
        assert_eq!(request(service, 0, link, exe).0, -2);
        shared_memory_mappings::SOCKET_CALL[utility].fork_vm_program.store(1, Relaxed);
        let cmd = b"/proc/206/cmdline";
        assert_eq!(request(service, 0, open, cmd).0, -2);
        shared_memory_mappings::SOCKET_CALL[utility].fork_generation.store(206 | shared_memory_mappings::guest_memory_layout::EXEC_GENERATION, std::sync::atomic::Ordering::Release);
        if let Some(path) = open_files::package::EXECUTABLES.first() {
            let expected = path.as_bytes();
            assert_eq!(request(service, 0, link, exe), (expected.len() as i64, expected.to_vec()));
            assert_eq!(request(service, 0, [READLINK, 0, 0, 1], exe).1, &expected[..1]);
        }
        let fd = u64::try_from(request(service, 0, open, cmd).0).unwrap();
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [OPENAT, open[1], 0, 1], cmd).0, -13);
    }
    assert_eq!(request(service, 0, [OPENAT, open[1], 0, 1], b"/proc/206/stat").0, -30);
    assert_eq!(request(service, parent, [READ, reader, 0, 1], &[]), (1, b"u".to_vec()));
    assert_eq!(poll_one(service, 0, pidfd, 1).0, 0);
    shared_memory_mappings::SOCKET_CALL[utility].fork_generation.store(0, std::sync::atomic::Ordering::Release);
    shared_memory_mappings::SOCKET_CALL[fork_vm_endpoint_index(2)].fork_generation.store(0, std::sync::atomic::Ordering::Release);
    assert_eq!(poll_one(service, 0, pidfd, 1).0, 1);
    assert_eq!(request(service, 0, [CLOSE, pidfd, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, open, b"/proc/206/stat").0, -2);
    assert_eq!(request(service, 0, [READLINK, 0, 0, 256], b"/proc/206/exe").0, -2);
    assert_eq!(request(service, parent, [READ, reader, 0, 1], &[]).0, 0);
    assert_eq!(request(service, parent, [CLOSE, reader, 0, 0], &[]).0, 0);
}

// A client waits briefly for a response before streaming a body. The server
// may shut down and close before the client reads any of the reply.
fn loopback_upload(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let probe = [POLL, u64::MAX, u64::MAX, 0];
    assert_eq!(request(service, 0, probe, &[]), (0, vec![]));
    assert_eq!(request(service, 0, probe, &[0]).0, -22);
    let socket = [SOCKET, 2, 1, 6];
    let listener = u64::try_from(request(service, 0, socket, &[]).0).unwrap();
    let mut addr = [0; 16];
    addr[0] = 2;
    addr[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
    assert_eq!(request(service, 0, [BIND, listener, 0, 16], &addr).0, 0);
    let (status, addr) = request(service, 0, [GETSOCKNAME, listener, 0, 0], &[]);
    assert_eq!(status, 0);
    assert_eq!(request(service, 0, [LISTEN, listener, 1, 0], &[]).0, 0);
    // Only the listener's status flags decide whether accept waits.
    // SOCK_NONBLOCK passed to accept4 applies to the new stream.
    assert_eq!(request(service, 0, [FCNTL, listener, 4, SOCK_NONBLOCK], &[]).0, 0);
    assert_eq!(request(service, 0, [ACCEPT, listener, 0, 0], &[]).0, -11);
    assert_eq!(request(service, 0, [FCNTL, listener, 4, 0], &[]).0, 0);
    let waiter = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[1], peer: &shared_memory_mappings::SOCKET_RETURN[1] };
    let accept = [ACCEPT, listener, 1, SOCK_NONBLOCK].map(u64::to_le_bytes).concat();
    assert!(waiter.send(&accept));
    let mut frame = [0; guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 24];
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
    let client = u64::try_from(request(service, 0, socket, &[]).0).unwrap();
    assert_eq!(request(service, 0, [CONNECT, client, 0, 16], &addr).0, 0);
    check_keepalive(service, client);
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(24));
    let accepted = u64::from_le_bytes(reply[..8].try_into().unwrap());
    assert_eq!(&reply[12..16], &ethernet_ipv4_udp::LOOPBACK);
    assert_eq!(request(service, 0, [READ, accepted, 0, 1], &[]).0, -11);
    for fd in [client, accepted] {
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
    for tag in 1..=3 {
        let client = u64::try_from(request(service, 0, socket, &[]).0).unwrap();
        assert_eq!(request(service, 0, [CONNECT, client, 0, 16], &addr).0, 0);
        assert_eq!(request(service, 0, [WRITE, client, 0, 1], &[tag]).0, 1);
        let server = u64::try_from(request(service, 0, [ACCEPT, listener, 1, 0], &[]).0).unwrap();
        assert_eq!(request(service, 0, [READ, server, 0, 1], &[]), (1, vec![tag]));
        assert_eq!(poll_one(service, 0, client, 1).0, 0);
        let body: Vec<_> = (0..2 * guest_memory_layout::LOCAL_SOCKET_BYTES + 1).map(|i| i as u8).collect();
        let mut remaining = body.as_slice();
        while !remaining.is_empty() {
            let chunk = &remaining[..remaining.len().min(LIMIT)];
            let n = request(service, 0, [WRITE, client, 0, chunk.len() as u64], chunk).0;
            assert!(n > 0 && n as usize <= chunk.len());
            assert_eq!(request(service, 0, [READ, server, 0, LIMIT as u64], &[]),
                       (n, chunk[..n as usize].to_vec()));
            remaining = &remaining[n as usize..];
        }
        assert_eq!(request(service, 0, [WRITE, server, 0, 1], &[tag]).0, 1);
        assert_eq!(request(service, 0, [SHUTDOWN, server, 1, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [CLOSE, server, 0, 0], &[]).0, 0);
        assert_eq!(poll_one(service, 0, client, 1).0, 1);
        assert_eq!(request(service, 0, [READ, client, 0, 1], &[]), (1, vec![tag]));
        assert_eq!(request(service, 0, [READ, client, 0, 1], &[]).0, 0);
        assert_eq!(request(service, 0, [CLOSE, client, 0, 0], &[]).0, 0);
    }
    assert_eq!(request(service, 0, [CLOSE, listener, 0, 0], &[]).0, 0);
}

// Private listeners must neither claim the published web port nor alias
// each other. Exercise addresses and data through the actual socket ABI.
fn exercise_private_listeners(service: &mut sockets::SocketService) -> Vec<u64> {
    use service_request_encoding::*;
    let mut listeners = Vec::new();
    let mut addresses = Vec::new();
    let mut any = [0; 16];
    any[0] = 2;
    any[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
    // Leave four event objects for the existing fixture and the connected pair.
    for _ in 0..descriptor_layout::N - 4 {
        let fd = u64::try_from(request(service, 0, [SOCKET, 2, 1, 0], &[]).0).unwrap();
        // Python's socketserver requests SO_REUSEADDR before bind.
        assert_eq!(request(service, 0, [SETSOCKOPT, fd, 1, 2], &1u32.to_ne_bytes()).0, 0);
        assert_eq!(request(service, 0, [BIND, fd, 0, 16], &any).0, 0);
        let (rc, addr) = request(service, 0, [GETSOCKNAME, fd, 0, 0], &[]);
        assert_eq!(rc, 0);
        assert_eq!(addr.len(), 16);
        assert_eq!(&addr[4..], &any[4..]);
        let port = u16::from_be_bytes([addr[2], addr[3]]);
        assert!(port != 0 && port != sockets::LISTEN_PORT && !addresses.contains(&addr));
        assert_eq!(request(service, 0, [LISTEN, fd, 1, 0], &[]).0, 0);
        addresses.push(addr);
        listeners.push(fd);
    }
    // A launcher probes a free port, closes the probe, then passes the
    // number to its worker. A busy port must leave the worker socket usable.
    assert_eq!(request(service, 0, [CLOSE, listeners[5], 0, 0], &[]).0, 0);
    let fork_vm = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
    assert_eq!(request(service, 0, [BIND, fork_vm, 0, 16], &addresses[4]).0, -98);
    assert_eq!(request(service, 0, [BIND, fork_vm, 0, 16], &addresses[5]).0, 0);
    assert_eq!(request(service, 0, [GETSOCKNAME, fork_vm, 0, 0], &[]), (0, addresses[5].clone()));
    assert_eq!(request(service, 0, [LISTEN, fork_vm, 1, 0], &[]).0, 0);
    listeners[5] = fork_vm;
    let client = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
    assert_eq!(request(service, 0, [CONNECT, client, 0, 16], &addresses[5]).0, 0);
    assert_eq!(request(service, 0, [SETSOCKOPT, client, 6, 1], &1u32.to_ne_bytes()).0, 0);
    assert_eq!(request(service, 0, [GETPEERNAME, client, 0, 0], &[]), (0, addresses[5].clone()));
    let (accepted, peer) = request(service, 0, [ACCEPT, listeners[5], 1, 0], &[]);
    let accepted = u64::try_from(accepted).unwrap();
    assert_eq!(request(service, 0, [GETSOCKNAME, client, 0, 0], &[]), (0, peer));
    assert_eq!(request(service, 0, [WRITE, client, 0, 2], b"hi").0, 2);
    assert_eq!(request(service, 0, [READ, accepted, 0, 2], &[]), (2, b"hi".to_vec()));
    assert_eq!(request(service, 0, [WRITE, accepted, 0, 2], b"ok").0, 2);
    assert_eq!(request(service, 0, [READ, client, 0, 2], &[]), (2, b"ok".to_vec()));
    for fd in [client, accepted] { assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0); }
    listeners
}

fn private_loopback_listeners(service: &mut sockets::SocketService) -> Vec<u64> {
    use service_request_encoding::*;
    let listeners = exercise_private_listeners(service);
    let mut any = [0; 16];
    any[0] = 2;
    // A client may briefly probe for unread bytes before publishing its own listener.
    if let Some(ip) = ethernet_ipv4_udp::UPSTREAM_STREAM_PEER {
        let peer = remote_stream(1, 0);
        peer.set_listening(true);
        let fd = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
        any[2..4].copy_from_slice(&sockets::UPSTREAM_STREAM_PORT.to_be_bytes());
        any[4..8].copy_from_slice(&ip);
        assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &any).0, 0);
        assert!(peer.accept());
        assert_eq!(request(service, 0, [IOCTL, fd, FIONBIO, 1], &[]).0, 0);
        assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]).0, -11);
        assert_eq!(request(service, 0, [FCNTL, fd, 4, 0], &[]).0, 0);
        if shared_memory_mappings::guest_memory_layout::LOOPBACK_SERVICE {
            let second = remote_stream(1, 1);
            second.set_listening(true);
            let other = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
            assert_ne!(fd, other);
            assert_eq!(request(service, 0, [CONNECT, other, 0, 16], &any).0, 0);
            assert!(second.accept());
            assert_eq!(second.write(b"2"), Ok(1));
            assert_eq!(request(service, 0, [READ, other, 0, 1], &[]), (1, vec![b'2']));
            let request_handler = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
            assert_ne!(fd, request_handler);
            assert_eq!(request(service, 0, [SETSOCKOPT, request_handler, 1, 2], &1u32.to_ne_bytes()).0, 0);
            any[2..4].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
            any[4..8].fill(0);
            assert_eq!(request(service, 0, [BIND, request_handler, 0, 16], &any).0, 0);
            assert_eq!(request(service, 0, [LISTEN, request_handler, 1, 0], &[]).0, 0);
            let last = remote_stream(1, 2);
            last.set_listening(true);
            let third = request(service, 0, [SOCKET, 2, 1, 6], &[]).0;
            assert!(third >= 0, "third outbound socket: {third}");
            let third = third as u64;
            any[2..4].copy_from_slice(&sockets::UPSTREAM_STREAM_PORT.to_be_bytes());
            any[4..8].copy_from_slice(&ip);
            assert_eq!(request(service, 0, [CONNECT, third, 0, 16], &any).0, 0);
            assert!(last.accept());
            assert_eq!(last.write(b"3"), Ok(1));
            assert_eq!(request(service, 0, [READ, third, 0, 1], &[]), (1, vec![b'3']));
            let mut extra = Vec::new();
            for stream_id in shared_memory_mappings::guest_memory_layout::local_stream::StreamId::all().into_iter().skip(3) {
                let remote = remote_stream(1, stream_id.index());
                remote.set_listening(true);
                let socket = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
                assert_eq!(request(service, 0, [CONNECT, socket, 0, 16], &any).0, 0);
                assert!(remote.accept());
                let tag = stream_id.index() as u8;
                assert_eq!(remote.write(&[tag]), Ok(1));
                extra.push((socket, remote, tag));
            }
            for (socket, remote, tag) in extra {
                assert_eq!(request(service, 0, [READ, socket, 0, 1], &[]), (1, vec![tag]));
                remote.release();
                remote.set_listening(false);
                assert_eq!(request(service, 0, [CLOSE, socket, 0, 0], &[]).0, 0);
            }
            last.release();
            last.set_listening(false);
            assert_eq!(request(service, 0, [CLOSE, third, 0, 0], &[]).0, 0);
            second.release();
            second.set_listening(false);
            assert_eq!(request(service, 0, [CLOSE, other, 0, 0], &[]).0, 0);
            assert_eq!(peer.write(b"R"), Ok(1));
            assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]), (1, vec![b'R']));
            assert_eq!(request(service, 0, [CLOSE, request_handler, 0, 0], &[]).0, 0);
        }
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        peer.release();
        peer.rearm();
        peer.set_listening(false);
    }
    listeners
}

// Keep the accepted request open while dialing both upstreams. The three
// streams must remain distinct even when reads are serviced out of order.
fn loopback_with_upstreams(service: &mut sockets::SocketService, listener: u64) {
    use service_request_encoding::*;
    use shared_memory_mappings::guest_memory_layout::local_stream::LocalStream;
    let browser = remote_stream(2, 0);
    let db = remote_stream(0, 0);
    let cache = remote_stream(1, 0);
    assert_eq!(request(service, 0, [LISTEN, listener, 1, 0], &[]).0, 0);
    browser.connect().unwrap();
    let parallel = remote_stream(2, 1);
    parallel.connect().unwrap();
    let (accepted, addr) = request(service, 0, [ACCEPT, listener, 1, 0], &[]);
    let client = u64::try_from(accepted).unwrap();
    assert_eq!(&addr[4..8], &ethernet_ipv4_udp::LOOPBACK);
    let (other, other_addr) = request(service, 0, [ACCEPT, listener, 1, 0], &[]);
    let other = u64::try_from(other).unwrap();
    assert_ne!(client, other);
    assert_ne!(addr, other_addr);
    assert_eq!(parallel.write(b"P"), Ok(1));
    assert_eq!(request(service, 0, [READ, other, 0, 1], &[]), (1, vec![b'P']));
    refill_between_sweeps(service, client, &browser);
    let mut dial = |peer: &LocalStream, ip: [u8; 4], port: u16| {
        peer.rearm();
        peer.set_listening(true);
        let number = request(service, 0, [SOCKET, 2, 1, 6], &[]).0;
        let fd = u64::try_from(number).unwrap_or_else(|_| panic!("upstream socket returned {number}"));
        let mut address = [0; 16];
        address[..2].copy_from_slice(&2u16.to_ne_bytes());
        address[2..4].copy_from_slice(&port.to_be_bytes());
        address[4..8].copy_from_slice(&ip);
        assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &address).0, 0);
        assert!(peer.accept());
        fd
    };
    let first = dial(&db, ethernet_ipv4_udp::STREAM_PEER.unwrap(), sockets::STREAM_PEER_PORT);
    let second = dial(&cache, ethernet_ipv4_udp::UPSTREAM_STREAM_PEER.unwrap(), sockets::UPSTREAM_STREAM_PORT);
    // An active listener and its client must leave both outbound grants usable.
    let mut extra = Vec::new();
    for (grant, ip, port) in [
        (0, ethernet_ipv4_udp::STREAM_PEER.unwrap(), sockets::STREAM_PEER_PORT),
        (1, ethernet_ipv4_udp::UPSTREAM_STREAM_PEER.unwrap(), sockets::UPSTREAM_STREAM_PORT),
    ] {
        for index in 1..guest_memory_layout::local_stream::StreamId::COUNT {
            let peer = remote_stream(grant, index);
            let fd = dial(&peer, ip, port);
            let tag = [grant as u8, index as u8];
            assert_eq!(peer.write(&tag), Ok(tag.len()));
            extra.push((fd, peer, tag));
        }
    }
    for index in 2..guest_memory_layout::local_stream::StreamId::COUNT {
        let peer = remote_stream(2, index);
        peer.connect().unwrap();
        let accepted = request(service, 0, [ACCEPT, listener, 1, 0], &[]).0;
        let fd = u64::try_from(accepted).unwrap_or_else(|_| panic!("accept {index} returned {accepted}"));
        let tag = [2, index as u8];
        assert_eq!(peer.write(&tag), Ok(tag.len()));
        extra.push((fd, peer, tag));
    }
    assert_eq!(request(service, 0, [CLOSE, other, 0, 0], &[]).0, 0);
    parallel.release();
    for (fd, peer, tag) in extra {
        assert_eq!(request(service, 0, [READ, fd, 0, 2], &[]), (2, tag.to_vec()));
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        peer.release();
        peer.set_listening(false);
    }
    assert_eq!(browser.write(b"H"), Ok(1));
    assert_eq!(db.write(b"D"), Ok(1));
    assert_eq!(cache.write(b"C"), Ok(1));
    for (fd, byte, peer) in [(second, b'C', cache), (first, b'D', db), (client, b'H', browser)] {
        assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]), (1, vec![byte]));
        assert_eq!(request(service, 0, [WRITE, fd, 0, 1], &[byte]).0, 1);
        let mut data = [0];
        assert_eq!(peer.read(&mut data, false), Ok(1));
        assert_eq!(data, [byte]);
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        peer.release();
        peer.set_listening(false);
    }
}

fn check_keepalive(service: &mut sockets::SocketService, fd: u64) {
    use service_request_encoding::*;
    for (level, name, value) in [(1, 9, 1i32), (6, 4, 45), (6, 5, 15), (1, 9, 0)] {
        let option = [SETSOCKOPT, fd, level, name];
        assert_eq!(request(service, 0, option, &value.to_ne_bytes()).0, 0);
        assert_eq!(request(service, 0, option, &[1]).0, -92);
    }
    for seconds in [-1i32, 0, 32768] {
        assert_eq!(request(service, 0, [SETSOCKOPT, fd, 6, 4], &seconds.to_ne_bytes()).0, -22);
    }
    assert_eq!(request(service, 0, [SETSOCKOPT, u64::MAX, 1, 9], &1i32.to_ne_bytes()).0, -92);
}

// Two readers compete for a byte during one sweep. The peer refills
// before the next sweep, so POLLIN is set at both sample points.
fn refill_between_sweeps(service: &mut sockets::SocketService, fd: u64, peer: &guest_memory_layout::local_stream::LocalStream) {
    if guest_memory_layout::SOCKET_ENDPOINTS < 2 { return; }
    let clients = [0, 1].map(|endpoint_index| RpcEndpoint {
        outbound: RpcDirection::SocketCall,
        own: &shared_memory_mappings::SOCKET_CALL[endpoint_index],
        peer: &shared_memory_mappings::SOCKET_RETURN[endpoint_index],
    });
    let table = clients[1].own.file_table.swap(0, Relaxed);
    let read = [service_request_encoding::READ, fd, 0, 1].map(u64::to_le_bytes);
    let mut frame = [0; guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 9];
    assert_eq!(peer.write(b"a"), Ok(1));
    for client in &clients { assert!(client.send(read.as_flattened())); }
    service.poll(&mut frame);
    assert_ne!(clients[0].unread(), clients[1].unread());
    let first = usize::from(clients[1].unread());
    assert_eq!(clients[first].receive(&mut reply), ReceiveResult::Message(9));
    assert_eq!(reply[8], b'a');
    assert_eq!(peer.write(b"b"), Ok(1));
    service.poll(&mut frame);
    assert_eq!(clients[1 - first].receive(&mut reply), ReceiveResult::Message(9));
    assert_eq!(reply[8], b'b');
    clients[1].own.file_table.store(table, Relaxed);
}

// Exercise a full set of connections, then replace the first while replies
// remain queued on every other connection. Each reply identifies its own connection.
fn recycle_busy_client(service: &mut sockets::SocketService, first: u64, address: &[u8]) {
    use guest_memory_layout::local_stream::StreamId;
    use service_request_encoding::*;

    let mut pending = Vec::new();
    for stream_id in StreamId::all().into_iter().skip(1) {
        let fd = request(service, 0, [SOCKET, 2, 1, 6], &[]).0;
        let socket = u64::try_from(fd).unwrap();
        let remote = remote_stream(0, stream_id.index());
        remote.set_listening(true);
        assert_eq!(request(service, 0, [CONNECT, socket, 0, 16], address).0, 0);
        assert!(remote.accept());
        let byte = stream_id.index() as u8;
        assert_eq!(remote.write(&[byte]), Ok(1));
        pending.push((socket, remote, byte));
    }

    let peer = remote_stream(0, 0);
    assert_eq!(request(service, 0, [CLOSE, first, 0, 0], &[]).0, 0);
    peer.release();
    peer.rearm();
    assert_eq!(request(service, 0, [SOCKET, 2, 1, 6], &[]).0, first as i64);
    assert_eq!(request(service, 0, [CONNECT, first, 0, 16], address).0, 0);
    assert!(peer.accept());

    for (socket, remote, byte) in pending.into_iter().rev() {
        assert_eq!(request(service, 0, [READ, socket, 0, 1], &[]), (1, vec![byte]));
        assert_eq!(request(service, 0, [CLOSE, socket, 0, 0], &[]).0, 0);
        remote.release();
        remote.rearm();
        remote.set_listening(false);
    }
}

fn granted_stream_edges(
    service: &mut sockets::SocketService, fd: u64,
    peer: &guest_memory_layout::local_stream::LocalStream,
) {
    use service_request_encoding::*;
    let ep = u64::try_from(request(service, 0, [EPOLL_CREATE1, 0, 0, 0], &[]).0).unwrap();
    let mut interest = [0; 12];
    interest[..4].copy_from_slice(&(4u32 | (1 << 31)).to_le_bytes());
    interest[4..].copy_from_slice(&fd.to_le_bytes());
    assert_eq!(request(service, 0, [EPOLL_CTL, ep, 1, fd], &interest).0, 0);
    let poll = [EPOLL_PWAIT, ep, 1, 0];
    interest[..4].copy_from_slice(&4u32.to_le_bytes());
    assert_eq!(request(service, 0, poll, &[]), (1, interest.to_vec()));
    let available = [IOCTL, fd, FIONREAD, 0];
    assert_eq!(peer.write(&[5; 1084]), Ok(1084));
    assert_eq!(request(service, 0, [READ, fd, 0, 1024], &[]), (1024, vec![5; 1024]));
    assert_eq!(request(service, 0, available, &[]), (0, 60i32.to_ne_bytes().to_vec()));
    assert_eq!(request(service, 0, [READ, fd, 0, 60], &[]), (60, vec![5; 60]));
    assert_eq!(request(service, 0, available, &[]), (0, 0i32.to_ne_bytes().to_vec()));
    // Do not poll the full ring. The next wait sees only the restored credit.
    let mut total = 0;
    for _ in 0..8 {
        let n = request(service, 0, [WRITE, fd, 0, 700], &[42; 700]).0;
        assert!(n > 0);
        total += n as usize;
        if n < 700 { break; }
        assert_eq!(request(service, 0, poll, &[]).0, 0);
    }
    assert_eq!(peer.read(&mut vec![0; total], false), Ok(total));
    assert_eq!(request(service, 0, poll, &[]), (1, interest.to_vec()));
    assert_eq!(request(service, 0, poll, &[]).0, 0);

    interest[..4].copy_from_slice(&(1u32 | (1 << 31)).to_le_bytes());
    assert_eq!(request(service, 0, [EPOLL_CTL, ep, 3, fd], &interest).0, 0);
    interest[..4].copy_from_slice(&1u32.to_le_bytes());
    for _ in 0..2 {
        assert_eq!(peer.write(b"xy"), Ok(2));
        assert_eq!(request(service, 0, poll, &[]), (1, interest.to_vec()));
        assert_eq!(request(service, 0, [READ, fd, MSG_PEEK, 2], &[]), (2, b"xy".to_vec()));
        assert_eq!(request(service, 0, poll, &[]).0, 0);
        assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]), (1, b"x".to_vec()));
        assert_eq!(request(service, 0, poll, &[]).0, 0);
        assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]), (1, b"y".to_vec()));
    }
    // A fresh publication must wake an edge-triggered reader even when
    // its previous read left one byte queued.
    assert_eq!(peer.write(b"xy"), Ok(2));
    assert_eq!(request(service, 0, poll, &[]), (1, interest.to_vec()));
    assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]), (1, b"x".to_vec()));
    assert_eq!(request(service, 0, poll, &[]).0, 0);
    assert_eq!(peer.write(b"z"), Ok(1));
    assert_eq!(request(service, 0, poll, &[]), (1, interest.to_vec()));
    assert_eq!(request(service, 0, poll, &[]).0, 0);
    assert_eq!(request(service, 0, [READ, fd, 0, 2], &[]), (2, b"yz".to_vec()));
    assert_eq!(request(service, 0, [CLOSE, ep, 0, 0], &[]).0, 0);
}

fn granted_byte_stream(service: &mut sockets::SocketService, ip: [u8; 4]) {
    use service_request_encoding::*;
    let peer = remote_stream(0, 0);
    peer.set_listening(true);
    let fd = request(service, 0, [SOCKET, 2, 1, 6], &[]).0 as u64;
    if ethernet_ipv4_udp::REACHABILITY.outbound_only() {
        // Clients may allocate several sockets before connecting any of them.
        let pending = request(service, 0, [SOCKET, 2, 1, 6], &[]).0;
        assert!(pending >= 0, "second socket returned {pending}");
        assert_ne!(fd, pending as u64);
        check_keepalive(service, fd);
        check_keepalive(service, pending as u64);
        assert_eq!(request(service, 0, [CLOSE, pending as u64, 0, 0], &[]).0, 0);
    }
    let mut address = [0; 16];
    address[..2].copy_from_slice(&2u16.to_ne_bytes());
    address[2..4].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
    address[4..8].copy_from_slice(&ip);
    if sockets::LISTEN_PORT != sockets::STREAM_PEER_PORT {
        assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &address).0, -111);
    }
    if ethernet_ipv4_udp::REACHABILITY.outbound_only() {
        assert!(ip == ethernet_ipv4_udp::LOOPBACK || Some(ip) == ethernet_ipv4_udp::STREAM_PEER);
        address[2..4].copy_from_slice(&(sockets::STREAM_PEER_PORT ^ 1).to_be_bytes());
        assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &address).0, -111);
    }
    address[2..4].copy_from_slice(&sockets::STREAM_PEER_PORT.to_be_bytes());
    assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &address).0, 0);
    assert!(peer.accept());
    if ethernet_ipv4_udp::REACHABILITY.outbound_only() {
        // A connected client has no accept queue. It can allocate one
        // independent socket for each remaining connection before dialing them.
        let mut pending = Vec::new();
        for stream_id in guest_memory_layout::local_stream::StreamId::all().into_iter().skip(1) {
            let socket = request(service, 0, [SOCKET, 2, 1, 6], &[]).0;
            assert!(socket >= 0, "stream_id {} returned {socket}", stream_id.index());
            assert_ne!(socket as u64, fd);
            assert!(!pending.contains(&(socket as u64)));
            pending.push(socket as u64);
        }
        for socket in pending {
            assert_eq!(request(service, 0, [CLOSE, socket, 0, 0], &[]).0, 0);
        }
        recycle_busy_client(service, fd, &address);
        // A second connection to the same grant can progress while the first is open.
        let spare = remote_stream(0, 1);
        spare.set_listening(true);
        let other = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
        assert_ne!(fd, other);
        assert_eq!(request(service, 0, [CONNECT, other, 0, 16], &address).0, 0);
        assert!(spare.accept());
        assert_eq!(spare.write(b"B"), Ok(1));
        assert_eq!(request(service, 0, [READ, other, 0, 1], &[]), (1, b"B".to_vec()));
        assert_eq!(request(service, 0, [CLOSE, other, 0, 0], &[]).0, 0);
        spare.release();
        spare.rearm();
        spare.set_listening(false);
    }
    check_keepalive(service, fd);
    granted_stream_edges(service, fd, &peer);
    refill_between_sweeps(service, fd, &peer);
    if ethernet_ipv4_udp::REACHABILITY.outbound_only() {
        let (ret, local) = request(service, 0, [GETSOCKNAME, fd, 0, 0], &[]);
        assert_eq!(ret, 0);
        let expected = if ip == ethernet_ipv4_udp::LOOPBACK { ip } else { ethernet_ipv4_udp::ADDRESS };
        assert_eq!(&local[4..8], &expected);
    }
    assert_eq!(request(service, 0, [GETPEERNAME, fd, 0, 0], &[]), (0, address.to_vec()));
    // A child can replace an inherited connection without taking the parent's connection.
    if fd == 3 && guest_memory_layout::MAX_FORK_VMS_PER_BANK > 0 && guest_memory_layout::LAUNCH.container && !ethernet_ipv4_udp::REACHABILITY.outbound_only() {
        let endpoint_index = guest_memory_layout::fork_vm_endpoint_index(0);
        let fork_endpoint = &shared_memory_mappings::SOCKET_CALL[endpoint_index];
        let old = fork_endpoint.file_table.swap(guest_memory_layout::fork_vm_table(0) as u16, Relaxed);
        fork_endpoint.fork_parent_table.store(0, Relaxed);
        fork_endpoint.fork_generation.store(305, std::sync::atomic::Ordering::Release);
        let (rc, pair) = request(service, endpoint_index, [SOCKETPAIR, 1, 1, 0], &[]);
        assert_eq!(rc, 0);
        let src = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
        let dst = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
        assert_eq!(request(service, endpoint_index, [DUP2, src, fd, 0], &[]).0, 3);
        assert_eq!(request(service, endpoint_index, [WRITE, fd, 0, 1], b"x").0, 1);
        assert_eq!(request(service, endpoint_index, [READ, dst, 0, 1], &[]).1, b"x");
        for handle in [src, dst, fd] {
            assert_eq!(request(service, endpoint_index, [CLOSE, handle, 0, 0], &[]).0, 0);
        }
        assert_eq!(peer.write(b"p"), Ok(1));
        assert_eq!(request(service, endpoint_index, [READ, fd, 0, 1], &[]).0, -9);
        assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]).1, b"p");
        fork_endpoint.fork_generation.store(0, std::sync::atomic::Ordering::Release);
        fork_endpoint.file_table.store(old, Relaxed);
        assert_eq!(request(service, 0, [GETPEERNAME, fd, 0, 0], &[]), (0, address.to_vec()));
    }
    // A live connection to a sibling must not consume the ability to
    // create process-local listeners. Subsequent traffic still uses the peer.
    if guest_memory_layout::LAUNCH.container && !ethernet_ipv4_udp::REACHABILITY.outbound_only() {
        // A client without a listener can dial every granted connection at once.
        use shared_memory_mappings::guest_memory_layout::local_stream::StreamId;
        let mut live = Vec::new();
        for stream_id in StreamId::all().into_iter().skip(1) {
            let remote = remote_stream(0, stream_id.index());
            remote.set_listening(true);
            let socket = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
            assert_eq!(request(service, 0, [CONNECT, socket, 0, 16], &address).0, 0);
            assert!(remote.accept());
            let tag = stream_id.index() as u8;
            assert_eq!(remote.write(&[tag]), Ok(1));
            live.push((socket, remote, tag));
        }
        // Every granted peer must remain usable while the first grant is full.
        if let Some(ip) = ethernet_ipv4_udp::UPSTREAM_STREAM_PEER {
            let mut target = address;
            target[4..8].copy_from_slice(&ip);
            target[2..4].copy_from_slice(&sockets::UPSTREAM_STREAM_PORT.to_be_bytes());
            for stream_id in StreamId::all() {
                let remote = remote_stream(1, stream_id.index());
                remote.set_listening(true);
                let socket = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
                assert_ne!(socket, fd);
                assert!(live.iter().all(|(open, _, _)| *open != socket));
                assert_eq!(request(service, 0, [CONNECT, socket, 0, 16], &target).0, 0);
                assert!(remote.accept());
                let tag = (StreamId::COUNT + stream_id.index()) as u8;
                assert_eq!(remote.write(&[tag]), Ok(1));
                live.push((socket, remote, tag));
            }
        }
        // Watch all readable streams together, including descriptors
        // allocated above the process's event descriptor table.
        let mut read = [0u8; FD_SET_BYTES];
        for &(socket, _, _) in &live {
            read[socket as usize / 8] |= 1 << (socket % 8);
        }
        let first = u64::from_le_bytes(read[..8].try_into().unwrap());
        let mut tail = [0; 2 * (FD_SET_BYTES - 8)];
        tail[..FD_SET_BYTES - 8].copy_from_slice(&read[8..]);
        let (n, ready) = request(service, 0, [SELECT, first, 0, 0], &tail);
        assert_eq!(n, live.len() as i64);
        assert_eq!(ready[..FD_SET_BYTES], read);
        assert_eq!(ready[FD_SET_BYTES..], [0; FD_SET_BYTES]);
        // One event loop can monitor every granted connection at once.
        let poller = request(service, 0, [EPOLL_CREATE1, 0, 0, 0], &[]).0 as u64;
        for socket in core::iter::once(fd).chain(live.iter().map(|entry| entry.0)) {
            let mut event = [0; EPOLL_EVENT_BYTES];
            event[..4].copy_from_slice(&1u32.to_ne_bytes());
            event[4..].copy_from_slice(&socket.to_ne_bytes());
            assert_eq!(request(service, 0, [EPOLL_CTL, poller, 1, socket], &event).0, 0);
        }
        for (socket, remote, tag) in live {
            assert_eq!(request(service, 0, [READ, socket, 0, 1], &[]), (1, vec![tag]));
            assert_eq!(request(service, 0, [CLOSE, socket, 0, 0], &[]).0, 0);
            remote.release();
            remote.rearm();
            remote.set_listening(false);
        }
        // Closed sockets must leave space for fresh watches, including
        // sockets whose numbers are above the event descriptor range.
        if event_loop_descriptors::FD_LIMIT - event_loop_descriptors::BASE > sockets::STREAM_COUNT as u64 {
            let mut counters = Vec::new();
            for _ in 0..sockets::STREAM_COUNT {
                let counter = u64::try_from(request(service, 0, [EVENTFD2, 0, 0, 0], &[]).0).unwrap();
                let mut event = [0; EPOLL_EVENT_BYTES];
                event[..4].copy_from_slice(&1u32.to_ne_bytes());
                assert_eq!(request(service, 0, [EPOLL_CTL, poller, 1, counter], &event).0, 0);
                counters.push(counter);
            }
            for counter in counters {
                assert_eq!(request(service, 0, [CLOSE, counter, 0, 0], &[]).0, 0);
            }
        }
        assert_eq!(request(service, 0, [CLOSE, poller, 0, 0], &[]).0, 0);
        for local in exercise_private_listeners(service) {
            assert_eq!(request(service, 0, [CLOSE, local, 0, 0], &[]).0, 0);
        }
    }
    let ep = request(service, 0, [EPOLL_CREATE1, 0, 0, 0], &[]).0 as u64;
    let mut interest = [0; EPOLL_EVENT_BYTES];
    interest[..4].copy_from_slice(&1u32.to_ne_bytes());
    interest[4..].copy_from_slice(&123u64.to_ne_bytes());
    assert_eq!(request(service, 0, [EPOLL_CTL, ep, 1, fd], &interest).0, 0);
    let wait = [EPOLL_PWAIT, ep, 1, 0];
    assert_eq!(request(service, 0, wait, &[]).0, 0);
    if let Some(other_ip) = crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER {
        let second = remote_stream(1, 0);
        second.set_listening(true);
        let other = u64::try_from(request(service, 0, [SOCKET, 2, 1, 6], &[]).0).unwrap();
        assert_ne!(fd, other);
        let mut target = address;
        target[4..8].copy_from_slice(&other_ip);
        target[2..4].copy_from_slice(&0u16.to_be_bytes());
        let connect = [CONNECT, other, 0, 16];
        assert_eq!(request(service, 0, connect, &target).0, -111);
        target[2..4].copy_from_slice(&sockets::UPSTREAM_STREAM_PORT.to_be_bytes());
        assert_eq!(request(service, 0, connect, &target).0, 0);
        assert!(second.accept());
        assert_eq!(request(service, 0, [GETPEERNAME, other, 0, 0], &[]), (0, target.to_vec()));
        assert_eq!(second.write(b"B"), Ok(1));
        assert_eq!(request(service, 0, wait, &[]).0, 0);
        assert_eq!(request(service, 0, [READ, other, 0, 1], &[]), (1, b"B".to_vec()));
        assert_eq!(request(service, 0, [WRITE, other, 0, 1], b"C").0, 1);
        let mut response = [0];
        assert_eq!(second.read(&mut response, false), Ok(1));
        assert_eq!(&response, b"C");
        assert_eq!(request(service, 0, [CLOSE, other, 0, 0], &[]).0, 0);
        second.release();
        second.rearm();
        second.set_listening(false);
    }
    assert_eq!(peer.write(b"PING"), Ok(4));
    assert_eq!(request(service, 0, wait, &[]), (1, interest.to_vec()));
    assert_eq!(request(service, 0, [READ, fd, MSG_PEEK, 2], &[]), (2, b"PI".to_vec()));
    assert_eq!(request(service, 0, [READ, fd, 0, 8], &[]), (4, b"PING".to_vec()));
    assert_eq!(request(service, 0, [WRITE, fd, 0, 4], b"PONG").0, 4);
    let mut response = [0; 4];
    assert_eq!(peer.read(&mut response, false), Ok(4));
    assert_eq!(&response, b"PONG");
    peer.shutdown_write();
    assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, ep, 0, 0], &[]).0, 0);
    // The first connection is still closing. A different listening connection can
    // complete a new dial without waiting for the first server to close.
    {
        let spare = remote_stream(0, 1);
        spare.set_listening(true);
        let fd = u64::try_from(request(service, 0, [SOCKET, 2, 0x801, 6], &[]).0).unwrap();
        assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &address).0, 0);
        assert!(spare.accept());
        assert_eq!(spare.write(b"S"), Ok(1));
        assert_eq!(request(service, 0, [READ, fd, 0, 1], &[]), (1, b"S".to_vec()));
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        spare.release();
        spare.rearm();
        spare.set_listening(false);
    }
    // A client may reopen immediately while the server is still processing EOF.
    let next = request(service, 0, [SOCKET, 2, 1, 6], &[]).0 as u64;
    let endpoint = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[0], peer: &shared_memory_mappings::SOCKET_RETURN[0] };
    let mut packet = [CONNECT, next, 0, 16].map(u64::to_le_bytes).concat();
    packet.extend_from_slice(&address);
    assert!(endpoint.send(&packet));
    let mut frame = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 8];
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(endpoint.receive(&mut reply), ReceiveResult::Empty);
    peer.release();
    peer.rearm();
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(endpoint.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(i64::from_le_bytes(reply), 0);
    assert!(peer.accept());
    assert_eq!(peer.write(b"NEXT"), Ok(4));
    assert_eq!(request(service, 0, [READ, next, 0, 4], &[]), (4, b"NEXT".to_vec()));
    assert_eq!(request(service, 0, [CLOSE, next, 0, 0], &[]).0, 0);
    // A nonblocking dial waiting for EOF on one connection can use another
    // connection that starts listening later, without waiting for the old peer.
    {
        let spare = remote_stream(0, 1);
        let fd = request(service, 0, [SOCKET, 2, 0x801, 6], &[]).0 as u64;
        assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &address).0, -115);
        assert_eq!(poll_one(service, 0, fd, 4).0, 0);
        spare.set_listening(true);
        assert_eq!(poll_one(service, 0, fd, 4), (1, 4u16.to_le_bytes().to_vec()));
        assert!(spare.accept());
        assert_eq!(request(service, 0, [WRITE, fd, 0, 1], b"z").0, 1);
        assert_eq!(spare.read(&mut response, false), Ok(1));
        assert_eq!(response[0], b'z');
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        spare.release();
        spare.rearm();
        spare.set_listening(false);
    }
    // An asynchronous reconnect must wait for the old server descriptor
    // without returning EAGAIN or exposing the previous stream's EOF.
    let pending = request(service, 0, [SOCKET, 2, 0x801, 6], &[]).0 as u64;
    let connect = [CONNECT, pending, 0, 16];
    assert_eq!(request(service, 0, connect, &address).0, -115);
    assert_eq!(request(service, 0, connect, &address).0, -114);
    assert_eq!(poll_one(service, 0, pending, 4).0, 0);
    assert_eq!(request(service, 0, [WRITE, pending, 0, 1], b"x").0, -11);
    peer.release();
    peer.rearm();
    assert_eq!(poll_one(service, 0, pending, 4), (1, 4u16.to_le_bytes().to_vec()));
    assert_eq!(request(service, 0, [GETSOCKOPT, pending, 1, 4], &4u32.to_le_bytes()), (0, vec![0; 4]));
    assert!(peer.accept());
    assert_eq!(request(service, 0, [WRITE, pending, 0, 1], b"y").0, 1);
    assert_eq!(peer.read(&mut response, false), Ok(1));
    assert_eq!(response[0], b'y');
    assert_eq!(request(service, 0, [CLOSE, pending, 0, 0], &[]).0, 0);
    // Cancelling a pending dial must leave the grant available for retry.
    for cancel in [true, false] {
        assert_eq!(request(service, 0, [SOCKET, 2, 0x801, 6], &[]).0, pending as i64);
        assert_eq!(request(service, 0, connect, &address).0, -115);
        if !cancel {
            peer.set_listening(false);
            assert_eq!(poll_one(service, 0, pending, 4), (1, 24u16.to_le_bytes().to_vec()));
            assert_eq!(request(service, 0, [GETSOCKOPT, pending, 1, 4], &4u32.to_le_bytes()), (0, 111i32.to_le_bytes().to_vec()));
        }
        assert_eq!(request(service, 0, [CLOSE, pending, 0, 0], &[]).0, 0);
    }
    peer.release();
}

fn seed_stream(service: &mut sockets::SocketService, mac: &[u8; 6]) {
    let [high, low] = sockets::LISTEN_PORT.to_be_bytes();
    let address = [2, 0, high, low, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let fd = request(service, 0, [service_request_encoding::SOCKET, 2, 0x801, 6], &[]).0 as u64;
    if LAUNCH.auxiliary.has_stream_writer() {
        // The shell descriptor follows the connection slots starting at fd 4.
        let streams = shared_memory_mappings::guest_memory_layout::local_stream::StreamId::COUNT
            + if shared_memory_mappings::guest_memory_layout::LOOPBACK_SERVICE { 2 } else { 0 };
        assert_eq!(fd, 4 + streams as u64);
        let mut target = [2, 0, 0, 0, 127, 0, 0, 1];
        let port = LAUNCH.auxiliary.bridge_port().unwrap();
        target[2..4].copy_from_slice(&(port ^ 1).to_be_bytes());
        assert_eq!(request(service, 0, [service_request_encoding::CONNECT, fd, 0, 0], &target).0, -13);
        target[2..4].copy_from_slice(&port.to_be_bytes());
        assert_eq!(
            request(
                service,
                0,
                [service_request_encoding::CONNECT, fd, 0, 0],
                &target
            )
            .0,
            0
        );
        let stream_writer = BASE_THREAD_CAPACITY - 1;
        assert_eq!(request(service, 0, [service_request_encoding::WRITE, fd, 0, 3], b"abc").0, 3);
        assert_eq!(
            request(service, stream_writer, [service_request_encoding::READ, 0, 0, 3], &[]),
            (3, b"abc".to_vec())
        );
        assert_eq!(request(service, stream_writer, [service_request_encoding::WRITE, 1, 0, 3], b"xyz").0, 3);
        assert_eq!(
            request(service, 0, [service_request_encoding::READ, fd, 0, 3], &[]),
            (3, b"xyz".to_vec())
        );
        return;
    }
    assert_eq!(fd, 3);
    for len in [0u32, 3, 5, u32::MAX] {
        assert_eq!(request(service, 0, [service_request_encoding::GETSOCKOPT, fd, 1, 3], &len.to_le_bytes()), (-22, vec![]));
    }
    for (option, value) in [(3, 1i32), (4, 0i32)] {
        assert_eq!(request(service, 0, [service_request_encoding::GETSOCKOPT, fd, 1, option], &4u32.to_le_bytes()),
            (0, value.to_le_bytes().to_vec()));
    }
    assert_eq!(request(service, 0, [service_request_encoding::GETSOCKOPT, fd, 6, 3], &4u32.to_le_bytes()).0, -92);
    assert_eq!(request(service, 0, [service_request_encoding::SETSOCKOPT, fd, 1, 99], &[0; 4]).0, -92);
    let mut other_port = address;
    other_port[3] ^= 1;
    assert_eq!(request(service, 0, [service_request_encoding::BIND, fd, 0, 16], &other_port).0, -99);
    assert_eq!(request(service, 0, [service_request_encoding::BIND, fd, 0, 16], &address).0, 0);
    assert_eq!(request(service, 0, [service_request_encoding::LISTEN, fd, 1, 0], &[]).0, 0);
    let mut frame = [0; 57];
    let mut out = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    frame[..6].copy_from_slice(mac);
    frame[12..15].copy_from_slice(&[8, 0, 0x45]);
    frame[16..18].copy_from_slice(&40u16.to_be_bytes());
    frame[23] = 6;
    let mut remote = ethernet_ipv4_udp::ADDRESS;
    remote[3] ^= 1;
    frame[26..30].copy_from_slice(&remote);
    frame[30..34].copy_from_slice(&ethernet_ipv4_udp::ADDRESS);
    frame[34..38].copy_from_slice(&[0xc0, 1, high, low]);
    frame[46..50].copy_from_slice(&[0x50, 2, 0x10, 0]);
    checksums(&mut frame[..54]);
    assert_eq!(service.receive(&frame[..54], mac, &mut out), Some(54));
    let ack = u32::from_be_bytes(out[38..42].try_into().unwrap()).wrapping_add(1);
    frame[38..42].copy_from_slice(&1u32.to_be_bytes());
    frame[42..46].copy_from_slice(&ack.to_be_bytes());
    frame[47] = 16;
    checksums(&mut frame[..54]);
    service.receive(&frame[..54], mac, &mut out);
    if shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK >= 4 {
        // Passenger's feedback socket is fd 3 in a different process. Connecting
        // to the proxy must never look like the watchdog has written to that socket.
        let (ok, pair) = request(service, 2, [service_request_encoding::SOCKETPAIR, 1, 1, 0], &[]);
        assert_eq!(ok, 0);
        let end = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
        let peer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
        assert_eq!(request(service, 2, [service_request_encoding::DUP2, end, 3, 0], &[]).0, 3);
        let select = [service_request_encoding::SELECT, 1 << 3, 0, 0];
        assert_eq!(request(service, 2, select, &[]).0, 0);
        assert_eq!(poll_one(service, 2, 3, 1).0, 0);
        assert_eq!(request(service, 2, [service_request_encoding::WRITE, peer, 0, 1], b"x").0, 1);
        assert_eq!(request(service, 2, select, &[]).0, 1);
        assert_eq!(poll_one(service, 2, 3, 1).0, 1);
        // Linux fd_sets have 1024 bits. A high nfds must not hide a
        // ready low descriptor, or silently ignore a closed high one.
        let mut tail = [0u8; 240];
        let (count, ready) = request(service, 2, select, &tail);
        assert_eq!(count, 1);
        assert_eq!(ready.len(), 256);
        assert_eq!(ready[0], 1 << 3);
        assert!(ready[1..].iter().all(|&b| b == 0));
        tail[239] = 0x80;
        assert_eq!(request(service, 2, select, &tail).0, -9);
        assert_eq!(request(service, 2, select, &[0; 256]).0, -22);
        assert_eq!(request(service, 2, select, &[0; 17]).0, -22);
        // The real WSGI loader waits on its owner pipe and Unix listener. During
        // concurrent Passenger startup the listener can occupy the upper fd word.
        // Smaller container builds have fewer than 64 descriptors. Exercise
        // their last event slot and the same 128-bit select round trip.
        let target = 64.min(event_loop_descriptors::FD_LIMIT - 1);
        let mut handles = Vec::new();
        loop {
            let fd = request(service, 2, [service_request_encoding::EVENTFD2, 0, 0, 0], &[]).0;
            assert!(fd >= 0);
            handles.push(fd as u64);
            if fd >= target as i64 { break; }
        }
        let counter = *handles.last().unwrap();
        let mask = 1u128 << counter;
        let high_mask = (mask >> 64) as u64;
        let select_call = [service_request_encoding::SELECT, mask as u64, 0, u64::MAX].map(u64::to_le_bytes).concat();
        let call = [select_call.as_slice(), &high_mask.to_le_bytes(), &[0; 8]].concat();
        let waiter = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &shared_memory_mappings::SOCKET_CALL[2], peer: &shared_memory_mappings::SOCKET_RETURN[2] };
        assert!(waiter.send(&call));
        poll_rpc_endpoints(service, &mut out);
        let mut reply = [0; 40];
        assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
        let writer = shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(0);
        let old = shared_memory_mappings::SOCKET_CALL[writer].file_table.swap(shared_memory_mappings::SOCKET_CALL[2].file_table.load(Relaxed), Relaxed);
        assert_eq!(request(service, writer, [service_request_encoding::WRITE, counter, 0, 8], &1u64.to_le_bytes()).0, 8);
        shared_memory_mappings::SOCKET_CALL[writer].file_table.store(old, Relaxed);
        poll_rpc_endpoints(service, &mut out);
        assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(40));
        assert_eq!(reply[..8], 1i64.to_le_bytes());
        assert_eq!(reply[8..24], mask.to_le_bytes());
        assert_eq!(reply[24..], [0; 16]);
        for fd in handles { assert_eq!(request(service, 2, [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0); }
        for handle in [end, peer, 3] {
            assert_eq!(request(service, 2, [service_request_encoding::CLOSE, handle, 0, 0], &[]).0, 0);
        }
        // The daemon inherits the HTTP listener, then its worker inherits it again.
        // A completed TCP handshake must be observable in the worker's epoll table.
        for (fork_vm, pid) in [(0, 100), (3, 101)] {
            let endpoint = &shared_memory_mappings::SOCKET_CALL[shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(fork_vm)];
            endpoint.file_table.store(shared_memory_mappings::guest_memory_layout::fork_vm_table(fork_vm) as u16, Relaxed);
            endpoint.fork_parent_table.store(if fork_vm == 0 { 0 } else { shared_memory_mappings::guest_memory_layout::fork_vm_table(0) as u16 }, Relaxed);
            endpoint.fork_generation.store(pid, std::sync::atomic::Ordering::Release);
        }
        let endpoint_index = shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(3);
        let epoll = request(service, endpoint_index, [service_request_encoding::EPOLL_CREATE1, 0, 0, 0], &[]).0 as u64;
        let mut interest = [0; 12];
        interest[0] = 1;
        interest[4] = 77;
        assert_eq!(request(service, endpoint_index, [service_request_encoding::EPOLL_CTL, epoll, 1, fd], &interest).0, 0);
        assert_eq!(request(service, shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(0), [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0);
        assert_eq!(request(service, endpoint_index, [service_request_encoding::EPOLL_PWAIT, epoll, 8, 0], &[]), (1, interest.to_vec()));
        assert_eq!(request(service, endpoint_index, [service_request_encoding::CLOSE, epoll, 0, 0], &[]).0, 0);
        for fork_vm in [0, 3] {
            shared_memory_mappings::SOCKET_CALL[shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(fork_vm)].fork_generation.store(0, std::sync::atomic::Ordering::Release);
        }
    }
    let stream = request(service, 0, [service_request_encoding::ACCEPT, fd, 0, 0x800], &[]).0 as u64;
    assert_eq!(stream, 4);
    if shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK != 0 {
        // A spawn helper closes fd 4 during redirection while the proxy owns this connection.
        assert_eq!(request(service, 2, [service_request_encoding::CLOSE, stream, 0, 0], &[]).0, -9);
        let endpoint_index = shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(0);
        let page = &shared_memory_mappings::SOCKET_CALL[endpoint_index];
        page.file_table.store(shared_memory_mappings::guest_memory_layout::fork_vm_table(0) as u16, Relaxed);
        page.fork_generation.store(102, std::sync::atomic::Ordering::Release);
        assert_eq!(request(service, endpoint_index, [service_request_encoding::FCNTL, stream, 2, 1], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::FCNTL, stream, 1, 0], &[]).0, 0);
        page.fork_generation.store(102 | shared_memory_mappings::guest_memory_layout::EXEC_GENERATION, std::sync::atomic::Ordering::Release);
        assert_eq!(request(service, endpoint_index, [service_request_encoding::CLOSE, stream, 0, 0], &[]).0, -9);
        page.fork_generation.store(0, std::sync::atomic::Ordering::Release);

    }
    assert_eq!(request(service, 0, [service_request_encoding::READ, stream, service_request_encoding::MSG_PEEK | service_request_encoding::MSG_DONTWAIT, 1], &[]).0, -11);
    frame[16..18].copy_from_slice(&43u16.to_be_bytes());
    frame[54..].copy_from_slice(b"abc");
    checksums(&mut frame);
    service.receive(&frame, mac, &mut out);
    assert_eq!(request(service, 0, [service_request_encoding::READ, stream, service_request_encoding::MSG_PEEK, 1], &[]), (1, b"a".to_vec()));
    assert_eq!(
        request(service, 0, [service_request_encoding::READ, stream, 0, 3], &[]),
        (3, b"abc".to_vec())
    );
    assert_eq!(request(service, 0, [service_request_encoding::WRITE, stream, 0, 3], b"xyz").0, 3);
    shared_memory_mappings::SOCKET_CALL[0].monotonic_ms.store(250, Relaxed);
    assert_eq!(service.poll(&mut out), Some(57));
    assert_eq!(&out[54..57], b"xyz");
    let dial = request(service, 0, [service_request_encoding::SOCKET, 2, 0x801, 6], &[]).0 as u64;
    assert_eq!(dial, 6);
    assert_eq!(poll_one(service, 0, stream, 1), (0, 0u16.to_le_bytes().to_vec()));
    assert_eq!(
        request(service, 0, [service_request_encoding::CONNECT, dial, 0, 0], &address).0,
        -115
    );
    assert_eq!(poll_one(service, 0, dial, 4), (1, 4u16.to_le_bytes().to_vec()));
    assert_eq!(request(service, 0, [service_request_encoding::CONNECT, dial, 0, 0], &address).0, 0);
    assert_eq!(request(service, 0, [service_request_encoding::CONNECT, dial, 0, 0], &address).0, -106);
    let local = request(service, 0, [service_request_encoding::ACCEPT, fd, 0, 0x800], &[]).0;
    assert_eq!(local, 5);
    assert_eq!(request(service, 0, [service_request_encoding::WRITE, dial, 0, 3], b"GET").0, 3);
    assert_eq!(request(service, 0, [service_request_encoding::READ, local as u64, 0, 3], &[]), (3, b"GET".to_vec()));
    assert_eq!(request(service, 0, [service_request_encoding::WRITE, local as u64, 0, 2], b"OK").0, 2);
    assert_eq!(request(service, 0, [service_request_encoding::READ, dial, 0, 2], &[]), (2, b"OK".to_vec()));
}

// Withhold one reply while another endpoint completes an independent call.
// The delayed reply includes handles, so replaying the operation would leak fds.
fn stalled_reader_does_not_stop_other_callers(service: &mut sockets::SocketService) {
    if guest_memory_layout::SOCKET_ENDPOINTS < 2 { return; }
    let client = RpcEndpoint {
        outbound: RpcDirection::SocketCall,
        own: &shared_memory_mappings::SOCKET_CALL[0],
        peer: &shared_memory_mappings::SOCKET_RETURN[0],
    };
    let prior = 123i64.to_le_bytes();
    let mut frame = [0; guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 16];
    let mut call = [0; service_request_encoding::HEADER];
    call[..8].copy_from_slice(&service_request_encoding::PIPE2.to_le_bytes());
    assert!(shared_memory_mappings::SharedMappings::socket_reply(0, &prior));
    assert!(client.send(&call));
    service.poll(&mut frame);
    assert_eq!(request(service, 1, [service_request_encoding::CLOSE, 99999, 0, 0], &[]).0, -9);
    assert!(!client.has_send_credit(), "leave the next call queued until reply space is available");
    assert_eq!(client.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(reply[..8], prior);
    service.poll(&mut frame);
    assert_eq!(client.receive(&mut reply), ReceiveResult::Message(16));
    assert_eq!(reply[..8], [0; 8]);
    let reader = u32::from_le_bytes(reply[8..12].try_into().unwrap()) as u64;
    let writer = u32::from_le_bytes(reply[12..16].try_into().unwrap()) as u64;

    // Simulate loss of credit after admission. Reading the pipe commits
    // once. Delivery of the saved byte must not require a second write.
    let read = [service_request_encoding::READ, reader, 0, 1].map(u64::to_le_bytes);
    assert!(client.send(read.as_flattened()));
    service.poll(&mut frame);
    assert!(client.has_send_credit());
    assert!(shared_memory_mappings::SharedMappings::socket_reply(0, &prior));
    assert_eq!(request(service, 1, [service_request_encoding::WRITE, writer, 0, 1], b"x").0, 1);
    service.poll(&mut frame);
    assert_eq!(request(service, 1, [service_request_encoding::CLOSE, writer, 0, 0], &[]).0, 0);
    assert_eq!(client.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(reply[..8], prior);
    service.poll(&mut frame);
    assert_eq!(client.receive(&mut reply), ReceiveResult::Message(9));
    assert_eq!(reply[..8], 1i64.to_le_bytes());
    assert_eq!(reply[8], b'x');
    assert_eq!(request(service, 0, [service_request_encoding::CLOSE, reader, 0, 0], &[]).0, 0);
}

// Keep sockets and TCP state between inputs. Cross the same bounded IPC pages
// as a Linux process, then consume replies from the real service poll loop.
fn console_epoll(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let ep = u64::try_from(request(service, 0, [EPOLL_CREATE1, 0, 0, 0], &[]).0).unwrap();
    let mut interest = [0; EPOLL_EVENT_BYTES];
    interest[..4].copy_from_slice(&4u32.to_le_bytes());
    interest[4..].copy_from_slice(&91u64.to_le_bytes());
    for fd in [1, 2] {
        let add = [EPOLL_CTL, ep, 1, fd];
        assert_eq!(request(service, 0, add, &interest).0, 0);
        assert_eq!(request(service, 0, add, &interest).0, -17);
        let wait = [EPOLL_PWAIT, ep, 1, 0];
        assert_eq!(request(service, 0, wait, &[]), (1, interest.to_vec()));
        assert_eq!(request(service, 0, [EPOLL_CTL, ep, 2, fd], &[]).0, 0);
        assert_eq!(request(service, 0, wait, &[]).0, 0);
    }
    assert_eq!(request(service, 0, [CLOSE, ep, 0, 0], &[]).0, 0);
}

fn file_replaces_socket_alias(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, DUP2, OPENAT, READ, SOCKETPAIR};
    if LAUNCH.auxiliary.has_stream_writer() { return; }
    let (rc, pair) = request(service, 0, [SOCKETPAIR, 1, 1, 0], &[]);
    assert_eq!(rc, 0);
    let source = u64::from(u32::from_le_bytes(pair[..4].try_into().unwrap()));
    let peer = u64::from(u32::from_le_bytes(pair[4..].try_into().unwrap()));
    let file = request(service, 0, [OPENAT, (-100i64) as u64, 0, 0], b"/proc/self/stat").0;
    assert!(file >= 0);
    assert_eq!(request(service, 0, [DUP2, source, 6, 0], &[]).0, 6);
    assert_eq!(request(service, 0, [CLOSE, source, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [DUP2, file as u64, 6, 0], &[]).0, 6);
    assert_eq!(request(service, 0, [READ, peer, 0, 1], &[]).0, 0);
    assert_eq!(request(service, 0, [READ, 6, 0, 1], &[]).1, b"1");
    for fd in [file as u64, 6, peer] {
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
}

fn pipe_replaces_image_handle(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, DUP2, PIPE2, READ, WRITE};
    let table = shared_memory_mappings::SharedMappings::packages().table(0).unwrap();
    let target = table.open(0, false).unwrap();
    let (status, pair) = request(service, 0, [PIPE2, 0, 0, 0], &[]);
    assert_eq!(status, 0);
    let reader = u64::from(u32::from_le_bytes(pair[..4].try_into().unwrap()));
    let writer = u64::from(u32::from_le_bytes(pair[4..].try_into().unwrap()));
    assert_eq!(request(service, 0, [DUP2, reader, target, 0], &[]).0, target as i64);
    assert_eq!(table.lookup(target), None);
    let other = table.open(1, false).unwrap();
    assert_ne!(other, target);
    assert_eq!(request(service, 0, [CLOSE, reader, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [WRITE, writer, 0, 1], b"x").0, 1);
    assert_eq!(request(service, 0, [READ, target, 0, 1], &[]), (1, b"x".to_vec()));
    for fd in [writer, target, other] {
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
    assert_eq!(table.open(2, false), Some(target));
    assert!(table.close(target));
}

fn image_alias_inside_package_table(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, DUP2, SOCK_CLOEXEC};
    let table = shared_memory_mappings::SharedMappings::packages().table(0).unwrap();
    let source = table.open(3, true).unwrap();
    let target = table.open(4, true).unwrap();
    assert_eq!(request(service, 0, [DUP2, source, target, 0], &[]).0, target as i64);
    assert_eq!(table.cloexec(target), Some(false));
    table.advance(target, 3, 0, 7).unwrap();
    assert_eq!(table.lookup(source), Some((3, 7)));
    assert_eq!(request(service, 0, [CLOSE, target, 0, 0], &[]).0, 0);
    let last = descriptor_layout::BASE - 1;
    assert_eq!(request(service, 0, [DUP2, source, last, SOCK_CLOEXEC], &[]).0, last as i64);
    assert_eq!(table.cloexec(last), Some(true));
    assert_eq!(request(service, 0, [CLOSE, source, 0, 0], &[]).0, 0);
    assert_eq!(table.lookup(last), Some((3, 7)));
    assert_eq!(request(service, 0, [CLOSE, last, 0, 0], &[]).0, 0);
}

fn image_alias_replaces_event(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, DUP2, EVENTFD2};
    if LAUNCH.auxiliary.has_stream_writer() { return; }
    let table = shared_memory_mappings::SharedMappings::packages().table(0).unwrap();
    let source = table.open(0, false).unwrap();
    let event = [EVENTFD2, 0, 0, 0];
    let target = u64::try_from(request(service, 0, event, &[]).0).unwrap();
    assert_eq!(target, descriptor_layout::BASE);
    assert_eq!(request(service, 0, [DUP2, source, target, 0], &[]).0, target as i64);
    assert_eq!(request(service, 0, [CLOSE, source, 0, 0], &[]).0, 0);
    let other = u64::try_from(request(service, 0, event, &[]).0).unwrap();
    assert_ne!(target, other);
    assert_eq!(table.lookup(target), Some((0, 0)));
    for fd in [target, other] {
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
    assert_eq!(request(service, 0, event, &[]).0, target as i64);
    assert_eq!(request(service, 0, [CLOSE, target, 0, 0], &[]).0, 0);
}

fn image_alias_reserves_a_provisional_socket_number(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{BIND, CLOSE, DUP2, SOCKET};
    if !descriptor_layout::PRIVATE_INET || LAUNCH.auxiliary.has_stream_writer() { return; }
    let packages = shared_memory_mappings::SharedMappings::packages().table(0).unwrap();
    let source = packages.open(0, false).unwrap();
    let target = descriptor_layout::FD_LIMIT;
    assert_eq!(request(service, 0, [DUP2, source, target, 0], &[]).0, target as i64);
    let mut addr = [0; 16];
    addr[0] = 2;
    addr[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
    let socket = [SOCKET, 2, 1, 0];
    let first = u64::try_from(request(service, 0, socket, &[]).0).unwrap();
    assert_eq!(request(service, 0, [BIND, first, 0, 16], &addr).0, 0);
    let second = u64::try_from(request(service, 0, socket, &[]).0).unwrap();
    assert_eq!(second, target + 1);
    assert_eq!(packages.lookup(target), Some((0, 0)));
    for fd in [second, target, source, first] {
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
}

fn image_alias_after_streams(service: &mut sockets::SocketService<'_>) {
    use descriptor_layout::{LOW_STREAMS, PROVISIONAL_END, STREAM_COUNT};
    use service_request_encoding::{CLOSE, DUP2};
    if LAUNCH.auxiliary.has_stream_writer() { return; }
    let target = PROVISIONAL_END + STREAM_COUNT.saturating_sub(LOW_STREAMS) as u64;
    let table = shared_memory_mappings::SharedMappings::packages().table(0).unwrap();
    let source = table.open(0, false).unwrap();
    assert_eq!(request(service, 0, [DUP2, source, target, 0], &[]).0, target as i64);
    assert_eq!(request(service, 0, [CLOSE, source, 0, 0], &[]).0, 0);
    assert_eq!(table.lookup(target), Some((0, 0)));
    assert_eq!(request(service, 0, [CLOSE, target, 0, 0], &[]).0, 0);
    assert_eq!(table.lookup(target), None);
}

#[test]
fn socket_packets_and_ethernet_frames() {
    let seed = std::env::var("SOCKET_FUZZ_SEED")
        .map(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).expect("hex fuzz seed"))
        .unwrap_or(0xa911_c635_26b3_da1f);
    assert_ne!(seed, 0);
    let rounds = std::env::var("SOCKET_FUZZ_ROUNDS")
        .map(|s| s.parse::<usize>().expect("fuzz round count"))
        .unwrap_or(16_000);
    assert!(rounds >= 256);
    let mut random = PacketGenerator(seed);
    static BUFFERS: sockets::SocketBuffers = sockets::SocketBuffers::new();
    let mut service = sockets::SocketService::new(&BUFFERS);
    assert!(service.can_wait_for_request());
    for page in &shared_memory_mappings::SOCKET_CALL { page.file_table.store(0, Relaxed); }
    // The cases share process tables and RPC pages. Preserve their order,
    // including the fresh services used by the process inheritance tests.
    let cases: &[fn(&mut sockets::SocketService<'_>)] = &[
        mount_attributes,
        image_alias_after_streams,
        image_alias_reserves_a_provisional_socket_number,
        file_replaces_socket_alias,
        image_alias_inside_package_table,
        pipe_replaces_image_handle,
        image_alias_replaces_event,
        preferred_socket_numbers,
        rpc_reply_backpressure,
        local_stream_unread_count,
        shared_file_mappings,
        epoll_registration_wakes_parked_waiter,
        zero_length_socket_reads,
        full_descriptor_batch,
        empty_packet_releases_blocked_writer,
        packet_flags_and_descriptor_passing,
        inherited_directory_handles,
        fork_pipe_cleanup,
        mounted_directory_operations,
        socket_ownership_on_exit,
        loopback_connections,
        directory_and_pipe_operations,
    ];
    for case in cases {
        case(&mut service);
    }
    if shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_fork_group() && shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK >= 3 {
        response_file_under_directory_fd(&mut service);
        daemon_parent_exit_releases_its_pipe_writer(&mut service);
        service = sockets::SocketService::new(&BUFFERS);
        daemon_can_redirect_its_standard_streams(&mut service);
    }
    if shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK >= 3 {
        service = sockets::SocketService::new(&BUFFERS);
        fork_vm_processes_share_inherited_pipe(&mut service);
    }
    if LAUNCH.auxiliary.has_fork_group() || LAUNCH.container {
        socket_file_timestamps(&mut service);
    }
    runtime_socket_paths(&mut service);
    fork_group_requests(&mut service);
    image_descriptor_scope(&mut service);
    fuzz_traffic(&mut service, &BUFFERS, &mut random, rounds);
}

// A second caller can bind an ephemeral socket while another caller is
// still preparing the published listener. Neither owns the other's port.
fn bind_during_listener_setup(service: &mut sockets::SocketService<'_>, listener: u64) {
    use service_request_encoding::*;
    let local = request(service, 0, [SOCKET, 2, 1, 0], &[]).0;
    assert!(local >= 0, "concurrent socket returned {local}");
    let local = local as u64;
    assert_ne!(local, listener);
    let mut address = [0; 16];
    address[0] = 2;
    address[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
    assert_eq!(request(service, 0, [BIND, local, 0, 16], &address).0, 0);
    assert_eq!(request(service, 0, [LISTEN, local, 1, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, local, 0, 0], &[]).0, 0);
}

fn preferred_socket_numbers(service: &mut sockets::SocketService<'_>) {
    if !LAUNCH.auxiliary.has_stream_writer() { console_epoll(service); }
    stalled_reader_does_not_stop_other_callers(service);
    if event_loop_descriptors::PRIVATE_INET && ethernet_ipv4_udp::REACHABILITY.connect.is_some() && ethernet_ipv4_udp::REACHABILITY.listen == Some(ethernet_ipv4_udp::ADDRESS)
        && shared_memory_mappings::guest_memory_layout::local_stream::StreamId::COUNT >= 3 {
        use service_request_encoding::*;
        // A published listener and an outbound socket can coexist with a
        // private listener even when there is only one upstream grant.
        let open = [SOCKET, 2, 1, 0];
        let request_handler = request(service, 0, open, &[]).0 as u64;
        bind_during_listener_setup(service, request_handler);
        let mut addr = [0; 16];
        addr[0] = 2;
        addr[2..4].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
        assert_eq!(request(service, 0, [BIND, request_handler, 0, 16], &addr).0, 0);
        bind_during_listener_setup(service, request_handler);
        assert_eq!(request(service, 0, [LISTEN, request_handler, 1, 0], &[]).0, 0);
        // A redirected file can occupy the preferred outbound number.
        let null = request(service, 0, [OPENAT, (-100i64) as u64, 0, 2], b"/dev/null").0;
        assert!(null >= 0);
        assert_eq!(request(service, 0, [DUP2, null as u64, 6, 0], &[]).0, 6);
        let flags = request(service, 0, [FCNTL, null as u64, 3, 0], &[]).0;
        assert!(flags >= 0);
        let alternate = request(service, 0, open, &[]).0;
        assert!(alternate >= 0 && alternate != 6, "alternate socket: {alternate}");
        assert_eq!(request(service, 0, [FCNTL, 6, 3, 0], &[]).0, flags);
        for fd in [alternate as u64, 6, null as u64] {
            assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        }
        // Local listeners own their descriptor numbers after binding, but
        // no longer need the provisional network stream behind each one.
        for fd in exercise_private_listeners(service) {
            assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        }
        let outbound = u64::try_from(request(service, 0, open, &[]).0).unwrap();
        let local = u64::try_from(request(service, 0, open, &[]).0).unwrap();
        assert_ne!(local, outbound);
        assert_eq!(request(service, 0, [SETSOCKOPT, local, 1, 2], &1u32.to_ne_bytes()).0, 0);
        addr[2..4].fill(0);
        addr[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
        assert_eq!(request(service, 0, [BIND, local, 0, 16], &addr).0, 0);
        assert_eq!(request(service, 0, [LISTEN, local, 1, 0], &[]).0, 0);
        for fd in [local, outbound, request_handler] {
            assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        }
    }
}

fn rpc_reply_backpressure(service: &mut sockets::SocketService<'_>) {
    let mut output = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 8 + service_request_encoding::LIMIT];
    // One active endpoint should not wait one service poll per idle slot.
    let caller = RpcEndpoint {
        outbound: RpcDirection::SocketCall,
        own: &shared_memory_mappings::SOCKET_CALL[0],
        peer: &shared_memory_mappings::SOCKET_RETURN[0],
    };
    let ioctl = [service_request_encoding::IOCTL, 1, u64::MAX, 0].into_iter().flat_map(u64::to_le_bytes).collect::<Vec<_>>();
    // One sweep should answer all ready clients even when their slots
    // straddle the end of the endpoint array.
    let other = RpcEndpoint {
        outbound: RpcDirection::SocketCall,
        own: &shared_memory_mappings::SOCKET_CALL[1],
        peer: &shared_memory_mappings::SOCKET_RETURN[1],
    };
    assert!(other.send(&ioctl));
    assert!(caller.send(&ioctl));
    service.poll(&mut output);
    for client in [&caller, &other] {
        assert_eq!(client.receive(&mut reply), ReceiveResult::Message(8));
        assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), -25);
    }
    // Complete a local call in one visit. Leave the first reply unread
    // while issuing a second call to exercise reply-connection backpressure.
    assert!(caller.send(&ioctl));
    service.poll(&mut output);
    assert!(caller.unread());
    assert!(caller.send(&ioctl));
    service.poll(&mut output);
    // Backpressure leaves the request published. The monitor rechecks
    // this exact credit before allowing a request-only wait.
    assert!(!caller.has_send_credit());
    assert_eq!(caller.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), -25);
    service.poll(&mut output);
    assert_eq!(caller.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(i64::from_le_bytes(reply[..8].try_into().unwrap()), -25);
}

fn shared_file_mappings(service: &mut sockets::SocketService<'_>) {
    spawn_can_redirect_a_stream_socket_to_standard_output();
    shared_memory_mappings::SOCKET_CALL[2].file_table.store(2, Relaxed);
    assert_eq!(request(service, 0, [service_request_encoding::IOCTL, 1, u64::MAX, 0], &[]).0, -25);
    #[cfg(large_tmpfs)]
    if shared_memory_mappings::guest_memory_layout::FILE_PAGES > 1 {
        let path = b"/tmp/shared";
        let open = |flags| [service_request_encoding::OPENAT, (-100i64) as u64, 0o600, flags];
        let rw = u64::try_from(request(service, 0, open(0xc2), path).0).unwrap();
        let ro = u64::try_from(request(service, 0, open(0), path).0).unwrap();
        use service_request_encoding::{FALLOCATE, PREAD, PWRITE};
        assert_eq!(request(service, 0, [PWRITE, rw, 0, 4], b"abcd").0, 4);
        assert_eq!(request(service, 0, [FALLOCATE, rw, 1, 1], &16u32.to_le_bytes()).0, 0);
        assert_eq!(request(service, 0, [FALLOCATE, rw, 2, 1], &3u32.to_le_bytes()).0, 0);
        assert_eq!(request(service, 0, [PREAD, ro, 0, 5], &[]), (4, b"a\0\0d".to_vec()));
        assert_eq!(request(service, 0, [FALLOCATE, ro, 0, 4], &3u32.to_le_bytes()).0, -9);
        assert_eq!(request(service, 0, [FALLOCATE, rw, 0, 4], &[3]).0, -95);
        let len = 8192;
        assert_eq!(request(service, 0, [service_request_encoding::FTRUNCATE, rw, len, 0], &[]).0, 0);
        let map = |fd| [service_request_encoding::MAP_TMPFS, fd, len, 3];
        assert_eq!(request(service, 0, [service_request_encoding::MAP_TMPFS, rw, len - 1, 3], &[]).0, -22);
        let snapshot = [service_request_encoding::MAP_TMPFS, ro, len, service_request_encoding::PRIVATE_SNAPSHOT];
        let caller = RpcEndpoint {
            outbound: RpcDirection::SocketCall,
            own: &shared_memory_mappings::SOCKET_CALL[0],
            peer: &shared_memory_mappings::SOCKET_RETURN[0],
        };
        assert!(caller.send(&Vec::from_iter(snapshot.into_iter().flat_map(u64::to_le_bytes))));
        poll_rpc_endpoints(service, &mut [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY]);
        // Until the first caller acknowledges, its two pages are unavailable.
        let other = if shared_memory_mappings::guest_memory_layout::FILE_PAGES >= 4 { 2 } else { -12 };
        assert_eq!(request(service, 1, snapshot, &[]), (other, vec![]));
        let mut reply = [0; 8];
        assert_eq!(caller.receive(&mut reply), ReceiveResult::Message(8));
        assert_eq!(i64::from_le_bytes(reply), 0);
        // The first caller retained no mapping and sends no further requests.
        assert_eq!(request(service, 1, snapshot, &[]), (0, vec![]));
        assert_eq!(request(service, 0, map(rw), &[]), (0, vec![]));
        assert_eq!(request(service, 0, [service_request_encoding::MAP_TMPFS, ro, len, 1], &[]), (0, vec![]));
        assert_eq!(request(service, 0, map(ro), &[]).0, -13);
        // Model the monitor holding the last page after the RPC completes.
        let pin = shared_memory_mappings::guest_memory_layout::FilePinPage::counter(&shared_memory_mappings::FILE_PINS, 1).unwrap();
        pin.store(1, Relaxed);
        assert_eq!(request(service, 0, open(0x202), path).0, -16);
        if shared_memory_mappings::guest_memory_layout::FILE_PAGES >= 3 {
            // A write can grow the file past a live mapping. Removing the new
            // page must leave the mapped prefix at the same frame numbers.
            let write = [service_request_encoding::PWRITE, rw, len, 1];
            let read = [service_request_encoding::PREAD, ro, len, 1];
            assert_eq!(request(service, 0, write, b"z").0, 1);
            assert_eq!(request(service, 0, read, &[]), (1, vec![b'z']));
            assert_eq!(request(service, 0, [service_request_encoding::FTRUNCATE, rw, len, 0], &[]).0, 0);
            assert_eq!(request(service, 0, map(rw), &[]), (0, vec![]));
        }
        pin.store(0, Relaxed);
        assert_eq!(request(service, 0, [service_request_encoding::UNLINK, 0, 0, 0], path).0, 0);
        assert_eq!(request(service, 0, map(ro), &[]).0, -13);
        assert_eq!(request(service, 0, map(rw), &[]), (0, vec![]));
        for fd in [ro, rw] {
            assert_eq!(request(service, 0, [service_request_encoding::MAP_TMPFS, fd, len, 1], &[]), (0, vec![]));
            assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0);
        }
        assert_eq!(request(service, 0, map(rw), &[]).0, -9);
    }
}

fn full_descriptor_batch(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, RECVMSG, SENDMSG, SOCKETPAIR, RIGHTS_TRUNCATED};
    let mut pair = || {
        let (rc, data) = request(service, 0, [SOCKETPAIR, 1, 1, 0], &[]);
        assert_eq!(rc, 0);
        [0, 4].map(|i| u64::from(u32::from_le_bytes(data[i..i + 4].try_into().unwrap())))
    };
    let [tx, rx] = pair();
    let [source, peer] = pair();
    let word = u32::try_from(source).unwrap().to_le_bytes();
    let mut body = vec![b'x'];
    body.extend(word.repeat(253));
    assert_eq!(request(service, 0, [SENDMSG, tx, 0, 1], &body).0, 1);
    let (n, data) = request(service, 0, [RECVMSG, rx, 1032 << 32, 1], &[]);
    assert_eq!(n, 1);
    assert_eq!(data[0], b'x');
    let (words, tag) = data[1..].split_last_chunk::<2>().unwrap();
    let count = words.len() / 4;
    assert!(count > 0);
    if shared_memory_mappings::guest_memory_layout::EVENT_DESCRIPTORS >= 257 {
        assert_eq!(count, 253);
    }
    assert_eq!(*tag, [count as u8, if count < 253 { RIGHTS_TRUNCATED } else { 0 }]);
    for fd in words.chunks_exact(4) {
        let fd = u64::from(u32::from_le_bytes(fd.try_into().unwrap()));
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
    for fd in [tx, rx, source, peer] {
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    }
}

fn zero_length_socket_reads(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, READ, RECVMSG, SENDMSG, SOCKETPAIR, SOCK_NONBLOCK};
    for kind in [1, 5] {
        let mut pair = |kind| {
            let (rc, bytes) = request(service, 0, [SOCKETPAIR, 1, kind | SOCK_NONBLOCK, 0], &[]);
            assert_eq!(rc, 0);
            [0, 4].map(|i| u32::from_le_bytes(bytes[i..i + 4].try_into().unwrap()) as u64)
        };
        let [tx, rx] = pair(kind);
        let [source, peer] = pair(1);
        let body = [b"x".as_slice(), &(source as u32).to_le_bytes()].concat();
        assert_eq!(request(service, 0, [SENDMSG, tx, 0, 1], &body).0, 1);
        assert_eq!(request(service, 0, [CLOSE, source, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [READ, rx, 0, 0], &[]), (0, vec![]));
        let (n, control) = request(service, 0, [RECVMSG, rx, 24 << 32, 0], &[]);
        assert_eq!(n, 0);
        assert_eq!(control.len(), 6);
        assert_eq!(&control[4..], &[1, 0]);
        let received = u32::from_le_bytes(control[..4].try_into().unwrap()) as u64;
        let remaining = if kind == 1 { (1, vec![b'x']) } else { (-11, vec![]) };
        assert_eq!(request(service, 0, [READ, rx, 0, 1], &[]), remaining);
        for fd in [received, peer, tx, rx] {
            assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
        }
    }
}

fn empty_packet_releases_blocked_writer(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, READ, SOCKETPAIR, WRITE};
    let (rc, pair) = request(service, 0, [SOCKETPAIR, 1, 5, 0], &[]);
    assert_eq!(rc, 0);
    let tx = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let rx = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    assert_eq!(request(service, 0, [WRITE, tx, 0, 0], &[]).0, 0);
    let writer = RpcEndpoint {
        outbound: RpcDirection::SocketCall,
        own: &shared_memory_mappings::SOCKET_CALL[1],
        peer: &shared_memory_mappings::SOCKET_RETURN[1],
    };
    let mut packet = [WRITE, tx, 0, 1].map(u64::to_le_bytes).concat();
    packet.push(42);
    assert!(writer.send(&packet));
    let mut frame = [0; guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 8];
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(writer.receive(&mut reply), ReceiveResult::Empty);
    assert_eq!(request(service, 0, [READ, rx, service_request_encoding::MSG_PEEK, 1], &[]), (0, vec![]));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(writer.receive(&mut reply), ReceiveResult::Empty);
    assert_eq!(request(service, 0, [READ, rx, 0, 1], &[]), (0, vec![]));
    poll_rpc_endpoints(service, &mut frame);
    assert_eq!(writer.receive(&mut reply), ReceiveResult::Message(8));
    assert_eq!(i64::from_le_bytes(reply), 1);
    assert_eq!(request(service, 0, [READ, rx, 0, 1], &[]), (1, vec![42]));
    for fd in [tx, rx] { assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0); }
}

fn packet_flags_and_descriptor_passing(service: &mut sockets::SocketService<'_>) {
    let (rc, pair) = request(service, 0, [service_request_encoding::SOCKETPAIR, 1, 5 | service_request_encoding::SOCK_NONBLOCK, 0], &[]);
    assert_eq!(rc, 0);
    let a = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let b = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    for count in [0, u32::MAX as u64] {
        assert_eq!(request(service, 0, [service_request_encoding::EPOLL_PWAIT, a, count, 0], &[]).0, -22);
    }
    let poll = [service_request_encoding::POLL, u64::MAX, u64::MAX, 0];
    let records = [u64::MAX, 0x7fff_ffff, a | (4 << 32)].map(u64::to_le_bytes).concat();
    assert_eq!(request(service, 0, poll, &records[..23]).0, -22);
    assert_eq!(request(service, 0, poll, &records), (2, vec![0, 0, 32, 0, 4, 0]));
    assert_eq!(request(service, 0, [service_request_encoding::SENDMSG, a, service_request_encoding::SENDMSG_TRUNCATED, 1], b"x").0, -90);
    // Rejected flags must neither enqueue data nor consume a queued packet.
    assert_eq!(request(service, 0, [service_request_encoding::SENDMSG, a, service_request_encoding::MSG_PEEK, 1], b"x").0, -95);
    assert_eq!(request(service, 0, [service_request_encoding::WRITE, a, service_request_encoding::MSG_MORE, 1], b"x").0, -38);
    let flags = service_request_encoding::MSG_MORE | service_request_encoding::MSG_NOSIGNAL | service_request_encoding::MSG_DONTWAIT;
    assert_eq!(request(service, 0, [service_request_encoding::SENDMSG, a, flags, 1], b"y").0, 1);
    assert_eq!(request(service, 0, [service_request_encoding::RECVMSG, b, service_request_encoding::MSG_MORE, 1], &[]).0, -95);
    assert_eq!(request(service, 0, [service_request_encoding::READ, b, service_request_encoding::MSG_NOSIGNAL, 1], &[]).0, -38);
    assert_eq!(request(service, 0, [service_request_encoding::READ, b, 0, 1], &[]), (1, b"y".to_vec()));
    assert_eq!(request(service, 0, [service_request_encoding::WRITE, a, 0, 3], b"abc").0, 3);
    assert_eq!(request(service, 0, [service_request_encoding::READ, b, 0, 2], &[]).1, b"ab");
    assert_eq!(request(service, 0, [service_request_encoding::READ, b, 0, 2], &[]).0, -11);
    assert_eq!(request(service, 0, [service_request_encoding::SETSOCKOPT, b, 1, 16], &1i32.to_le_bytes()).0, 0);
    assert_eq!(request(service, 0, [service_request_encoding::GETSOCKOPT, b, 1, 3], &4u32.to_le_bytes()).1, 5i32.to_le_bytes());
    assert_eq!(request(service, 0, [service_request_encoding::WRITE, a, 0, 1], b"x").0, 1);
    let (count, received) = request(service, 0, [service_request_encoding::RECVMSG, b, 0, 1], &[]);
    assert_eq!(count, 1);
    assert_eq!(&received[..1], b"x");
    assert_eq!(received[1..], [1u32, 65534, 65534].map(u32::to_le_bytes).concat());
    let limit = [service_request_encoding::PRLIMIT64, 0, 2, 1];
    let unlimited = [0xff; 16];
    assert_eq!(request(service, 0, limit, &[]), (0, unlimited.to_vec()));
    assert_eq!(request(service, 0, limit, &unlimited).0, -38);
    for threads in [1, 3, 17] {
        let (rc, stat) = request(service, 0, [service_request_encoding::NEWFSTATAT, (-100i64) as u64, threads, 0], b"/proc/self/task/");
        assert_eq!(rc, 0);
        assert_eq!(u64::from_ne_bytes(stat[16..24].try_into().unwrap()), threads + 2);
    }
    let null = request(service, 0, [service_request_encoding::OPENAT, (-100i64) as u64, 0, 2], b"/dev/null").0;
    assert!(null >= 0);
    let last = crate::open_files::FILE_FD - 1;
    assert_eq!(request(service, 0, [service_request_encoding::FCNTL, 2, 0, last], &[]).0, last as i64);
    for target in [4, 5, 6, 10, last] {
        assert_eq!(request(service, 0, [service_request_encoding::DUP2, null as u64, target, service_request_encoding::SOCK_CLOEXEC], &[]).0, target as i64);
        if target == last {
            assert_eq!(request(service, 0, [service_request_encoding::FCNTL, 2, 0, last], &[]).0, -24);
        }
        assert_eq!(request(service, 0, [service_request_encoding::FCNTL, target, 1, 0], &[]).0, 1);
        assert_eq!(request(service, 0, [service_request_encoding::WRITE, target, 0, 1], b"z").0, 1);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, target, 0, 0], &[]).0, 0);
    }
    assert_eq!(request(service, 0, [service_request_encoding::CLOSE, null as u64, 0, 0], &[]).0, 0);
    // Queue a socket with credentials, then drop the sender's only copy.
    let (rc, pair) = request(service, 0, [service_request_encoding::SOCKETPAIR, 1, 1, 0], &[]);
    assert_eq!(rc, 0);
    let passed = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let peer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    assert_eq!(request(service, 0, [service_request_encoding::SENDMSG, a, 0, 1], &[b"f".as_slice(), &(passed as u32).to_le_bytes()].concat()).0, 1);
    assert_eq!(request(service, 0, [service_request_encoding::CLOSE, passed, 0, 0], &[]).0, 0);
    let flags = (52 << 32) | service_request_encoding::MSG_CMSG_CLOEXEC;
    let (n, data) = request(service, 0, [service_request_encoding::RECVMSG, b, flags, 1], &[]);
    assert_eq!(n, 1);
    assert_eq!(&data[..1], b"f");
    assert_eq!(&data[1..13], &received[1..]);
    assert_eq!(&data[17..], &[1, 0]);
    let got = u32::from_le_bytes(data[13..17].try_into().unwrap()) as u64;
    assert_eq!(request(service, 0, [service_request_encoding::FCNTL, got, 1, 0], &[]).0, 1);
    assert_eq!(request(service, 0, [service_request_encoding::WRITE, got, 0, 1], b"r").0, 1);
    assert_eq!(request(service, 0, [service_request_encoding::READ, peer, 0, 1], &[]).1, b"r");
    for fd in [got, peer] { assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0); }
    for target in [4, 5] {
        assert_eq!(request(service, 0, [service_request_encoding::DUP2, a, target, 0], &[]).0, target as i64);
        assert_eq!(request(service, 0, [service_request_encoding::WRITE, target, 0, 1], b"y").0, 1);
        assert_eq!(request(service, 0, [service_request_encoding::READ, b, 0, 1], &[]).1, b"y");
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, target, 0, 0], &[]).0, 0);
    }
    for fd in [a,b] { assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0); }
}

fn inherited_directory_handles(service: &mut sockets::SocketService<'_>) {
    for flags in [0, 0x100] {
        let stat = |service: &mut sockets::SocketService<'_>, flags| request(service, 0, [service_request_encoding::NEWFSTATAT, (-100i64) as u64, 0, flags], b"/tmp/");
        let expected = stat(service, flags);
        assert_eq!(expected.0, 0);
        assert_eq!(stat(service, flags | 0x800), expected);
    }
    if shared_memory_mappings::guest_memory_layout::LAUNCH.container && !shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_fork_group() {
        subprocess_exit_wakes_pipe_poll(service, 0);
        let open = |service: &mut sockets::SocketService<'_>, flags| {
            u64::try_from(request(service, 0, [service_request_encoding::OPENAT, (-100i64) as u64, 0, flags], b"/tmp").0).unwrap()
        };
        let inherited = open(service, 0x10000);
        let cloexec = open(service, 0x10000 | 0x80000);
        // The child sends requests on its exec endpoint using the inherited
        // subprocess table. Exec and close must leave the parent intact.
        let fork_endpoint = shared_memory_mappings::guest_memory_layout::exec_thread_endpoint_index(0);
        let table = &shared_memory_mappings::SOCKET_CALL[fork_endpoint].file_table;
        table.store(shared_memory_mappings::guest_memory_layout::SUBPROCESS_TABLE as u16, Relaxed);
        let generation = &shared_memory_mappings::SOCKET_CALL[0].vfork_generation;
        let listener = request(service, 0, [service_request_encoding::SOCKET, 2, 1, 6], &[]).0;
        assert_eq!(listener, 3);
        generation.store(65537, std::sync::atomic::Ordering::Release);
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, 3, 2, 1], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::FCNTL, 3, 1, 0], &[]).0, 0);
        let (ret, ends) = request(service, fork_endpoint, [service_request_encoding::PIPE2, 0, 0, 0], &[]);
        assert_eq!(ret, 0);
        let writer = u32::from_le_bytes(ends[4..].try_into().unwrap()) as u64;
        let target = crate::event_loop_descriptors::FD_LIMIT - 1;
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::DUP2, writer, target, service_request_encoding::SOCK_CLOEXEC], &[]).0, target as i64);
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, target, 1, 0], &[]).0, 1);
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::CLOSE, target, 0, 0], &[]).0, 0);
        for flags in [service_request_encoding::SOCK_CLOEXEC, 0, service_request_encoding::SOCK_CLOEXEC] {
            assert_eq!(request(service, fork_endpoint, [service_request_encoding::DUP2, writer, 1, flags], &[]).0, 1);
            assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, 1, 1, 0], &[]).0, i64::from(flags != 0));
        }
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::DUP2, writer, 1, 1], &[]).0, -22);
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::DUP2, u64::MAX, 1, 0], &[]).0, -9);
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, 1, 1, 0], &[]).0, 1);
        for flag in [0, 1] {
            assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, 1, 2, flag], &[]).0, 0);
            assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, 1, 1, 0], &[]).0, flag as i64);
        }
        generation.store(65537 | shared_memory_mappings::guest_memory_layout::EXEC_GENERATION, std::sync::atomic::Ordering::Release);
        for fd in [1, 3] {
            assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, fd, 1, 0], &[]).0, -9);
            assert_eq!(request(service, 0, [service_request_encoding::FCNTL, fd, 1, 0], &[]).0, 0);
        }
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, 3, 0, 0], &[]).0, 0);
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::CLOSE, cloexec, 0, 0], &[]).0, -9);
        // A shell may replace itself again after opening new descriptors.
        // Repeated execs close only the marked child descriptor, without
        // re-inheriting the parent's table or dropping the pipe writer.
        for _ in 0..2 {
            assert_eq!(request(service, fork_endpoint, [service_request_encoding::DUP2, writer, 1, service_request_encoding::SOCK_CLOEXEC], &[]).0, 1);
            shared_memory_mappings::SOCKET_CALL[fork_endpoint].fork_generation.fetch_add(1, std::sync::atomic::Ordering::Release);
            assert_eq!(request(service, fork_endpoint, [service_request_encoding::FCNTL, 1, 1, 0], &[]).0, -9);
            assert_eq!(request(service, 0, [service_request_encoding::FCNTL, 1, 1, 0], &[]).0, 0);
        }
        assert_eq!(request(service, fork_endpoint, [service_request_encoding::CLOSE, inherited, 0, 0], &[]).0, 0);
        generation.store(0, std::sync::atomic::Ordering::Release);
        table.store(fork_endpoint as u16, Relaxed);
        assert_eq!(request(service, 0, [service_request_encoding::FCNTL, cloexec, 1, 0], &[]).0, 1);
        shared_memory_mappings::SOCKET_CALL[0].fork_generation.fetch_add(1, Relaxed);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, cloexec, 0, 0], &[]).0, -9);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, inherited, 0, 0], &[]).0, 0);
    }
}

fn fork_pipe_cleanup(service: &mut sockets::SocketService<'_>) {
    if shared_memory_mappings::guest_memory_layout::LAUNCH.has_fork_pool() {
        let endpoint_index = shared_memory_mappings::guest_memory_layout::fork_vm_endpoint_index(0);
        let page = &shared_memory_mappings::SOCKET_CALL[endpoint_index];
        let (result, ends) = request(service, 0, [service_request_encoding::PIPE2, 0, 0, 0], &[]);
        assert_eq!(result, 0);
        let reader = u32::from_le_bytes(ends[..4].try_into().unwrap()) as u64;
        let writer = u32::from_le_bytes(ends[4..].try_into().unwrap()) as u64;
        page.file_table.store(shared_memory_mappings::guest_memory_layout::fork_vm_table(0) as u16, Relaxed);
        page.fork_parent_table.store(0, Relaxed);
        page.fork_generation.store(42, std::sync::atomic::Ordering::Release);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, writer, 0, 0], &[]).0, 0);
        assert_eq!(request(service, endpoint_index, [service_request_encoding::WRITE, writer, 0, 1], b"x").0, 1);
        assert_eq!(request(service, 0, [service_request_encoding::READ, reader, 0, 1], &[]), (1, b"x".to_vec()));
        page.fork_generation.store(0, std::sync::atomic::Ordering::Release);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, reader, 0, 0], &[]).0, 0);
    }
}

fn mounted_directory_operations(service: &mut sockets::SocketService<'_>) {
    if let Some(root) = LAUNCH.container_tmpfs_path {
        let directory = [root.as_bytes(), b"/"].concat();
        let missing = [root.as_bytes(), b"/missing"].concat();
        let cwd = (-100i64) as u64;
        assert_eq!(request(service, 0, [service_request_encoding::FACCESSAT2, cwd, 0, 0], &directory).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::FACCESSAT2, cwd, 0, 0], &missing).0, -2);
        assert_eq!(request(service, 0, [service_request_encoding::CHDIR, 0, 0, 0], root.as_bytes()).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::MKDIR, cwd, 0o750, 0], b"./logs/").0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::MKDIR, cwd, 0o750, 0], b"./logs").0, -17);
        // Keep data files open while syncing their parent directory.
        let held = [(); 4].map(|_| {
            u64::try_from(request(service, 0, [service_request_encoding::OPENAT, cwd, 0o600, 0o20200002], b"/tmp").0).unwrap()
        });
        let directory_fd = request(service, 0, [service_request_encoding::OPENAT, cwd, 0, 0], b".").0;
        assert!(directory_fd >= 0, "opening current tmpfs directory returned {directory_fd}");
        assert_eq!(request(service, 0, [service_request_encoding::FSYNC, directory_fd as u64, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, directory_fd as u64, 0, 0], &[]).0, 0);
        for fd in held { assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0); }
        let fd = request(service, 0, [service_request_encoding::OPENAT, cwd, 0o640, 0xc2], b"./probe").0;
        assert!(fd >= 0, "relative create in tmpfs returned {fd}");
        let via_parent = b"logs/../probe";
        assert_eq!(request(service, 0, [service_request_encoding::FACCESSAT2, cwd, 0, 0], via_parent).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::SCRIPT_HEADER, 0, 0, 0], via_parent).0, -13);
        let open = [service_request_encoding::OPENAT, cwd, 0, 0];
        let alias = request(service, 0, open, via_parent).0;
        assert!(alias >= 0);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, alias as u64, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, open, b"missing/../probe").0, -2);
        assert_eq!(request(service, 0, open, b"probe/../probe").0, -20);
        assert_eq!(request(service, 0, open, b"/tmp/../www").0, -2);
        assert_eq!(request(service, 0, [service_request_encoding::CHMOD, cwd, 0o644, 0], b"probe").0, 0);
        let (status, stat) = request(service, 0, [service_request_encoding::NEWFSTATAT, fd as u64, 0, 0x1000], &[]);
        assert_eq!(status, 0);
        assert_eq!(u32::from_le_bytes(stat[24..28].try_into().unwrap()) & 0o777, 0o644);
        let block = [0x5a; service_request_encoding::LIMIT];
        assert_eq!(request(service, 0, [service_request_encoding::WRITE, fd as u64, service_request_encoding::ASK_FILE_CONTINUATION,
            block.len() as u64], &block).0, service_request_encoding::FULL_FILE_CHUNK);
        assert_eq!(request(service, 0, [service_request_encoding::WRITE, fd as u64, service_request_encoding::CONTINUE_FILE_IO, 3], b"end").0, 3);
        assert_eq!(request(service, 0, [service_request_encoding::LSEEK, fd as u64, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::READ, fd as u64, service_request_encoding::ASK_FILE_CONTINUATION,
            block.len() as u64], &[]), (service_request_encoding::FULL_FILE_CHUNK, block.to_vec()));
        assert_eq!(request(service, 0, [service_request_encoding::READ, fd as u64, service_request_encoding::CONTINUE_FILE_IO, 3], &[]),
            (3, b"end".to_vec()));
        assert_eq!(request(service, 0, [service_request_encoding::READ, u64::MAX, service_request_encoding::CONTINUE_FILE_IO, 1], &[]).0, -9);
        if shared_memory_mappings::guest_memory_layout::MAX_FORK_VMS_PER_BANK == 0 {
            let mut copies = Vec::new();
            loop {
                let copy = request(service, 0, [service_request_encoding::DUP, fd as u64, 0, 0], &[]).0;
                if copy == -24 { break; }
                let copy = u64::try_from(copy).unwrap();
                assert!(copy < shared_memory_mappings::guest_memory_layout::PACKAGE_FD || open_files::HIGH_FILE_FDS.contains(&copy));
                assert!(!copies.contains(&copy));
                copies.push(copy);
            }
            assert!(copies.contains(&open_files::HIGH_FILE_FDS.start));
            let released = copies.pop().unwrap();
            assert_eq!(request(service, 0, [service_request_encoding::CLOSE, released, 0, 0], &[]).0, 0);
            let reopened = request(service, 0, [service_request_encoding::OPENAT, cwd, 0, 0], b"./probe").0;
            assert_eq!(reopened, released as i64);
            copies.push(released);
            for copy in copies { assert_eq!(request(service, 0, [service_request_encoding::CLOSE, copy, 0, 0], &[]).0, 0); }
        }
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::RENAME, 0, 0, 0], b"./probe\0./logs/probe\0").0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::UNLINK, 0, 0, 0], b"logs/probe").0, 0);
        for unlink in [[service_request_encoding::UNLINK, 0, 0, 0], [service_request_encoding::UNLINKAT, cwd, 0, 0]] {
            let fd = request(service, 0, [service_request_encoding::OPENAT, cwd, 0o600, 0xc2], b"probe").0;
            assert!(fd >= 0);
            assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, 0);
            assert_eq!(request(service, 0, unlink, b"missing/../probe").0, -2);
            assert_eq!(request(service, 0, unlink, via_parent).0, 0);
            assert_eq!(request(service, 0, open, b"probe").0, -2);
        }
        assert_eq!(request(service, 0, [service_request_encoding::CHDIR, 0, 0, 0], b"/").0, 0);
    }
}

fn socket_ownership_on_exit(service: &mut sockets::SocketService<'_>) {
    if !LAUNCH.auxiliary.has_stream_writer() {
        let fd = request(service, 2, [service_request_encoding::SOCKET, 2, 1, 6], &[]).0;
        assert!(fd >= 0);
        let mut address = [0; 16];
        address[..2].copy_from_slice(&2u16.to_le_bytes());
        address[2..4].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
        address[4..8].copy_from_slice(&[127, 0, 0, 1]);
        assert_eq!(request(service, 2, [service_request_encoding::CONNECT, fd as u64, 0, 16], &address).0, -111);
        assert_eq!(request(service, 2, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, 0);
        let server = request(service, 0, [service_request_encoding::SOCKET, 2, 1, 6], &[]).0;
        assert!(server >= 0);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, server as u64, 0, 0], &[]).0, 0);
    }
    if shared_memory_mappings::guest_memory_layout::LAUNCH.container {
        let fd = u64::try_from(request(service, 0, [service_request_encoding::OPENAT, (-100i64) as u64, 0o600, 0o20200002 | 0x80000], b"/tmp/").0).unwrap();
        let copy = u64::try_from(request(service, 0, [service_request_encoding::DUP, fd, 0, 0], &[]).0).unwrap();
        assert_ne!(fd, copy);
        assert_eq!(request(service, 0, [service_request_encoding::FCNTL, copy, 1, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::WRITE, fd, 0, 3], b"abc").0, 3);
        assert_eq!(request(service, 0, [service_request_encoding::LSEEK, copy, 0, 1], &[]).0, 3);
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::LSEEK, copy, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::READ, copy, 0, 3], &[]), (3, b"abc".to_vec()));
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, copy, 0, 0], &[]).0, 0);
        let exec = shared_memory_mappings::guest_memory_layout::exec_thread_endpoint_index(0);
        shared_memory_mappings::SOCKET_CALL[exec].file_table.store(exec as u16, Relaxed);
        let socket = [service_request_encoding::SOCKET, 2, 1, 6];
        let fd = request(service, exec, socket, &[]).0;
        assert!(fd >= 0);
        // This process exits with its socket open. Its successor gets a fresh table.
        shared_memory_mappings::SOCKET_CALL[exec].exited_generation.fetch_add(1, std::sync::atomic::Ordering::Release);
        assert_eq!(request(service, exec, socket, &[]).0, fd);
        assert_eq!(request(service, exec, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, 0);
    }
}

fn check_inbound_grant(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::*;
    let fd = request(service, 0, [SOCKET, 2, 1, 6], &[]).0 as u64;
    let mut address = [0; 16];
    address[..2].copy_from_slice(&2u16.to_ne_bytes());
    address[2..4].copy_from_slice(&sockets::STREAM_PEER_PORT.to_be_bytes());
    address[4..8].copy_from_slice(&ethernet_ipv4_udp::STREAM_PEER.unwrap());
    assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &address).0, -111);
    address[2..4].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
    assert_eq!(request(service, 0, [BIND, fd, 0, 16], &address).0, -99);
    address[4..8].copy_from_slice(&ethernet_ipv4_udp::ADDRESS);
    assert_eq!(request(service, 0, [BIND, fd, 0, 16], &address).0, 0);
    assert_eq!(request(service, 0, [GETSOCKNAME, fd, 0, 0], &[]), (0, address.to_vec()));
    assert_eq!(request(service, 0, [LISTEN, fd, 1, 0], &[]).0, 0);
    assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
}

fn concurrent_local_clients(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::*;
    let socket = [SOCKET, 2, 1 | SOCK_NONBLOCK, 6];
    let listener = request(service, 0, socket, &[]).0 as u64;
    let mut addr = [0; 16];
    addr[0] = 2;
    addr[2..4].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
    assert_eq!(request(service, 0, [BIND, listener, 0, 16], &addr).0, 0);
    assert_eq!(request(service, 0, [LISTEN, listener, 3, 0], &[]).0, 0);
    addr[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
    let clients = [b'A', b'B'].map(|byte| {
        let fd = u64::try_from(request(service, 0, socket, &[]).0).unwrap();
        assert_eq!(request(service, 0, [CONNECT, fd, 0, 16], &addr).0, 0);
        assert_eq!(request(service, 0, [WRITE, fd, 0, 1], &[byte]).0, 1);
        fd
    });
    for (client, byte) in clients.into_iter().zip(b"AB") {
        assert_eq!(poll_one(service, 0, listener, 1).0, 1);
        let (fd, address) = request(service, 0, [ACCEPT, listener, 1, 0], &[]);
        assert_eq!(&address[4..8], &ethernet_ipv4_udp::LOOPBACK);
        assert_eq!(request(service, 0, [READ, fd as u64, 0, 1], &[]), (1, vec![*byte]));
        for n in [fd as u64, client] { assert_eq!(request(service, 0, [CLOSE, n, 0, 0], &[]).0, 0); }
    }
    assert_eq!(request(service, 0, [ACCEPT, listener, 0, 0], &[]).0, -11);
    assert_eq!(request(service, 0, [CLOSE, listener, 0, 0], &[]).0, 0);
}

fn loopback_connections(service: &mut sockets::SocketService<'_>) {
    if event_loop_descriptors::PRIVATE_INET {
        loopback_upload(service);
        if ethernet_ipv4_udp::REACHABILITY.connect != Some(ethernet_ipv4_udp::LOOPBACK) {
            concurrent_local_clients(service);
        }
    }
    if ethernet_ipv4_udp::REACHABILITY.listen == Some(ethernet_ipv4_udp::LOOPBACK) {
        use service_request_encoding::*;
        let private = private_loopback_listeners(service);
        let fd = request(service, 0, [SOCKET, 2, 1, 6], &[]).0 as u64;
        let mut address = [0; 16];
        address[..2].copy_from_slice(&2u16.to_ne_bytes());
        address[2..4].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
        address[4..8].copy_from_slice(&ethernet_ipv4_udp::ADDRESS);
        assert_eq!(request(service, 0, [BIND, fd, 0, 16], &address).0, -99);
        address[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
        assert_eq!(request(service, 0, [BIND, fd, 0, 16], &address).0, 0);
        assert_eq!(request(service, 0, [GETSOCKNAME, fd, 0, 0], &[]), (0, address.to_vec()));
        if shared_memory_mappings::guest_memory_layout::LOOPBACK_SERVICE { loopback_with_upstreams(service, fd); }
        for local in private { assert_eq!(request(service, 0, [CLOSE, local, 0, 0], &[]).0, 0); }
        assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    } else if ethernet_ipv4_udp::REACHABILITY.listen.is_some() && ethernet_ipv4_udp::REACHABILITY.connect.is_none() {
        check_inbound_grant(service);
    } else if let Some(ip) = ethernet_ipv4_udp::REACHABILITY.connect {
        granted_byte_stream(service, ip);
        if ethernet_ipv4_udp::REACHABILITY.outbound_only() {
            use service_request_encoding::*;
            // A child process may already have a Unix control channel on fd 3.
            let (rc, pair) = request(service, 0, [SOCKETPAIR, 1, 1, 0], &[]);
            assert_eq!(rc, 0);
            let source = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
            let peer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
            assert_eq!(request(service, 0, [DUP2, source, 3, 0], &[]).0, 3);
            remote_stream(0, 0).rearm();
            granted_byte_stream(service, ip);
            assert_eq!(request(service, 0, [WRITE, 3, 0, 1], b"x").0, 1);
            assert_eq!(request(service, 0, [READ, peer, 0, 1], &[]).1, b"x");
            for fd in [source, peer, 3] {
                assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
            }
        }
    }
}

fn directory_and_pipe_operations(service: &mut sockets::SocketService<'_>) {
    if shared_memory_mappings::guest_memory_layout::LAUNCH.container && !shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_storage_pair() {
        save_stdin_for_here_document(service);
        scan_directory_by_descriptor(service);
        root_directory_cleanup(service);
        tmpfs_space_accounting(service);
        if LAUNCH.container_tmpfs_path.is_some() {
            recursive_directory_cleanup(service);
        }
    }
    shared_memory_descriptors(service);
    temporary_link_lifecycle(service);
    list_open_descriptors(service);
    reopen_inherited_pipe(service);
    blocking_pipe_read_waits_for_data(service);
}

fn socket_file_timestamps(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let address = b"\x01\0/tmp/time.sock";
    let path = &address[2..];
    let fd = u64::try_from(request(service, 0, [SOCKET, 1, 1, 0], &[]).0).unwrap();
    assert_eq!(request(service, 0, [BIND, fd, 0, address.len() as u64], address).0, 0);
    assert_eq!(request(service, 0, [CLOSE, fd, 0, 0], &[]).0, 0);
    let touch = [UTIMENSAT, cwd, 1, 0];
    let stat = [NEWFSTATAT, cwd, 0, 0];
    let mut packet = vec![0; 32];
    packet[16..24].copy_from_slice(&123i64.to_ne_bytes());
    packet[24..32].copy_from_slice(&456i64.to_ne_bytes());
    packet.extend_from_slice(path);
    assert_eq!(request(service, 0, touch, &packet).0, 0);
    let expected = packet[16..32].to_vec();
    packet[24..32].copy_from_slice(&1_000_000_000i64.to_ne_bytes());
    assert_eq!(request(service, 0, touch, &packet).0, -22);
    assert_eq!(request(service, 0, stat, path).1[88..104], expected);
    packet[16..32].copy_from_slice(&expected);
    assert_eq!(request(service, 0, [UNLINK, 0, 0, 0], path).0, 0);
    assert_eq!(request(service, 0, touch, &packet).0, -2);
}

fn runtime_socket_paths(service: &mut sockets::SocketService<'_>) {
    if shared_memory_mappings::guest_memory_layout::LAUNCH.container {
        let mut address = vec![1, 0];
        let root = LAUNCH.container_runtime_dir.unwrap_or("/tmp");
        if LAUNCH.container_runtime_dir.is_some() {
            let pid_path = format!("{root}/daemon.pid");
            let pid_fd = request(service, 0, [service_request_encoding::OPENAT, (-100i64) as u64, 0o600, 0x42], pid_path.as_bytes()).0;
            assert!(pid_fd >= 0);
            assert_eq!(request(service, 0, [service_request_encoding::WRITE, pid_fd as u64, 0, 2], b"42").0, 2);
            assert_eq!(request(service, 0, [service_request_encoding::CLOSE, pid_fd as u64, 0, 0], &[]).0, 0);
            assert_eq!(request(service, 0, [service_request_encoding::UNLINK, 0, 0, 0], pid_path.as_bytes()).0, 0);
        }
        let path = format!("{root}/daemon.sock");
        address.extend_from_slice(path.as_bytes());
        address.push(0);
        let server = request(service, 0, [service_request_encoding::SOCKET, 1, 1, 0], &[]).0;
        assert!(server >= 0, "unix server socket: {server}");
        let server = server as u64;
        assert_eq!(request(service, 0, [service_request_encoding::BIND, server, 0, address.len() as u64], &address).0, 0);
        assert_eq!(request(service, 0, [service_request_encoding::LISTEN, server, 1, 0], &[]).0, 0);
        let access = [service_request_encoding::FACCESSAT2, (-100i64) as u64, 0, 0];
        assert_eq!(request(service, 0, access, path.as_bytes()), (0, vec![]));
        let client = request(service, 2, [service_request_encoding::SOCKET, 1, 1, 0], &[]).0 as u64;
        assert_eq!(request(service, 2, [service_request_encoding::CONNECT, client, 0, address.len() as u64], &address).0, 0);
        let accepted = request(service, 0, [service_request_encoding::ACCEPT, server, 0, 0], &[]).0 as u64;
        assert_eq!(request(service, 2, [service_request_encoding::WRITE, client, 0, 3], b"sql").0, 3);
        assert_eq!(request(service, 0, [service_request_encoding::READ, accepted, 0, 3], &[]), (3, b"sql".to_vec()));
        for (endpoint_index, fd) in [(0, server), (0, accepted), (2, client)] {
            assert_eq!(request(service, endpoint_index, [service_request_encoding::CLOSE, fd, 0, 0], &[]).0, 0);
        }
        assert_eq!(request(service, 0, [service_request_encoding::UNLINK, 0, 0, 0], path.as_bytes()).0, 0);
        assert_eq!(request(service, 0, access, path.as_bytes()), (-2, vec![]));
    }
}

fn fork_group_requests(service: &mut sockets::SocketService<'_>) {
    if shared_memory_mappings::guest_memory_layout::LAUNCH.auxiliary.has_fork_group() {
        for (call, errno) in [
            ([service_request_encoding::DUP2, 3, 3, service_request_encoding::DUP_DISTINCT], -22),
            ([service_request_encoding::DUP2, 3, 2, service_request_encoding::DUP_DISTINCT | 1], -22),
            ([service_request_encoding::EPOLL_CREATE1, 0, 0, 1], -22),
            ([service_request_encoding::ACCEPT, 0, 0, 1], -22),
            ([service_request_encoding::EPOLL_CTL, 0, 4, 0], -22),
            ([service_request_encoding::SETSOCKOPT, 0, 1, 2], -92),
            ([service_request_encoding::FACCESSAT2, 0, 0, 8], -22),
            ([service_request_encoding::FACCESSAT2, 0, 1, 0], -38),
        ] {
            assert_eq!(request(service, 0, call, &[]).0, errno);
        }
        assert_eq!(request(service, 0, [service_request_encoding::FALLOCATE, 0, 0, 10], &1u32.to_le_bytes()).0, -95);
        console_duplicates_belong_to_each_process(service);
        pipe_can_replace_closed_stderr(service);
        local_listener_round_trip(service);
        subprocess_exit_wakes_pipe_poll(service, 0);
        subprocess_exit_wakes_pipe_poll(service, BASE_THREAD_CAPACITY - 1);
    }
}

fn image_descriptor_scope(service: &mut sockets::SocketService<'_>) {
    if LAUNCH.auxiliary.has_stream_writer() {
        shared_memory_mappings::SOCKET_CALL[BASE_THREAD_CAPACITY - 1].file_table.store((BASE_THREAD_CAPACITY - 1) as u16, Relaxed);
    }
    let dir = request(service, 0, [service_request_encoding::OPENAT, (-100i64) as u64, 0, 0x90000], b"/proc").0;
    assert_eq!(dir as u64, open_files::FILE_FD);
    assert_eq!(request(service, 0, [service_request_encoding::FCNTL, dir as u64, 3, 0], &[]).0, 0x18000);
    assert_eq!(request(service, 0, [service_request_encoding::CLOSE, dir as u64, 0, 0], &[]).0, 0);
    let fd = request(service, 0, [service_request_encoding::OPENAT, (-100i64) as u64, 0, 0], b"/proc/self/stat").0;
    assert_eq!(fd as u64, open_files::FILE_FD);
    // A separately provisioned caller cannot close the primary process's descriptor.
    assert_eq!(request(service, 2, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, -9);
    // DescriptorEntry one belongs to another thread of the same Linux VM.
    assert_eq!(request(service, 1, [service_request_encoding::READ, fd as u64, 0, 1], &[]), (1, b"1".to_vec()));
    if LAUNCH.auxiliary.has_stream_writer() {
        // Bash owns the last endpoint and its own descriptor table.
        let stream_writer = BASE_THREAD_CAPACITY - 1;
        assert_eq!(request(service, stream_writer, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, -9);
        assert_eq!(request(service, stream_writer, [service_request_encoding::OPENAT, (-100i64) as u64, 0, 0], b"/proc/self/stat").0, -9);
        assert_eq!(request(service, stream_writer, [service_request_encoding::READ, fd as u64, 0, 1], &[]).0, -9);
    }
    assert_eq!(request(service, 0, [service_request_encoding::READ, fd as u64, 0, 1], &[]), (1, b" ".to_vec()));
    assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, 0);
    #[allow(dead_code)]
    mod package { include!(env!("WORKLOAD_FILES")); }
    if let Some(&(path, data)) = package::FILES.first() {
        let fd = request(service, 0, [service_request_encoding::OPENAT, (-100i64) as u64, 0, 0], path.as_bytes()).0;
        assert_eq!(fd as u64, shared_memory_mappings::guest_memory_layout::PACKAGE_FD);
        assert_eq!(request(service, 0, [service_request_encoding::FCNTL, fd as u64, 4, 0], &[]).0, 0);
        let stat = [service_request_encoding::NEWFSTATAT, fd as u64, 0, 0x1000];
        let (ret, record) = request(service, 1, stat, &[]);
        assert_eq!((ret, record.len()), (0, service_request_encoding::STAT_BYTES));
        assert_eq!(service_request_encoding::word(&record, 6), Some(data.len() as u64));
        assert_eq!(request(service, 1, stat, b"x").0, -22);
        if shared_memory_mappings::guest_memory_layout::LAUNCH.container {
            let saved = request(service, 0, [service_request_encoding::FCNTL, 0, 0, 10], &[]).0;
            assert!(saved >= 10);
            assert_eq!(request(service, 0, [service_request_encoding::DUP2, fd as u64, 0, 0], &[]).0, 0);
            let stdin_stat = [service_request_encoding::NEWFSTATAT, 0, 0, 0x1000];
            assert_eq!(request(service, 0, stdin_stat, &[]), (0, record));
            assert_eq!(request(service, 0, [service_request_encoding::DUP2, saved as u64, 0, 0], &[]).0, 0);
            assert_eq!(request(service, 0, [service_request_encoding::CLOSE, saved as u64, 0, 0], &[]).0, 0);
        }
        assert_eq!(request(service, 0, [service_request_encoding::CLOSE, fd as u64, 0, 0], &[]).0, 0);
        assert_eq!(request(service, 1, stat, &[]).0, -9);
    }
}

fn fuzz_traffic<'a>(
    service: &mut sockets::SocketService<'a>,
    buffers: &'a sockets::SocketBuffers,
    random: &mut PacketGenerator,
    rounds: usize,
) {
    let mut output = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut input = [0; shared_memory_mappings::guest_memory_layout::FRAME_CAPACITY];
    let mut packet = [0; service_request_encoding::HEADER + service_request_encoding::LIMIT];
    let mut reply = [0; 8 + service_request_encoding::LIMIT];
    let mac = [2, 1, 2, 3, 4, 5];
    seed_stream(service, &mac);
    let mut replies = 0;
    for round in 0..rounds {
        // All four callers may legitimately block indefinitely. Start a fresh
        // stateful trace periodically so the rest of the corpus still executes.
        if round != 0 && round % 1024 == 0 {
            for endpoint_index in 0..BASE_THREAD_CAPACITY {
                let service = shared_memory_mappings::SharedMappings::socket_endpoint(endpoint_index);
                let client = RpcEndpoint {
                    outbound: RpcDirection::SocketCall,
                    own: service.peer,
                    peer: service.own,
                };
                service.receive(&mut packet);
                client.receive(&mut reply);
                client.socket_control().monotonic_ms.store(0, Relaxed);
            }
            *service = sockets::SocketService::new(buffers);
            seed_stream(service, &mac);
        }
        let endpoint_index = round % BASE_THREAD_CAPACITY;
        let endpoint = RpcEndpoint {
            outbound: RpcDirection::SocketCall,
            own: &shared_memory_mappings::SOCKET_CALL[endpoint_index],
            peer: &shared_memory_mappings::SOCKET_RETURN[endpoint_index],
        };
        endpoint.socket_control().monotonic_ms.store(round as u64, Relaxed);
        if let ReceiveResult::Message(n) = endpoint.receive(&mut reply) {
            assert!((8..=reply.len()).contains(&n));
            replies += 1;
        }
        let n = random_request(random, round, &mut packet);
        endpoint.send(&packet[..n]);
        let len = random_frame(random, round, &mut input, &mac);
        if let Some(n) = service.receive(&input[..len], &mac, &mut output) {
            assert!(n <= output.len());
        }
        for _ in 0..4 {
            if let Some(n) = service.poll(&mut output) {
                assert!(n <= output.len());
            }
        }
    }
    assert!(replies > rounds / 16, "only {replies} completed replies");
}

fn random_request(random: &mut PacketGenerator, round: usize, packet: &mut [u8]) -> usize {
    let calls = [
        service_request_encoding::SOCKET,
        service_request_encoding::BIND,
        service_request_encoding::LISTEN,
        service_request_encoding::ACCEPT,
        service_request_encoding::CONNECT,
        service_request_encoding::SELECT,
        service_request_encoding::POLL,
        service_request_encoding::EPOLL_CREATE1,
        service_request_encoding::EVENTFD2,
        service_request_encoding::PIPE2,
        service_request_encoding::EPOLL_CTL,
        service_request_encoding::EPOLL_PWAIT,
        service_request_encoding::READ,
        service_request_encoding::WRITE,
        service_request_encoding::SHUTDOWN,
        service_request_encoding::GETSOCKOPT,
        service_request_encoding::CLOSE,
        service_request_encoding::FCNTL,
        service_request_encoding::GETPEERNAME,
        service_request_encoding::GETSOCKNAME,
        service_request_encoding::DUP,
        service_request_encoding::SETSOCKOPT,
    ];
    let nr = if round % 19 == 0 {
        random.next()
    } else {
        calls[random.next() as usize % calls.len()]
    };
    // Keep real stream handles common, alongside event descriptors,
    // arbitrary select bitsets and out-of-range descriptor numbers.
    let fd = if round % 3 == 0 {
        random.field()
    } else {
        random.next() % 10
    };
    let mut args = [nr, fd, random.field(), random.field()];
    let mut n = random.next() as usize % (service_request_encoding::LIMIT + 1);
    for byte in &mut packet[service_request_encoding::HEADER..service_request_encoding::HEADER + n] {
        *byte = random.next() as u8;
    }
    match round % 64 {
        0 => {
            args = [service_request_encoding::SOCKET, 2, 0x801, 6];
            n = 0;
        }
        1 => {
            args = [service_request_encoding::BIND, 3, 0, 16];
            n = 16;
            packet[service_request_encoding::HEADER..service_request_encoding::HEADER + 16].fill(0);
            let [high, low] = sockets::LISTEN_PORT.to_be_bytes();
            packet[service_request_encoding::HEADER..service_request_encoding::HEADER + 4].copy_from_slice(&[2, 0, high, low]);
        }
        2 => {
            args = [service_request_encoding::LISTEN, 3, 1, 0];
            n = 0;
        }
        3 => {
            args = [service_request_encoding::ACCEPT, 3, 0x800, 0];
            n = 0;
        }
        _ => (),
    }
    for (field, value) in packet.chunks_exact_mut(8).zip(args) {
        field.copy_from_slice(&value.to_le_bytes());
    }
    service_request_encoding::HEADER + n
}

fn random_frame(random: &mut PacketGenerator, round: usize, input: &mut [u8], mac: &[u8; 6]) -> usize {
    let len = random.next() as usize % (input.len() + 1);
    for byte in &mut input[..len] {
        *byte = random.next() as u8;
    }
    if len >= 54 && round % 2 == 0 {
        input[..6].copy_from_slice(mac);
        input[12..15].copy_from_slice(&[8, 0, 0x45]);
        input[16..18].copy_from_slice(&((len - 14) as u16).to_be_bytes());
        input[20..22].fill(0);
        input[23] = 6;
        input[30..34].copy_from_slice(&ethernet_ipv4_udp::ADDRESS);
        input[36..38].copy_from_slice(&sockets::LISTEN_PORT.to_be_bytes());
        input[46] = 0x50;
        if round % 4 == 0 {
            input[47] = 2;
        }
        checksums(&mut input[..len]);
    }
    len
}

fn local_stream_unread_count(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{CLOSE, FIONREAD, IOCTL, READ, SOCKETPAIR, WRITE};
    let (rc, pair) = request(service, 0, [SOCKETPAIR, 1, 1, 0], &[]);
    assert_eq!(rc, 0);
    let tx = u64::from(u32::from_le_bytes(pair[..4].try_into().unwrap()));
    let rx = u64::from(u32::from_le_bytes(pair[4..].try_into().unwrap()));
    let count = [IOCTL, rx, FIONREAD, 0];
    assert_eq!(request(service, 0, count, &[]), (0, 0i32.to_ne_bytes().to_vec()));
    assert_eq!(request(service, 0, [WRITE, tx, 0, 3], b"abc").0, 3);
    assert_eq!(request(service, 0, count, &[]), (0, 3i32.to_ne_bytes().to_vec()));
    assert_eq!(request(service, 0, [READ, rx, 0, 1], &[]).1, b"a");
    assert_eq!(request(service, 0, [CLOSE, tx, 0, 0], &[]).0, 0);
    assert_eq!(request(service, 0, count, &[]), (0, 2i32.to_ne_bytes().to_vec()));
    assert_eq!(request(service, 0, [READ, rx, 0, 2], &[]).1, b"bc");
    assert_eq!(request(service, 0, count, &[]), (0, 0i32.to_ne_bytes().to_vec()));
    assert_eq!(request(service, 0, [CLOSE, rx, 0, 0], &[]).0, 0);
}

fn spawn_can_redirect_a_stream_socket_to_standard_output() {
    let buffers = sockets::SocketBuffers::new();
    let mut service = sockets::SocketService::new(&buffers);
    let (rc, pair) = request(&mut service, 0, [service_request_encoding::SOCKETPAIR, 1, 1, 0], &[]);
    assert_eq!(rc, 0);
    let source = u32::from_le_bytes(pair[..4].try_into().unwrap()) as u64;
    let peer = u32::from_le_bytes(pair[4..].try_into().unwrap()) as u64;
    if event_loop_descriptors::PRIVATE_INET {
        // A launcher can inherit a listener in the slot needed for its control socket.
        let listener = request(&mut service, 0, [service_request_encoding::SOCKET, 2, 1, 0], &[]).0 as u64;
        assert_eq!(listener, 3);
        let mut addr = [0; 16];
        addr[0] = 2;
        addr[4..8].copy_from_slice(&ethernet_ipv4_udp::LOOPBACK);
        assert_eq!(request(&mut service, 0, [service_request_encoding::BIND, listener, 0, 16], &addr).0, 0);
        assert_eq!(request(&mut service, 0, [service_request_encoding::LISTEN, listener, 1, 0], &[]).0, 0);
        assert_eq!(request(&mut service, 0, [service_request_encoding::DUP2, source, listener, 0], &[]).0, 3);
        assert_eq!(request(&mut service, 0, [service_request_encoding::WRITE, listener, 0, 1], b"x").0, 1);
        assert_eq!(request(&mut service, 0, [service_request_encoding::READ, peer, 0, 1], &[]).1, b"x");
        assert_eq!(request(&mut service, 0, [service_request_encoding::CLOSE, listener, 0, 0], &[]).0, 0);
        let socket = request(&mut service, 0, [service_request_encoding::SOCKET, 2, 1, 0], &[]).0 as u64;
        assert_eq!(socket, 3);
        let writable = [service_request_encoding::SELECT, 0, 1 << socket, 0];
        assert_eq!(request(&mut service, 0, writable, &[]).0, 0);
        assert_eq!(request(&mut service, 0, [service_request_encoding::CLOSE, socket, 0, 0], &[]).0, 0);
        assert_eq!(request(&mut service, 0, writable, &[]).0, -9);
    }
    assert_eq!(request(&mut service, 0, [service_request_encoding::DUP2, source, 1, 0], &[]).0, 1);
    assert_eq!(request(&mut service, 0, [service_request_encoding::CLOSE, source, 0, 0], &[]).0, 0);
    assert_eq!(request(&mut service, 0, [service_request_encoding::WRITE, 1, 0, 2], b"ok").0, 2);
    assert_eq!(request(&mut service, 0, [service_request_encoding::READ, peer, 0, 2], &[]).1, b"ok");
    assert_eq!(request(&mut service, 0, [service_request_encoding::CLOSE, 1, 0, 0], &[]).0, 0);
    assert_eq!(request(&mut service, 0, [service_request_encoding::FCNTL, 1, 1, 0], &[]).0, -9);
    assert_eq!(request(&mut service, 0, [service_request_encoding::READ, peer, 0, 1], &[]).0, 0);
}

fn temporary_link_lifecycle(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let mut call = |args, path: &[u8]| request(service, 0, args, path);
    let link = b"/tmp/link";
    let relative = b"target\0link\0";
    assert_eq!(call([SYMLINK, 99999, 0, 0], relative).0, -9);
    let dir = call([OPENAT, cwd, 0, 0x10000], b"/tmp").0;
    assert!(dir >= 0);
    assert_eq!(call([SYMLINK, dir as u64, 0, 0], relative).0, 0);
    assert_eq!(call([CLOSE, dir as u64, 0, 0], b"").0, 0);
    assert_eq!(call([READLINK, 0, 0, 6], link), (6, b"target".to_vec()));
    assert_eq!(call([UNLINKAT, cwd, 0, 0], link).0, 0);
    let pair = b"target\0/tmp/link\0";
    assert_eq!(call([SYMLINK, 0, 0, 0], pair).0, 0);
    assert_eq!(call([SYMLINK, 0, 0, 0], pair).0, -17);
    assert_eq!(call([READLINK, 0, 0, 3], link), (3, b"tar".to_vec()));
    let (rc, stat) = call([NEWFSTATAT, cwd, 0, 0x100], link);
    assert_eq!(rc, 0);
    assert_eq!(u32::from_ne_bytes(stat[24..28].try_into().unwrap()), 0o120777);
    assert_eq!(call([NEWFSTATAT, cwd, 0, 0], link).0, -2);
    assert_eq!(call([OPENAT, cwd, 0, 0x20000], link).0, -40);
    assert_eq!(call([CHMOD, cwd, 0o640, 0x100], link).0, -95);
    assert_eq!(call([CHMOD, cwd, 0o640, 0], link).0, -2);
    let fd = call([OPENAT, cwd, 0o600, 0x42], b"/tmp/target").0;
    assert!(fd >= 0);
    assert_eq!(call([CLOSE, fd as u64, 0, 0], b"").0, 0);
    assert_eq!(call([NEWFSTATAT, cwd, 0, 0], link).0, 0);
    let alias = b"/tmp/alias";
    assert_eq!(call([SYMLINK, 0, 0, 0], b"link\0/tmp/alias\0").0, 0);
    assert_eq!(call([NEWFSTATAT, cwd, 0, 0], alias).0, 0);
    assert_eq!(call([UNLINKAT, cwd, 0, 0], alias).0, 0);
    assert_eq!(call([UNLINKAT, cwd, 0, 0], link).0, 0);
    assert_eq!(call([READLINK, 0, 0, 64], link).0, -2);
    assert_eq!(call([NEWFSTATAT, cwd, 0, 0], b"/tmp/target").0, 0);
    assert_eq!(call([UNLINKAT, cwd, 0, 0], b"/tmp/target").0, 0);
    assert_eq!(call([SYMLINK, 0, 0, 0], b"/outside\0/tmp/link\0").0, 0);
    assert_eq!(call([READLINK, 0, 0, 256], link), (8, b"/outside".to_vec()));
    assert_eq!(call([OPENAT, cwd, 0, 0], link).0, -2);
    assert_eq!(call([UNLINKAT, cwd, 0, 0], link).0, 0);
    assert_eq!(call([SYMLINK, 0, 0, 0], b"link\0/tmp/link\0").0, 0);
    assert_eq!(call([OPENAT, cwd, 0, 0], link).0, -40);
    assert_eq!(call([UNLINKAT, cwd, 0, 0], link).0, 0);
}

fn remote_stream(grant: usize, stream_id: usize) -> shared_memory_mappings::guest_memory_layout::local_stream::LocalStream<'static> {
    let [local, remote] = &shared_memory_mappings::STREAMS[grant];
    use shared_memory_mappings::guest_memory_layout::local_stream::{StreamId, LocalStream};
    LocalStream::on(remote, local, StreamId::all()[stream_id])
}

fn epoll_registration_wakes_parked_waiter(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::*;
    let ep = u64::try_from(request(service, 0, [EPOLL_CREATE1, 0, 0, 0], &[]).0).unwrap();
    let fd = u64::try_from(request(service, 0, [EVENTFD2, 1, 0, 0], &[]).0).unwrap();
    let waiter = RpcEndpoint {
        outbound: RpcDirection::SocketCall,
        own: &shared_memory_mappings::SOCKET_CALL[0],
        peer: &shared_memory_mappings::SOCKET_RETURN[0],
    };
    let mut frame = [0; guest_memory_layout::FRAME_CAPACITY];
    let mut reply = [0; 8 + EPOLL_EVENT_BYTES];
    // Neither adding nor modifying a watch requires a new write to the counter.
    for op in [1u64, 3] {
        let wait = [EPOLL_PWAIT, ep, 1, u64::MAX].map(u64::to_le_bytes).concat();
        assert!(waiter.send(&wait));
        poll_rpc_endpoints(service, &mut frame);
        assert_eq!(waiter.receive(&mut reply), ReceiveResult::Empty);
        let mut event = [0; EPOLL_EVENT_BYTES];
        event[..4].copy_from_slice(&((1u32 << 31) | 1).to_le_bytes());
        event[4..].copy_from_slice(&op.to_le_bytes());
        assert_eq!(request(service, 1, [EPOLL_CTL, ep, op, fd], &event).0, 0);
        poll_rpc_endpoints(service, &mut frame);
        assert_eq!(waiter.receive(&mut reply), ReceiveResult::Message(reply.len()));
        assert_eq!(reply[..8], 1u64.to_le_bytes());
        assert_eq!(reply[8..12], 1u32.to_le_bytes());
        assert_eq!(reply[12..], op.to_le_bytes());
    }
    for target in [ep, fd] {
        assert_eq!(request(service, 0, [CLOSE, target, 0, 0], &[]).0, 0);
    }
}


fn mount_attributes(service: &mut sockets::SocketService<'_>) {
    use service_request_encoding::{NEWFSTATAT, STAT_EXTENDED, STATX_BYTES};
    let args = [NEWFSTATAT, (-100i64) as u64, STAT_EXTENDED, 0];
    let mut check = |path: &[u8], root: bool| {
        let (ret, stat) = request(service, 0, [args[0], args[1], 0, 0], path);
        assert_eq!(ret, 0);
        let (ret, record) = request(service, 0, args, path);
        assert_eq!((ret, record.len()), (0, STATX_BYTES));
        let field = |i| u64::from_le_bytes(record[i..i+8].try_into().unwrap());
        assert_eq!(record[28..30], stat[24..26]); // mode
        assert_eq!(record[32..40], stat[8..16]); // inode
        assert_eq!(record[40..48], stat[48..56]); // size
        assert_eq!(field(56) & 0x2000, 0x2000);
        assert_eq!(field(8) & 0x2000 != 0, root);
    };
    check(b"/", true);
    check(b"/tmp", true);
    check(b"/tmp/..", true);
    check(b"/dev/null", false);
    if let Some(path) = LAUNCH.container_tmpfs_path.filter(|s| !s.is_empty()) {
        check(path.as_bytes(), true);
    }
}

fn shared_memory_descriptors(service: &mut sockets::SocketService) {
    use service_request_encoding::*;
    let cwd = (-100i64) as u64;
    let mut call = |args, path: &[u8]| request(service, 0, args, path).0;
    let dir = u64::try_from(call([OPENAT, cwd, 0, 0x10000], b"/dev/shm")).unwrap();
    let file = u64::try_from(call([OPENAT, dir, 0o600, 0xc2], b"buf")).unwrap();
    assert_eq!(call([UNLINKAT, dir, 0, 0], b"buf"), 0);
    assert_eq!(call([CLOSE, dir, 0, 0], b""), 0);
    let anon = u64::try_from(call([MEMFD_CREATE, cwd, 1, 0], b"buf")).unwrap();
    for fd in [file, anon] {
        assert_eq!(call([FTRUNCATE, fd, 4096, 0], b""), 0);
        assert_eq!(call([CLOSE, fd, 0, 0], b""), 0);
    }
}
