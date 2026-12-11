#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
use crate::link::{
    channel::{FRAME_CAPACITY, MAC_BYTES, PREFIX_BYTES, PREFIX_START, REQUEST_BYTES, TOKEN_BYTES},
    Link,
};

// Fixed Ethernet, IPv4 and UDP headers, as validated by net::reply.
// This grant covers the workload socket service. The kernel's diagnostic
// endpoint and the independent demo web service have their own paths.
const WORKLOAD_LAN: bool = match option_env!("WORKLOAD_NETWORK") {
    Some(mode) => match mode.as_bytes() {
        b"loopback" | b"private" => false,
        b"lan" => true,
        _ => panic!("unknown workload network grant"),
    },
    None => true,
};

const UDP_DATA: usize = 14 + 20 + 8;

#[cfg(linux_diagnostic)]
fn report(payload: &mut [u8]) -> bool {
    use crate::link::channel::{REPORT_JIT, REPORT_RUNTIME, REPORT_SCHEDULER, REPORT_VCPUS};
    let start = match &*payload {
        b"linux-status-v01" => 0,
        p if p.len() == crate::link::channel::CORE_CALL_BYTES && p.starts_with(b"core-calls") => crate::link::channel::REPORT_CORE_CALLS,
        b"linux-detail-v02" => 16,
        b"vm-quies" => 192,
        b"run-time" => REPORT_RUNTIME,
        b"vm-count" => REPORT_VCPUS,
        p if p.len() == 64 && p.starts_with(b"linux-fault-v01") => 32,
        p if p.len() == 64 && p.starts_with(b"linux-threads-v1") => 96,
        p if p.len() == 128 && p.starts_with(b"linux-mappings") => 200,
        p if p.len() == 128 && p.starts_with(b"unsupported-calls") => crate::link::channel::REPORT_UNSUPPORTED,
        p if p.starts_with(b"worker-slots") && p.len() == crate::link::channel::WORKER_VMS * crate::link::channel::WORKER_REPORT_SIZE => crate::link::channel::REPORT_WORKERS,
        p if p.len() == crate::link::channel::WORKER_CALL_BYTES && p.starts_with(b"worker-calls") && usize::from(p[12]) < crate::link::channel::WORKER_VMS =>
            crate::link::channel::REPORT_WORKER_CALLS + usize::from(p[12]) * crate::link::channel::WORKER_CALL_BYTES,
        p if p.len() == crate::link::channel::ALLOCATION_FAILURE_BYTES && p.starts_with(b"worker-alloc") && usize::from(p[12]) < crate::link::channel::WORKER_VMS =>
            crate::link::channel::REPORT_ALLOCATION_FAILURES + usize::from(p[12]) * crate::link::channel::ALLOCATION_FAILURE_BYTES,
        p if p.len() == 128 && p.starts_with(b"process-exits") => crate::link::channel::REPORT_EXITS,
        p if p.len() == 256 && p.starts_with(b"process-calls") => crate::link::channel::REPORT_PROCESS,
        p if p.len() == 32 && p.starts_with(b"jit-counts-v1") => REPORT_JIT,
        p if p.len() == 32 && p.starts_with(b"scheduler-v1") => REPORT_SCHEDULER,
        p if p.len() == 32 && p.starts_with(b"vm-cores-v2") => 160,
        p if p.len() == 32 && p.starts_with(b"linux-allocation") => 328,
        _ => return false,
    };
    for (dst, byte) in payload.iter_mut().zip(&crate::link::LINUX_REPORT[start..]) {
        *dst = byte.load(core::sync::atomic::Ordering::Relaxed);
    }
    true
}

// Private pairs carry raw Ethernet frames. Backpressure on the peer's page
// retains the frame until acknowledged, without needing a host-side queue.
fn run_private(sockets: &mut crate::sockets::Sockets<'_>) -> ! {
    let ip = crate::net::ADDRESS;
    let mac = [2, 0, ip[0], ip[1], ip[2], ip[3]];
    sockets.set_interface_mac(mac);
    let mut port = Link::first();
    let mut out = [0; FRAME_CAPACITY];
    let mut incoming = [0; FRAME_CAPACITY];
    let mut received = 0;
    let mut pending = 0;
    loop {
        // Acknowledge input even while waiting for the other side to take our
        // output. Otherwise two simultaneous transmissions can stall both ends.
        if received == 0 {
            if let Some(frame) = port.receive_ethernet_peer() {
                received = frame.len();
                incoming[..received].copy_from_slice(frame);
            }
        }
        // A retired kernel will never acknowledge another Ethernet frame.
        // Discard output for that link so local sockets keep making progress.
        if pending != 0 && (port.ethernet_peer_closed() || port.send(&out[..pending])) { pending = 0; }
        if pending == 0 {
            if received != 0 {
                let frame = &incoming[..received];
                pending = sockets.receive(frame, &mac, &mut out).unwrap_or_else(|| {
                    if frame.get(12..14) != Some(&[8, 6]) { return 0; }
                    out[..received].copy_from_slice(frame);
                    crate::net::reply(&mut out[..received], &mac, &mut false).unwrap_or(0)
                });
                received = 0;
            }
            if pending == 0 { pending = sockets.poll(&mut out).unwrap_or(0); }
        }
        core::hint::spin_loop();
    }
}

pub fn run() -> ! {
    let mut tcp = crate::tcp::Server::new(80);
    static SOCKET_BUFFERS: crate::sockets::SocketBuffers = crate::sockets::SocketBuffers::new();
    let mut sockets = crate::sockets::Sockets::new(&SOCKET_BUFFERS);
    if crate::net::STREAM_PEER.is_some() {
        let mut frame = [0; FRAME_CAPACITY];
        loop { sockets.poll(&mut frame); core::hint::spin_loop(); }
    }
    if option_env!("WORKLOAD_NETWORK") == Some("private") { run_private(&mut sockets); }
    let mut web = Link::web();
    let mut driver = Link::first();
    let mut app = Link::second();
    let mut frame = [0; FRAME_CAPACITY];
    let mut pending = [0; FRAME_CAPACITY];
    let mut request = [0; REQUEST_BYTES];
    let mut pending_len = 0;
    let mut sequence = 0u64;
    loop {
        if let Some(message) = driver.receive() {
            if let Some((mac, data)) = message.split_first_chunk::<MAC_BYTES>() {
                if let Some(n) = tcp
                    .receive(data, mac, &mut frame)
                    .or_else(|| if WORKLOAD_LAN { sockets.receive(data, mac, &mut frame) } else { None })
                {
                    if n != 0 {
                        driver.send(&frame[..n]);
                    }
                    continue;
                }
                frame[..data.len()].copy_from_slice(data);
                let mut udp = false;
                if let Some(n) = crate::net::reply(&mut frame[..data.len()], mac, &mut udp) {
                    if udp && n >= UDP_DATA + PREFIX_BYTES {
                        #[cfg(linux_diagnostic)]
                        if report(&mut frame[UDP_DATA..n]) || sockets.console(&mut frame[UDP_DATA..n]) {
                            driver.send(&frame[..n]);
                            continue;
                        }
                        #[cfg(app_fault_test)]
                        if &frame[UDP_DATA..n] == b"stat" {
                            frame[UDP_DATA..n].copy_from_slice(
                                if crate::link::confirmed_ept_fault() {
                                    b"deny"
                                } else {
                                    b"none"
                                },
                            );
                            driver.send(&frame[..n]);
                            continue;
                        }
                        let next = sequence.wrapping_add(1);
                        request[..TOKEN_BYTES].copy_from_slice(&next.to_le_bytes());
                        request[TOKEN_BYTES..PREFIX_START]
                            .copy_from_slice(&((n - UDP_DATA) as u16).to_le_bytes());
                        request[PREFIX_START..]
                            .copy_from_slice(&frame[UDP_DATA..UDP_DATA + PREFIX_BYTES]);
                        if app.send(&request) {
                            sequence = next;
                            pending[..n].copy_from_slice(&frame[..n]);
                            pending_len = n;
                        }
                    } else if !udp {
                        driver.send(&frame[..n]);
                    }
                }
            }
        }
        if let Some(n) = sockets.poll(&mut frame) {
            if WORKLOAD_LAN { driver.send(&frame[..n]); }
        }
        if let Some(n) = tcp.poll(&mut web, &mut frame) {
            driver.send(&frame[..n]);
        }
        if let Some(reply) = app.receive() {
            if let Some((token, data)) = reply.split_first_chunk::<TOKEN_BYTES>() {
                if pending_len >= UDP_DATA + PREFIX_BYTES
                    && data.len() == PREFIX_BYTES
                    && *token == sequence.to_le_bytes()
                {
                    pending[UDP_DATA..UDP_DATA + PREFIX_BYTES].copy_from_slice(data);
                    driver.send(&pending[..pending_len]);
                    pending_len = 0;
                }
            }
        }
        core::hint::spin_loop();
    }
}
