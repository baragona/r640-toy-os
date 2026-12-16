#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Network and file service: the service VM's main loop. It routes frames between the NIC driver, its TCP and socket
// stacks, the demo guests and the Linux workload. Today it is trusted and shared by all containers.
use crate::shared_memory_mappings::{
    guest_memory_layout::{FRAME_CAPACITY, MAC_BYTES, PREFIX_BYTES, PREFIX_START, REQUEST_BYTES, TOKEN_BYTES},
    Link,
};

// Fixed Ethernet, IPv4 and UDP headers, as validated by ethernet_ipv4_udp::reply.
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
    use crate::shared_memory_mappings::guest_memory_layout;

    // Each request doubles as the output buffer. Its full length selects
    // the wire format, while the prefix identifies the report.
    const REPORTS: &[(&[u8], usize, usize)] = &[
        (b"linux-status-v01", b"linux-status-v01".len(), 0),
        (b"linux-detail-v02", b"linux-detail-v02".len(), 16),
        (b"linux-fault-v01", 64, 32),
        (b"linux-threads-v1", 64, 96),
        (b"vm-cores-v2", 32, 160),
        (b"vm-quies", 8, 192),
        (b"linux-mappings", 128, 200),
        (b"linux-allocation", 32, 328),
        (b"run-time", 8, guest_memory_layout::REPORT_RUNTIME),
        (b"vm-count", 8, guest_memory_layout::REPORT_VCPUS),
        (b"jit-counts-v1", 32, guest_memory_layout::REPORT_JIT),
        (b"scheduler-v1", 32, guest_memory_layout::REPORT_SCHEDULER),
        (b"process-calls", 256, guest_memory_layout::REPORT_PROCESS),
        (b"unsupported-calls", 128, guest_memory_layout::REPORT_UNSUPPORTED),
        (b"worker-slots", guest_memory_layout::WORKER_VMS * guest_memory_layout::WORKER_REPORT_SIZE, guest_memory_layout::REPORT_WORKERS),
        (b"process-exits", 128, guest_memory_layout::REPORT_EXITS),
        (b"core-calls", guest_memory_layout::CORE_CALL_BYTES, guest_memory_layout::REPORT_CORE_CALLS),
    ];
    let indexed = [
        (b"worker-calls", guest_memory_layout::WORKER_CALL_BYTES, guest_memory_layout::REPORT_WORKER_CALLS),
        (b"worker-alloc", guest_memory_layout::ALLOCATION_FAILURE_BYTES, guest_memory_layout::REPORT_ALLOCATION_FAILURES),
    ];
    let start = REPORTS.iter().find_map(|&(name, len, start)| {
        (payload.len() == len && payload.starts_with(name)).then_some(start)
    }).or_else(|| indexed.iter().find_map(|&(name, len, start)| {
        let worker = usize::from(*payload.get(name.len())?);
        (payload.len() == len && payload.starts_with(name) && worker < guest_memory_layout::WORKER_VMS)
            .then(|| start + worker * len)
    }));
    let Some(bytes) = start.and_then(|s| crate::shared_memory_mappings::LINUX_REPORT.get(s..s + payload.len())) else { return false; };
    for (dst, byte) in payload.iter_mut().zip(bytes) {
        *dst = byte.load(core::sync::atomic::Ordering::Relaxed);
    }
    true
}

// Private pairs carry raw Ethernet frames. Backpressure on the peer's page
// retains the frame until acknowledged, without needing a host-side queue.
fn run_private(sockets: &mut crate::sockets::Sockets<'_>) -> ! {
    let ip = crate::ethernet_ipv4_udp::ADDRESS;
    let mac = [2, 0, ip[0], ip[1], ip[2], ip[3]];
    sockets.set_interface_mac(mac);
    let mut port = Link::first();
    let mut out = [0; FRAME_CAPACITY];
    let mut pending = 0;
    loop {
        if let Some(frame) = port.poll_ethernet_peer(&out, &mut pending) {
            pending = sockets.receive(frame, &mac, &mut out).unwrap_or_else(|| {
                if frame.get(12..14) != Some(&[8, 6]) { return 0; }
                out[..frame.len()].copy_from_slice(frame);
                crate::ethernet_ipv4_udp::reply(&mut out[..frame.len()], &mac, &mut false).unwrap_or(0)
            });
        }
        if pending == 0 { pending = sockets.poll(&mut out).unwrap_or(0); }
        core::hint::spin_loop();
    }
}

pub fn run() -> ! {
    use crate::sockets::SocketBuffers;
    if crate::shared_memory_mappings::guest_memory_layout::STACK_SOCKET_BUFFERS {
        serve(&SocketBuffers::new())
    } else {
        static BUFFERS: SocketBuffers = SocketBuffers::new();
        serve(&BUFFERS)
    }
}

fn serve(buffers: &crate::sockets::SocketBuffers) -> ! {
    let mut tcp = crate::tcp::Server::new(80);
    let mut sockets = crate::sockets::Sockets::new(buffers);
    if crate::ethernet_ipv4_udp::STREAM_PEER.is_some() {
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
                if let Some(n) = crate::ethernet_ipv4_udp::reply(&mut frame[..data.len()], mac, &mut udp) {
                    if udp && n >= UDP_DATA + PREFIX_BYTES {
                        #[cfg(linux_diagnostic)]
                        if report(&mut frame[UDP_DATA..n]) || sockets.console(&mut frame[UDP_DATA..n]) {
                            driver.send(&frame[..n]);
                            continue;
                        }
                        #[cfg(app_fault_test)]
                        if &frame[UDP_DATA..n] == b"stat" {
                            frame[UDP_DATA..n].copy_from_slice(
                                if crate::shared_memory_mappings::confirmed_ept_fault() {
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
