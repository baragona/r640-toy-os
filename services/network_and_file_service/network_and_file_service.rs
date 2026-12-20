#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Network and file service: the service VM's main loop. It routes frames between the NIC driver, its TCP and socket
// stacks, the demo guests and the Linux workload. Each instance serves the clients in its endpoint grant.
use crate::shared_memory_mappings::guest_memory_layout::{NetworkGrant, LAUNCH};
use crate::shared_memory_mappings::{
    guest_memory_layout::{FRAME_CAPACITY, MAC_BYTES, PREFIX_BYTES, PREFIX_START, REQUEST_BYTES, TOKEN_BYTES},
    IdlePoll, SharedMappings,
};

// Fixed Ethernet, IPv4 and UDP headers, as validated by ethernet_ipv4_udp::reply.
// This grant covers the workload socket service. The service's diagnostic
// endpoint and the independent demo web service have their own paths.
const WORKLOAD_LAN: bool = matches!(LAUNCH.workload_network, NetworkGrant::Lan);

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
        (b"ept-fault", 24, guest_memory_layout::REPORT_EPT),
        (b"vm-count", 8, guest_memory_layout::REPORT_VCPUS),
        (b"jit-counts-v1", 32, guest_memory_layout::REPORT_JIT),
        (b"scheduler-v1", 32, guest_memory_layout::REPORT_SCHEDULER),
        (b"process-calls", 256, guest_memory_layout::REPORT_PROCESS),
        (b"unsupported-calls", 128, guest_memory_layout::REPORT_UNSUPPORTED),
        (b"worker-slots", guest_memory_layout::FORK_VM_COUNT * guest_memory_layout::FORK_VM_REPORT_SIZE, guest_memory_layout::REPORT_FORK_VMS),
        (b"process-exits", 128, guest_memory_layout::REPORT_EXITS),
        (b"core-calls", guest_memory_layout::CORE_CALL_BYTES, guest_memory_layout::REPORT_CORE_CALLS),
    ];
    let indexed = [
        (b"worker-calls", guest_memory_layout::FORK_VM_CALL_BYTES, guest_memory_layout::REPORT_FORK_VM_CALLS),
        (b"worker-alloc", guest_memory_layout::ALLOCATION_FAILURE_BYTES, guest_memory_layout::REPORT_ALLOCATION_FAILURES),
    ];
    let start = REPORTS.iter().find_map(|&(name, len, start)| {
        (payload.len() == len && payload.starts_with(name)).then_some(start)
    }).or_else(|| indexed.iter().find_map(|&(name, len, start)| {
        let fork_vm = usize::from(*payload.get(name.len())?);
        (payload.len() == len && payload.starts_with(name) && fork_vm < guest_memory_layout::FORK_VM_COUNT)
            .then(|| start + fork_vm * len)
    }));
    let Some(bytes) = start.and_then(|s| crate::shared_memory_mappings::LINUX_REPORT.get(s..s + payload.len())) else { return false; };
    for (dst, byte) in payload.iter_mut().zip(bytes) {
        *dst = byte.load(core::sync::atomic::Ordering::Relaxed);
    }
    true
}

// Private pairs carry raw Ethernet frames. Backpressure on the peer's page
// retains the frame until acknowledged, without needing a host-side queue.
fn run_private(sockets: &mut crate::sockets::SocketService<'_>) -> ! {
    let ip = crate::ethernet_ipv4_udp::local_ipv4();
    let mac = [2, 0, ip[0], ip[1], ip[2], ip[3]];
    sockets.set_interface_mac(mac);
    let mut port = SharedMappings::component_endpoint();
    let mut out = [0; FRAME_CAPACITY];
    let mut idle = IdlePoll::default();
    let mut pending = 0;
    loop {
        let before = pending;
        let mut received = false;
        if let Some(frame) = port.poll_ethernet_peer(&out, &mut pending) {
            received = true;
            pending = sockets.receive(frame, &mac, &mut out).unwrap_or_else(|| {
                if frame.get(12..14) != Some(&[8, 6]) { return 0; }
                out[..frame.len()].copy_from_slice(frame);
                crate::ethernet_ipv4_udp::reply(&mut out[..frame.len()], &mac, &mut false).unwrap_or(0)
            });
        }
        if pending == 0 { pending = sockets.poll(&mut out).unwrap_or(0); }
        idle.observe(sockets.take_progress() || received || pending != before);
    }
}

pub(crate) fn run() -> ! {
    use crate::sockets::SocketBuffers;
    if crate::shared_memory_mappings::guest_memory_layout::STACK_SOCKET_BUFFERS {
        serve(&SocketBuffers::new())
    } else {
        static BUFFERS: SocketBuffers = SocketBuffers::new();
        serve(&BUFFERS)
    }
}

fn serve(buffers: &crate::sockets::SocketBuffers) -> ! {
    let mut idle = IdlePoll::default();
    let mut sockets = crate::sockets::SocketService::new(buffers);
    if crate::ethernet_ipv4_udp::has_only_local_routes() {
        let mut frame = [0; FRAME_CAPACITY];
        loop {
            sockets.poll(&mut frame);
            idle.observe_until(sockets.take_progress(), || sockets.can_wait_for_request());
        }
    }
    if LAUNCH.workload_network == NetworkGrant::Private { run_private(&mut sockets); }
    // A granted workload listener takes precedence on its own port.
    let mut tcp = LAUNCH.request_handler_port
        .filter(|&port| !WORKLOAD_LAN || port != crate::sockets::LISTEN_PORT)
        .map(crate::tcp::TcpServer::request_handler);
    let mut request_handler = SharedMappings::request_handler();
    let mut driver = SharedMappings::component_endpoint();
    let mut app = SharedMappings::application_requests();
    let mut frame = [0; FRAME_CAPACITY];
    let mut pending = [0; FRAME_CAPACITY];
    let mut request = [0; REQUEST_BYTES];
    let mut pending_len = 0;
    let mut sequence = 0u64;
    loop {
        if let Some(message) = driver.receive() {
            idle.observe(true);
            if let Some((mac, data)) = message.split_first_chunk::<MAC_BYTES>() {
                if let Some(n) = tcp.as_mut()
                    .and_then(|server| server.receive(data, mac, &mut frame))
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
        if let Some(n) = tcp.as_mut().and_then(|server| server.poll(&mut request_handler, &mut frame)) {
            idle.observe(true);
            driver.send(&frame[..n]);
        }
        if let Some(reply) = app.receive() {
            idle.observe(true);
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
        idle.observe(sockets.take_progress());
    }
}
