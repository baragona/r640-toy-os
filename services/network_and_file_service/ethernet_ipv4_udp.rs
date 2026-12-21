#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Ethernet, ARP, IPv4 and UDP: the service's address configuration, checksums and replies to ARP, ICMP echo and UDP frames.

// All packet processing is safe Rust. The driver supplies a completed Ethernet frame.
use crate::shared_memory_mappings::guest_memory_layout::LAUNCH;
const fn ipv4(hex: &str) -> [u8; 4] {
    let bytes = hex.as_bytes();
    assert!(bytes.len() == 10 && bytes[0] == b'0' && bytes[1] == b'x');
    let mut value = 0u32;
    let mut i = 2;
    while i < 10 {
        value = (value << 4)
            | match bytes[i] {
                d @ b'0'..=b'9' => (d - b'0') as u32,
                d @ b'a'..=b'f' => (d - b'a' + 10) as u32,
                d @ b'A'..=b'F' => (d - b'A' + 10) as u32,
                _ => panic!("invalid TOY_IPV4"),
            };
        i += 1;
    }
    value.to_be_bytes()
}
pub(crate) const ADDRESS: [u8; 4] = ipv4(LAUNCH.toy_ipv4.expect("TOY_IPV4 required"));
// Each service VM has private data pages. The one-time mount runs before
// any packet or application request can be processed.
static LOCAL_IPV4: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(u32::from_be_bytes(ADDRESS));

pub(crate) fn set_local_ipv4(address: [u8; 4]) {
    LOCAL_IPV4.store(u32::from_be_bytes(address), core::sync::atomic::Ordering::Relaxed);
}

// Installed once from the private service's directory before creating TCP state.
static GRANTED_PORT: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(0);

#[cfg(not(test))]
pub(crate) fn set_listen_port(port: u16) {
    GRANTED_PORT.store(port, core::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn listen_port(default: u16) -> u16 {
    match GRANTED_PORT.load(core::sync::atomic::Ordering::Relaxed) {
        0 => default,
        port => port,
    }
}

pub(crate) fn local_ipv4() -> [u8; 4] {
    LOCAL_IPV4.load(core::sync::atomic::Ordering::Relaxed).to_be_bytes()
}

pub(crate) fn has_only_local_routes() -> bool {
    STREAM_PEER.is_some() || local_ipv4() == [0; 4]
}

pub(crate) const LOOPBACK: [u8; 4] = [127, 0, 0, 1];
// These are independent rights. The listening endpoint can still dial
// a different destination over another mapped stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StreamReachability {
    pub connect: Option<[u8; 4]>,
    pub listen: Option<[u8; 4]>,
}

impl StreamReachability {
    pub(crate) const fn outbound_only(self) -> bool {
        self.connect.is_some() && self.listen.is_none()
    }

    pub(crate) fn permits_bind(self, addr: &[u8]) -> bool {
        addr == [0; 4] || addr == self.listen.unwrap_or(local_ipv4())
    }
}

const fn grant_address(text: Option<&str>) -> Option<[u8; 4]> {
    match text {
        Some(ip) if !ip.is_empty() => Some(ipv4(ip)),
        _ => None,
    }
}

pub(crate) const STREAM_PEER: Option<[u8; 4]> = match LAUNCH.private_stream {
    Some(mode) if matches!(mode.as_bytes(), b"1") => grant_address(LAUNCH.stream_peer_ipv4),
    _ => None,
};
pub(crate) const REACHABILITY: StreamReachability = if STREAM_PEER.is_some() {
    StreamReachability {
        connect: grant_address(LAUNCH.stream_connect_ipv4),
        listen: grant_address(LAUNCH.stream_listen_ipv4),
    }
} else {
    StreamReachability { connect: None, listen: None }
};
pub(crate) const UPSTREAM_STREAM_PEER: Option<[u8; 4]> = match STREAM_PEER {
    Some(_) if !crate::shared_memory_mappings::guest_memory_layout::PAIR_COPY => grant_address(LAUNCH.upstream_ipv4),
    _ => None,
};
pub(crate) const GATEWAY: [u8; 4] = ipv4(LAUNCH.toy_gateway.expect("TOY_GATEWAY required"));
fn word(p: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([p[i], p[i + 1]])
}
fn put(p: &mut [u8], i: usize, v: u16) {
    p[i..i + 2].copy_from_slice(&v.to_be_bytes());
}
pub(crate) fn checksum(p: &[u8]) -> u16 {
    let mut sum = 0u32;
    for pair in p.chunks(2) {
        sum += u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]) as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
// ARP header for Ethernet / IPv4, six-byte MACs, four-byte IPs, operation REQUEST.
const ARP_REQUEST: [u8; 8] = [0, 1, 8, 0, 6, 4, 0, 1];
const IPV4_HEADER: usize = 20;
const ETH_HEADER: usize = 14;
const TOY_PORT: u16 = 6400;

fn arp(p: &mut [u8], mac: &[u8; 6]) -> Option<usize> {
    if p.len() < 28 || p[..8] != ARP_REQUEST || p[24..28] != local_ipv4() {
        return None;
    }
    // Copy the sender MAC and IP into the target fields before replacing them.
    p.copy_within(8..18, 18);
    put(p, 6, 2);
    p[8..14].copy_from_slice(mac);
    p[14..18].copy_from_slice(&local_ipv4());
    Some(28)
}
fn ip_reply(p: &mut [u8], udp: &mut bool) -> Option<usize> {
    // Require a plain 20-byte IPv4 header and a complete, unfragmented packet.
    if p.len() < 28
        || p[0] != 0x45
        || p[16..20] != local_ipv4()
        || word(p, 6) & 0x3fff != 0
        || checksum(&p[..20]) != 0
    {
        return None;
    }
    let len = word(p, 2) as usize;
    let proto = p[9];
    let payload = p.get_mut(IPV4_HEADER..len)?;
    if payload.len() < 8 {
        return None;
    }
    match proto {
        1 => {
            if word(payload, 0) != 0x0800 || checksum(payload) != 0 {
                return None;
            }
            put(payload, 0, 0);
            put(payload, 2, 0);
            let sum = checksum(payload);
            put(payload, 2, sum);
        }
        17 => {
            if word(payload, 2) != TOY_PORT || word(payload, 4) as usize != payload.len() {
                return None;
            }
            *udp = true;
            payload.copy_within(0..2, 2);
            put(payload, 0, TOY_PORT);
            put(payload, 6, 0);
        }
        _ => return None,
    }
    p.copy_within(12..16, 16);
    p[12..16].copy_from_slice(&local_ipv4());
    p[8] = 64;
    put(p, 10, 0);
    let sum = checksum(&p[..20]);
    put(p, 10, sum);
    Some(len)
}
pub(crate) fn reply(frame: &mut [u8], mac: &[u8; 6], udp: &mut bool) -> Option<usize> {
    if frame.len() < ETH_HEADER {
        return None;
    }
    let len = match word(frame, 12) {
        0x0806 => arp(&mut frame[ETH_HEADER..], mac)?,
        0x0800 => ip_reply(&mut frame[ETH_HEADER..], udp)?,
        _ => return None,
    };
    frame.copy_within(6..12, 0);
    frame[6..12].copy_from_slice(mac);
    Some(ETH_HEADER + len)
}
