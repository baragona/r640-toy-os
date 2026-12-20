#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// IPv4 routing: picks the next hop (direct or gateway) from the build-time address and prefix, and builds and parses ARP requests.
use crate::ethernet_ipv4_udp::local_ipv4;

// The R640 deployment supplies its IPv4 gateway and prefix at image build time.
pub(crate) fn next_hop(dest: [u8; 4], gateway: [u8; 4], prefix: u32) -> [u8; 4] {
    let mask = u32::MAX.checked_shl(32 - prefix).unwrap_or(0);
    if (u32::from_be_bytes(local_ipv4()) ^ u32::from_be_bytes(dest)) & mask == 0 {
        dest
    } else {
        gateway
    }
}
pub(crate) fn who_has(out: &mut [u8], mac: [u8; 6], target: [u8; 4]) -> Option<usize> {
    let p = out.get_mut(..42)?;
    p.fill(0);
    p[..6].fill(0xff);
    p[6..12].copy_from_slice(&mac);
    p[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    p[22..28].copy_from_slice(&mac);
    p[28..32].copy_from_slice(&local_ipv4());
    p[38..42].copy_from_slice(&target);
    Some(p.len())
}
pub(crate) fn resolved(p: &[u8], mac: [u8; 6], target: [u8; 4]) -> Option<[u8; 6]> {
    if p.len() < 42
        || p[..6] != mac
        || p[12..22] != [8, 6, 0, 1, 8, 0, 6, 4, 0, 2]
        || p[6..12] != p[22..28]
        || p[28..32] != target
        || p[32..38] != mac
        || p[38..42] != local_ipv4()
    {
        return None;
    }
    p[22..28].try_into().ok()
}
