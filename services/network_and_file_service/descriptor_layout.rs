// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Device-independent fd ranges and stream capacity for this service instance.
use crate::shared_memory_mappings::guest_memory_layout::{LAUNCH, PACKAGE_FD, PACKAGE_HANDLE_COUNT};
use crate::shared_memory_mappings::guest_memory_layout::local_stream::StreamId;
pub(crate) const FILE_FD: u64 = 16;
pub(crate) const BASE: u64 = PACKAGE_FD + PACKAGE_HANDLE_COUNT as u64;
// Two descriptors per pipe. Socket numbers follow the configured event range.
// The per-process handle budget is independent of the service-wide pool.
pub(crate) use crate::shared_memory_mappings::guest_memory_layout::EVENT_DESCRIPTORS as N;
pub(crate) const FD_LIMIT: u64 = BASE + N as u64;
// Reserve numbers for sockets that may become local listeners at bind.
// Their descriptions still come from the same bounded object pool.
use crate::ethernet_ipv4_udp::REACHABILITY;
pub(crate) const PRIVATE_INET: bool = REACHABILITY.listen.is_some()
    || LAUNCH.container && !REACHABILITY.outbound_only();
const OUTBOUND_STREAMS: usize = 2 * StreamId::COUNT;
pub(crate) const FIRST_STREAM: u64 = 4;
pub(crate) const LOW_STREAMS: usize = (FILE_FD - FIRST_STREAM - 2) as usize;
pub(crate) const PROVISIONAL_END: u64 = FD_LIMIT + if PRIVATE_INET {
    // A bind transfers the number to a local listener. Budget those numbers
    // independently of the streams used for connections between services.
    (if OUTBOUND_STREAMS > N { OUTBOUND_STREAMS } else { N }) as u64
} else if REACHABILITY.outbound_only() {
    // The client has one primary dial slot. An inherited Unix socket or
    // pipe may already occupy its preferred descriptor.
    1
} else { 0 };
// Reserve only this service's streams. The next number must be available
// for file aliases even when another service has more connections.
pub(crate) const SOCKET_END: u64 = PROVISIONAL_END + STREAM_COUNT.saturating_sub(LOW_STREAMS) as u64;

// A standalone pair shares the first stream. With two upstreams the
// primary listener uses its own loopback grant.
pub(crate) const SEPARATE_LISTENER: bool = REACHABILITY.listen.is_some()
    && crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER.is_some()
    && crate::shared_memory_mappings::guest_memory_layout::LOOPBACK_SERVICE;
// An upstream connection keeps its descriptor while a new socket can
// independently bind an ephemeral port inside the same service.
pub(crate) const INDEPENDENT_DIALS: bool = SEPARATE_LISTENER
    || PRIVATE_INET && (REACHABILITY.listen.is_none() || REACHABILITY.connect.is_some());
// A separate listener can accept a full grant while both outbound grants
// are busy. Other service instances only need their own connections.
pub(crate) const STREAM_COUNT: usize = if SEPARATE_LISTENER {
    OUTBOUND_STREAMS + StreamId::COUNT
} else if crate::shared_memory_mappings::guest_memory_layout::LOOPBACK_SERVICE {
    StreamId::COUNT + 2
} else if INDEPENDENT_DIALS && crate::ethernet_ipv4_udp::UPSTREAM_STREAM_PEER.is_some() {
    OUTBOUND_STREAMS
} else if INDEPENDENT_DIALS && crate::ethernet_ipv4_udp::STREAM_PEER.is_some() {
    // Accept uses all but the reserved outbound slot.
    StreamId::COUNT + 1
} else {
    StreamId::COUNT
};
