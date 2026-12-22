// SPDX-License-Identifier: GPL-2.0-only
#![cfg_attr(not(test), deny(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    clippy::let_underscore_must_use,
    clippy::large_stack_arrays,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::fn_to_numeric_cast_any,
    trivial_casts,
    elided_lifetimes_in_paths,
    unused_qualifications,
))]
#![cfg_attr(not(test), no_std)]
// SAFETY: guest_layout.ld assigns distinct sections to the monitor-mapped guest buffers.
#![cfg_attr(not(test), allow(unsafe_code))]
// Linker-placed statics naming the shared IPC pages (regions, streams, NIC,
// socket call pages); the VMM backs them per role's EPT.

pub use toy_ipc::guest_memory_layout;
use guest_memory_layout::{RpcDirection, RpcEndpoint, RpcPage, MAX_FRAME};

#[cfg_attr(not(test), link_section = ".regions")]
#[used]
pub static REGIONS: [toy_ipc::shared_region::RegionControl; guest_memory_layout::REGION_PAGES] =
    [const { toy_ipc::shared_region::RegionControl::pair() }; guest_memory_layout::REGION_PAGES];

#[cfg_attr(not(test), link_section = ".file_pins")]
#[used]
pub static FILE_PINS: [guest_memory_layout::FilePinPage; guest_memory_layout::FILE_PIN_PAGES] =
    [const { guest_memory_layout::FilePinPage::empty() }; guest_memory_layout::FILE_PIN_PAGES];

// The monitor maps the first array writable and the second read-only.
// Absent grants leave the corresponding addresses unmapped.
#[cfg_attr(not(test), link_section = ".stream_ipc")]
#[used]
pub static STREAMS: [[guest_memory_layout::local_stream::StreamEndpoints; 2]; guest_memory_layout::REGION_PAGES] =
    [const { [const { guest_memory_layout::local_stream::StreamEndpoints::EMPTY }; 2] }; guest_memory_layout::REGION_PAGES];

// The linker assigns these atomic objects guest addresses; the VMM supplies
// their backing pages according to the role's EPT. They occupy no ELF payload.
#[cfg_attr(not(test), link_section = ".ipc.rx")]
#[cfg_attr(not(test), no_mangle)]
pub static RX_PAGE: RpcPage = RpcPage::empty();
#[cfg(all(role = "app", linux_diagnostic))]
#[link_section = ".grant_probe"]
pub static PROBE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg_attr(not(test), link_section = ".ipc.tx")]
#[cfg_attr(not(test), no_mangle)]
pub static TX_PAGE: RpcPage = RpcPage::empty();
#[cfg_attr(not(test), link_section = ".ipc.request")]
#[cfg_attr(not(test), no_mangle)]
pub static REQUEST_PAGE: RpcPage = RpcPage::empty();
#[cfg_attr(not(test), link_section = ".ipc.response")]
#[cfg_attr(not(test), no_mangle)]
pub static RESPONSE_PAGE: RpcPage = RpcPage::empty();
#[cfg_attr(not(test), link_section = ".ipc.auxiliary_request")]
#[cfg_attr(not(test), no_mangle)]
pub static AUXILIARY_REQUEST: RpcPage = RpcPage::empty();
#[cfg_attr(not(test), link_section = ".ipc.auxiliary_response")]
#[cfg_attr(not(test), no_mangle)]
pub static AUXILIARY_RESPONSE: RpcPage = RpcPage::empty();
#[cfg_attr(not(test), link_section = ".ipc.socket_call")]
#[cfg_attr(not(test), no_mangle)]
pub static SOCKET_CALL: [RpcPage; guest_memory_layout::SOCKET_ENDPOINTS] =
    [const { RpcPage::empty() }; guest_memory_layout::SOCKET_ENDPOINTS];
#[cfg_attr(not(test), link_section = ".ipc.socket_return")]
#[cfg_attr(not(test), no_mangle)]
pub static SOCKET_RETURN: [RpcPage; guest_memory_layout::SOCKET_ENDPOINTS] =
    [const { RpcPage::empty() }; guest_memory_layout::SOCKET_ENDPOINTS];
#[cfg(all(role = "service", linux_diagnostic))]
#[cfg_attr(not(test), link_section = ".ipc.report")]
#[cfg_attr(not(test), no_mangle)]
pub static LINUX_REPORT: [core::sync::atomic::AtomicU8; guest_memory_layout::REPORT_BYTES] =
    [const { core::sync::atomic::AtomicU8::new(0) }; guest_memory_layout::REPORT_BYTES];

#[cfg(any(role = "app", role = "responder"))]
unsafe extern "C" {
    // Linked HLT/RET stub, which parks only the calling service.
    pub safe fn park_until_request();
}

pub struct SharedMappings {
    endpoint: RpcEndpoint<'static>,
    scratch: [u8; MAX_FRAME],
    #[cfg(role = "service")]
    queued: usize,
}
impl SharedMappings {
    fn open(outbound: RpcDirection) -> Self {
        let page = |direction| match direction {
            RpcDirection::Rx => &RX_PAGE,
            RpcDirection::Tx => &TX_PAGE,
            RpcDirection::Request => &REQUEST_PAGE,
            RpcDirection::Response => &RESPONSE_PAGE,
            RpcDirection::AuxiliaryRequest => &AUXILIARY_REQUEST,
            RpcDirection::AuxiliaryResponse => &AUXILIARY_RESPONSE,
            RpcDirection::SocketCall => &SOCKET_CALL[0],
            RpcDirection::SocketReturn => &SOCKET_RETURN[0],
        };
        Self {
            endpoint: RpcEndpoint {
                outbound,
                own: page(outbound),
                peer: page(outbound.reverse()),
            },
            scratch: [0; MAX_FRAME],
            #[cfg(role = "service")]
            queued: 0,
        }
    }
    #[cfg(any(role = "service", role = "driver", role = "app", role = "responder"))]
    pub fn component_endpoint() -> Self {
        #[cfg(role = "responder")]
        let dir = RpcDirection::AuxiliaryResponse;
        #[cfg(role = "app")]
        let dir = RpcDirection::Response;
        #[cfg(role = "service")]
        let dir = RpcDirection::Tx;
        #[cfg(role = "driver")]
        let dir = RpcDirection::Rx;
        Self::open(dir)
    }
    #[cfg(role = "service")]
    pub fn packages() -> guest_memory_layout::PackageDescriptorPool<'static> {
        guest_memory_layout::PackageDescriptorPool::replies(&SOCKET_RETURN)
    }
    #[cfg(role = "service")]
    pub fn socket_endpoint(endpoint_index: usize) -> RpcEndpoint<'static> {
        RpcEndpoint {
            outbound: RpcDirection::SocketReturn,
            own: &SOCKET_RETURN[endpoint_index],
            peer: &SOCKET_CALL[endpoint_index],
        }
    }
    #[cfg(role = "service")]
    pub fn request_handler() -> Self {
        Self::open(RpcDirection::AuxiliaryRequest)
    }
    #[cfg(role = "service")]
    pub fn application_requests() -> Self {
        Self::open(RpcDirection::Request)
    }
    #[cfg(role = "service")]
    pub fn socket_reply(endpoint_index: usize, bytes: &[u8]) -> bool {
        let endpoint = Self::socket_endpoint(endpoint_index);
        let sent = endpoint.send(bytes);
        #[cfg(not(test))]
        if sent {
            // Pair publication with the monitor's arm-then-recheck sequence.
            if endpoint.peer_armed() {
                core::hint::black_box(core::arch::x86_64::__cpuid_count(
                    guest_memory_layout::DOORBELL_LEAF, guest_memory_layout::SOCKET_BELL_BASE + endpoint_index as u32));
            }
        }
        sent
    }

    #[cfg(all(role = "service", not(test)))]
    pub fn signal(handle: u32) {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(core::arch::x86_64::__cpuid_count(guest_memory_layout::DOORBELL_LEAF, handle));
    }

    pub fn send(&self, bytes: &[u8]) -> bool {
        let sent = self.endpoint.send(bytes);
        #[cfg(all(role = "service", not(test)))]
        if sent {
            let target = match self.endpoint.outbound {
                RpcDirection::Request => Some(0),
                RpcDirection::AuxiliaryRequest => Some(3),
                RpcDirection::Rx | RpcDirection::Tx | RpcDirection::Response
                    | RpcDirection::AuxiliaryResponse | RpcDirection::SocketCall
                    | RpcDirection::SocketReturn => None,
            };
            if let Some(target) = target {
                Self::signal(target);
            }
        }
        sent
    }
    #[cfg(role = "service")]
    pub fn poll_ethernet_peer(&mut self, outgoing: &[u8], pending: &mut usize) -> Option<&[u8]> {
        let closed = || REGIONS.first().is_some_and(|page| !page.pair_live());
        // Acknowledge before sending so simultaneous sends cannot deadlock.
        // While blocked, retain the private snapshot in this link's scratch.
        if self.queued == 0 && !closed() {
            if let guest_memory_layout::ReceiveResult::Message(n) = self.endpoint.receive_ethernet_peer(&mut self.scratch) {
                self.queued = n;
            }
        }
        if closed() {
            self.queued = 0;
            *pending = 0;
            return None;
        }
        if *pending != 0 {
            if !self.send(&outgoing[..*pending]) { return None; }
            *pending = 0;
        }
        let n = core::mem::take(&mut self.queued);
        (n != 0).then_some(&self.scratch[..n])
    }
    pub fn receive(&mut self) -> Option<&[u8]> {
        #[cfg(role = "service")]
        let received = self.endpoint.try_receive(&mut self.scratch);
        #[cfg(not(role = "service"))]
        let received = self.endpoint.receive(&mut self.scratch);
        let guest_memory_layout::ReceiveResult::Message(size) = received else {
            return None;
        };
        Some(&self.scratch[..size])
    }
}

#[cfg(all(test, role = "service"))]
#[test]
fn peer_frames_survive_simultaneous_backpressure_in_order() {
    let a = Box::leak(Box::new(RpcPage::empty()));
    let b = Box::leak(Box::new(RpcPage::empty()));
    let mut port = SharedMappings {
        endpoint: RpcEndpoint { outbound: RpcDirection::Tx, own: a, peer: b },
        scratch: [0; MAX_FRAME], queued: 0,
    };
    let peer = RpcEndpoint { outbound: RpcDirection::Tx, own: b, peer: a };
    assert!(port.send(&[1; 64]));
    assert!(peer.send(&[2; 64]));
    let mut pending = 64;
    assert!(port.poll_ethernet_peer(&[3; 64], &mut pending).is_none());
    assert_eq!(pending, 64);
    assert!(peer.send(&[4; 64]));
    let mut frame = [0; 64];
    assert_eq!(peer.receive_ethernet_peer(&mut frame), guest_memory_layout::ReceiveResult::Message(64));
    assert_eq!(frame, [1; 64]);
    assert_eq!(port.poll_ethernet_peer(&[3; 64], &mut pending).unwrap(), &[2; 64]);
    assert_eq!(pending, 0);
    assert_eq!(peer.receive_ethernet_peer(&mut frame), guest_memory_layout::ReceiveResult::Message(64));
    assert_eq!(frame, [3; 64]);
    assert_eq!(port.poll_ethernet_peer(&[], &mut pending).unwrap(), &[4; 64]);
}

// Poll through short gaps in a burst. After a quiet interval, yield until
// a notification or the next scheduler tick. Every return requires a rescan.
#[cfg(any(role = "service", role = "driver"))]
#[derive(Default)]
pub struct IdlePoll {
    empty: u8,
}

#[cfg(any(role = "service", role = "driver"))]
impl IdlePoll {
    #[cfg(not(test))]
    pub fn observe(&mut self, progress: bool) {
        self.observe_until(progress, || false);
    }

    #[cfg(not(test))]
    pub fn observe_until(&mut self, progress: bool, requests_only: impl FnOnce() -> bool) {
        if self.should_park(progress) {
            let leaf = if requests_only() {
                guest_memory_layout::WAIT_FOR_REQUEST_LEAF
            } else {
                guest_memory_layout::IDLE_UNTIL_TICK_LEAF
            };
            core::hint::black_box(core::arch::x86_64::__cpuid_count(leaf, 0));
        } else if !progress {
            core::hint::spin_loop();
        }
    }

    fn should_park(&mut self, progress: bool) -> bool {
        if progress {
            self.empty = 0;
        } else if self.empty < 32 {
            self.empty += 1;
        } else {
            return true;
        }
        false
    }
}

#[cfg(all(test, role = "service"))]
#[test]
fn quiet_pollers_repark_until_work_restarts_the_spin_budget() {
    let mut poll = IdlePoll::default();
    for _ in 0..2 {
        assert!((0..32).all(|_| !poll.should_park(false)));
        assert!(poll.should_park(false));
        assert!(poll.should_park(false));
        assert!(!poll.should_park(true));
    }
}
