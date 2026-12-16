// SPDX-License-Identifier: GPL-2.0-only
// Linker-placed statics naming the shared IPC pages (regions, streams, NIC,
// socket call pages, packed file index); the VMM backs them per role's EPT.

#[path = "guest_memory_layout.rs"]
#[allow(dead_code)]
pub(crate) mod guest_memory_layout;
use guest_memory_layout::{Direction, Endpoint, Page, MAX_FRAME};

#[cfg_attr(not(test), link_section = ".regions")]
#[used]
pub static REGIONS: [guest_memory_layout::shared_region::Control; guest_memory_layout::REGION_PAGES] =
    [const { guest_memory_layout::shared_region::Control::pair() }; guest_memory_layout::REGION_PAGES];

// The monitor maps the first array writable and the second read-only.
// Absent grants leave the corresponding addresses unmapped.
#[cfg_attr(not(test), link_section = ".stream_ipc")]
#[used]
pub static STREAMS: [[guest_memory_layout::local_stream::Endpoints; 2]; guest_memory_layout::REGION_PAGES] =
    [const { [const { guest_memory_layout::local_stream::Endpoints::empty() }; 2] }; guest_memory_layout::REGION_PAGES];

// Use spare index space for path bytes at link time, leaving more room
// below the kernel entry point for the service stack and its guard page.
#[cfg(kernel_index)]
mod index {
    use crate::open_files::package::PACKAGE_META as FILES;
    use crate::open_files::{IndexPart, PackedIndex};
    use super::guest_memory_layout::{index_entries, index_path_bytes};
    const PARTS: (&[(&str, u64)], &[(&str, u64)]) = FILES.split_at(index_entries(FILES));

    #[link_section = ".image_index"]
    static FRONT: PackedIndex<{ PARTS.0.len() }, { index_path_bytes(PARTS.0) }> =
        PackedIndex::new(PARTS.0);
    static BACK: PackedIndex<{ PARTS.1.len() }, { index_path_bytes(PARTS.1) }> =
        PackedIndex::new(PARTS.1);
    pub(crate) const INDEX: [IndexPart; 2] = [FRONT.view(), BACK.view()];
}
#[cfg(kernel_index)]
pub(crate) use index::INDEX;

// Private zero-filled database and rollback journal in the kernel guest.
#[cfg(role = "kernel")]
#[cfg_attr(not(test), link_section = ".kernel_files")]
pub(crate) static DB_FILES: [crate::open_files::DatabaseFile; 2] = [const { crate::open_files::DatabaseFile::new() }; 2];

#[cfg(all(role = "kernel", not(test), not(large_tmpfs)))]
#[link_section = ".temporary_blocks"]
pub(crate) static TEMPORARY_BLOCKS: crate::open_files::tmpfs_file_storage::Storage<{ crate::open_files::TEMP_BLOCKS }> =
    crate::open_files::tmpfs_file_storage::Storage::empty();

#[cfg(all(role = "kernel", not(test)))]
pub(crate) fn temporary_blocks() -> &'static crate::open_files::tmpfs_file_storage::Storage<{ crate::open_files::TEMP_BLOCKS }> {
    #[cfg(not(large_tmpfs))]
    { &TEMPORARY_BLOCKS }
    #[cfg(large_tmpfs)]
    {
        unsafe extern "C" {
            static container_storage: crate::open_files::tmpfs_file_storage::Storage<{ crate::open_files::TEMP_BLOCKS }>;
        }
        // SAFETY: guest_layout.ld reserves the page-aligned zero-filled segment
        // for this service kernel. Block contains only zero-valid atomics.
        unsafe { &container_storage }
    }
}

// The linker assigns these atomic objects guest addresses; the VMM supplies
// their backing pages according to the role's EPT. They occupy no ELF payload.
#[cfg_attr(not(test), link_section = ".ipc.rx")]
#[cfg_attr(not(test), no_mangle)]
pub static RX_PAGE: Page = Page::empty();
#[cfg(all(role = "app", linux_diagnostic))]
#[link_section = ".grant_probe"]
pub static PROBE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
#[cfg_attr(not(test), link_section = ".ipc.tx")]
#[cfg_attr(not(test), no_mangle)]
pub static TX_PAGE: Page = Page::empty();
#[cfg_attr(not(test), link_section = ".ipc.request")]
#[cfg_attr(not(test), no_mangle)]
pub static REQUEST_PAGE: Page = Page::empty();
#[cfg_attr(not(test), link_section = ".ipc.response")]
#[cfg_attr(not(test), no_mangle)]
pub static RESPONSE_PAGE: Page = Page::empty();
#[cfg_attr(not(test), link_section = ".ipc.web_request")]
#[cfg_attr(not(test), no_mangle)]
pub static WEB_REQUEST: Page = Page::empty();
#[cfg_attr(not(test), link_section = ".ipc.web_response")]
#[cfg_attr(not(test), no_mangle)]
pub static WEB_RESPONSE: Page = Page::empty();
#[cfg_attr(not(test), link_section = ".ipc.socket_call")]
#[cfg_attr(not(test), no_mangle)]
pub static SOCKET_CALL: [Page; guest_memory_layout::SOCKET_ENDPOINTS] =
    [const { Page::empty() }; guest_memory_layout::SOCKET_ENDPOINTS];
#[cfg_attr(not(test), link_section = ".ipc.socket_return")]
#[cfg_attr(not(test), no_mangle)]
pub static SOCKET_RETURN: [Page; guest_memory_layout::SOCKET_ENDPOINTS] =
    [const { Page::empty() }; guest_memory_layout::SOCKET_ENDPOINTS];
#[cfg(all(role = "kernel", app_fault_test))]
#[cfg_attr(not(test), link_section = ".ipc.report")]
#[cfg_attr(not(test), no_mangle)]
pub static FAULT_REPORT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[cfg(all(role = "kernel", linux_diagnostic))]
#[cfg_attr(not(test), link_section = ".ipc.report")]
#[cfg_attr(not(test), no_mangle)]
pub static LINUX_REPORT: [core::sync::atomic::AtomicU8; guest_memory_layout::REPORT_BYTES] =
    [const { core::sync::atomic::AtomicU8::new(0) }; guest_memory_layout::REPORT_BYTES];

#[cfg(any(role = "app", role = "web"))]
unsafe extern "C" {
    // Linked HLT/RET stub, which parks only the calling service.
    pub safe fn park_until_request();
}

pub struct Link {
    endpoint: Endpoint<'static>,
    scratch: [u8; MAX_FRAME],
    #[cfg(role = "kernel")]
    queued: usize,
}
impl Link {
    fn open(outbound: Direction) -> Self {
        let page = |direction| match direction {
            Direction::Rx => &RX_PAGE,
            Direction::Tx => &TX_PAGE,
            Direction::Request => &REQUEST_PAGE,
            Direction::Response => &RESPONSE_PAGE,
            Direction::WebRequest => &WEB_REQUEST,
            Direction::WebResponse => &WEB_RESPONSE,
            Direction::SocketCall => &SOCKET_CALL[0],
            Direction::SocketReturn => &SOCKET_RETURN[0],
        };
        Self {
            endpoint: Endpoint {
                outbound,
                own: page(outbound),
                peer: page(outbound.reverse()),
            },
            scratch: [0; MAX_FRAME],
            #[cfg(role = "kernel")]
            queued: 0,
        }
    }
    #[cfg(not(role = "manager"))]
    pub fn first() -> Self {
        #[cfg(role = "web")]
        let dir = Direction::WebResponse;
        #[cfg(role = "app")]
        let dir = Direction::Response;
        #[cfg(role = "kernel")]
        let dir = Direction::Tx;
        #[cfg(role = "driver")]
        let dir = Direction::Rx;
        Self::open(dir)
    }
    #[cfg(role = "kernel")]
    pub fn packages() -> guest_memory_layout::PackageSlots<'static> {
        guest_memory_layout::PackageSlots::replies(&SOCKET_RETURN)
    }
    #[cfg(role = "kernel")]
    pub fn socket_endpoint(slot: usize) -> Endpoint<'static> {
        Endpoint {
            outbound: Direction::SocketReturn,
            own: &SOCKET_RETURN[slot],
            peer: &SOCKET_CALL[slot],
        }
    }
    #[cfg(role = "kernel")]
    pub fn web() -> Self {
        Self::open(Direction::WebRequest)
    }
    #[cfg(role = "kernel")]
    pub fn second() -> Self {
        Self::open(Direction::Request)
    }
    #[cfg(role = "kernel")]
    pub fn socket_reply(slot: usize, bytes: &[u8]) -> bool {
        let endpoint = Self::socket_endpoint(slot);
        let sent = endpoint.send(bytes);
        #[cfg(not(test))]
        if sent {
            // Pair publication with the monitor's arm-then-recheck sequence.
            if endpoint.peer_armed() {
                core::hint::black_box(core::arch::x86_64::__cpuid_count(
                    guest_memory_layout::DOORBELL_LEAF, guest_memory_layout::SOCKET_BELL_BASE + slot as u32));
            }
        }
        sent
    }

    #[cfg(all(role = "kernel", not(test)))]
    pub fn signal(handle: u32) {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(core::arch::x86_64::__cpuid_count(guest_memory_layout::DOORBELL_LEAF, handle));
    }

    pub fn send(&self, bytes: &[u8]) -> bool {
        let sent = self.endpoint.send(bytes);
        #[cfg(all(role = "kernel", not(test)))]
        if sent {
            let target = match self.endpoint.outbound {
                Direction::Request => Some(0),
                Direction::WebRequest => Some(3),
                _ => None,
            };
            if let Some(target) = target {
                Self::signal(target);
            }
        }
        sent
    }
    #[cfg(role = "kernel")]
    pub fn poll_ethernet_peer(&mut self, outgoing: &[u8], pending: &mut usize) -> Option<&[u8]> {
        let closed = || REGIONS.first().is_some_and(|page| !page.pair_live());
        // Acknowledge before sending so simultaneous sends cannot deadlock.
        // While blocked, retain the private snapshot in this link's scratch.
        if self.queued == 0 && !closed() {
            if let guest_memory_layout::Received::Message(n) = self.endpoint.receive_ethernet_peer(&mut self.scratch) {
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
        #[cfg(role = "kernel")]
        let received = self.endpoint.try_receive(&mut self.scratch);
        #[cfg(not(role = "kernel"))]
        let received = self.endpoint.receive(&mut self.scratch);
        let guest_memory_layout::Received::Message(size) = received else {
            return None;
        };
        Some(&self.scratch[..size])
    }
}
#[cfg(all(role = "app", app_fault_test))]
pub fn check_readonly_page() {
    REQUEST_PAGE
        .canary
        .store(0, core::sync::atomic::Ordering::Release);
}
#[cfg(all(role = "kernel", app_fault_test))]
pub fn confirmed_ept_fault() -> bool {
    FAULT_REPORT.load(core::sync::atomic::Ordering::Acquire) == 1
}
#[cfg(all(role = "app", app_fault_test))]
pub fn exercise_app_fault() -> ! {
    crate::die(true)
}

#[cfg(role = "kernel")]
#[cfg_attr(not(test), link_section = ".python_library")]
pub static LIBRARY: [u8; include_bytes!(env!("PYTHON_ZIP")).len()] =
    *include_bytes!(env!("PYTHON_ZIP"));

#[cfg(all(test, role = "kernel"))]
#[test]
fn peer_frames_survive_simultaneous_backpressure_in_order() {
    let a = Box::leak(Box::new(Page::empty()));
    let b = Box::leak(Box::new(Page::empty()));
    let mut port = Link {
        endpoint: Endpoint { outbound: Direction::Tx, own: a, peer: b },
        scratch: [0; MAX_FRAME], queued: 0,
    };
    let peer = Endpoint { outbound: Direction::Tx, own: b, peer: a };
    assert!(port.send(&[1; 64]));
    assert!(peer.send(&[2; 64]));
    let mut pending = 64;
    assert!(port.poll_ethernet_peer(&[3; 64], &mut pending).is_none());
    assert_eq!(pending, 64);
    assert!(peer.send(&[4; 64]));
    let mut frame = [0; 64];
    assert_eq!(peer.receive_ethernet_peer(&mut frame), guest_memory_layout::Received::Message(64));
    assert_eq!(frame, [1; 64]);
    assert_eq!(port.poll_ethernet_peer(&[3; 64], &mut pending).unwrap(), &[2; 64]);
    assert_eq!(pending, 0);
    assert_eq!(peer.receive_ethernet_peer(&mut frame), guest_memory_layout::Received::Message(64));
    assert_eq!(frame, [3; 64]);
    assert_eq!(port.poll_ethernet_peer(&[], &mut pending).unwrap(), &[4; 64]);
}
