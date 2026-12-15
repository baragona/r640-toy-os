// SPDX-License-Identifier: GPL-2.0-only

#[path = "../ipc/mailboxes.rs"]
#[allow(dead_code)]
pub(crate) mod channel;
use channel::{Direction, Endpoint, Page, MAX_FRAME};

#[cfg_attr(not(test), link_section = ".regions")]
#[used]
pub static REGIONS: [channel::region::Control; channel::REGION_PAGES] =
    [const { channel::region::Control::pair() }; channel::REGION_PAGES];

// Use spare index space for path bytes at link time, leaving more room
// below the kernel entry point for the service stack and its guard page.
#[cfg(kernel_index)]
mod index {
    use crate::files::package::PACKAGE_META as FILES;
    const COUNT: usize = super::channel::index_entries(FILES);
    const BYTES: usize = super::channel::index_path_bytes(FILES);
    use crate::files::{IndexTail, PackedIndex};
    const TAIL: &[(&str, u64)] = FILES.split_at(COUNT).1;
    const TAIL_BYTES: usize = {
        let mut n = 0;
        let mut i = 0;
        while i < TAIL.len() {
            n += TAIL[i].0.len();
            i += 1;
        }
        n
    };
    static PACKED: PackedIndex<{ TAIL.len() }, TAIL_BYTES> = PackedIndex::new(TAIL);
    pub(crate) const INDEX_TAIL: IndexTail = PACKED.view();

    #[link_section = ".image_index"]
    static PATHS: [u8; BYTES] = {
        let mut bytes = [0; BYTES];
        let mut rest = bytes.as_mut_slice();
        let mut i = 0;
        while !rest.is_empty() {
            let path = FILES[i].0.as_bytes();
            let (dest, tail) = rest.split_at_mut(path.len());
            dest.copy_from_slice(path);
            rest = tail;
            i += 1;
        }
        bytes
    };

    #[link_section = ".image_index"]
    pub(crate) static IMAGE_INDEX: [(&str, u64); COUNT] = {
        let mut entries = [("", 0); COUNT];
        entries.copy_from_slice(FILES.split_at(COUNT).0);
        let mut rest = PATHS.as_slice();
        let mut i = 0;
        while !rest.is_empty() {
            let (path, tail) = rest.split_at(entries[i].0.len());
            let Ok(name) = core::str::from_utf8(path) else { panic!("invalid packaged path") };
            entries[i].0 = name;
            rest = tail;
            i += 1;
        }
        entries
    };
}
#[cfg(kernel_index)]
pub(crate) use index::{IMAGE_INDEX, INDEX_TAIL};

// Private zero-filled database and rollback journal in the kernel guest.
#[cfg(role = "kernel")]
#[cfg_attr(not(test), link_section = ".kernel_files")]
pub(crate) static DB_FILES: [crate::files::DatabaseFile; 2] = [const { crate::files::DatabaseFile::new() }; 2];

#[cfg(all(role = "kernel", not(test), not(large_tmpfs)))]
#[link_section = ".temporary_blocks"]
pub(crate) static TEMPORARY_BLOCKS: crate::files::temporary_file::Storage<{ crate::files::TEMP_BLOCKS }> =
    crate::files::temporary_file::Storage::empty();

#[cfg(all(role = "kernel", not(test)))]
pub(crate) fn temporary_blocks() -> &'static crate::files::temporary_file::Storage<{ crate::files::TEMP_BLOCKS }> {
    #[cfg(not(large_tmpfs))]
    { &TEMPORARY_BLOCKS }
    #[cfg(large_tmpfs)]
    {
        unsafe extern "C" {
            static container_storage: crate::files::temporary_file::Storage<{ crate::files::TEMP_BLOCKS }>;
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
pub static SOCKET_CALL: [Page; channel::SOCKET_ENDPOINTS] =
    [const { Page::empty() }; channel::SOCKET_ENDPOINTS];
#[cfg_attr(not(test), link_section = ".ipc.socket_return")]
#[cfg_attr(not(test), no_mangle)]
pub static SOCKET_RETURN: [Page; channel::SOCKET_ENDPOINTS] =
    [const { Page::empty() }; channel::SOCKET_ENDPOINTS];
#[cfg(all(role = "kernel", app_fault_test))]
#[cfg_attr(not(test), link_section = ".ipc.report")]
#[cfg_attr(not(test), no_mangle)]
pub static FAULT_REPORT: core::sync::atomic::AtomicU8 = core::sync::atomic::AtomicU8::new(0);

#[cfg(all(role = "kernel", linux_diagnostic))]
#[cfg_attr(not(test), link_section = ".ipc.report")]
#[cfg_attr(not(test), no_mangle)]
pub static LINUX_REPORT: [core::sync::atomic::AtomicU8; channel::REPORT_BYTES] =
    [const { core::sync::atomic::AtomicU8::new(0) }; channel::REPORT_BYTES];

#[cfg(any(role = "app", role = "web"))]
unsafe extern "C" {
    // Linked HLT/RET stub, which parks only the calling service.
    pub safe fn park_until_request();
}

pub struct Link {
    endpoint: Endpoint<'static>,
    scratch: [u8; MAX_FRAME],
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
                    channel::DOORBELL_LEAF, channel::SOCKET_BELL_BASE + slot as u32));
            }
        }
        sent
    }

    #[cfg(all(role = "kernel", not(test)))]
    pub fn signal(handle: u32) {
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        core::hint::black_box(core::arch::x86_64::__cpuid_count(channel::DOORBELL_LEAF, handle));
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
    pub fn ethernet_peer_closed(&self) -> bool {
        REGIONS.first().is_some_and(|page| !page.pair_live())
    }
    #[cfg(role = "kernel")]
    pub fn receive_ethernet_peer(&mut self) -> Option<&[u8]> {
        if self.ethernet_peer_closed() { return None; }
        match self.endpoint.receive_ethernet_peer(&mut self.scratch) {
            channel::Received::Message(n) if !self.ethernet_peer_closed() => Some(&self.scratch[..n]),
            _ => None,
        }
    }
    pub fn receive(&mut self) -> Option<&[u8]> {
        #[cfg(role = "kernel")]
        let received = self.endpoint.try_receive(&mut self.scratch);
        #[cfg(not(role = "kernel"))]
        let received = self.endpoint.receive(&mut self.scratch);
        let channel::Received::Message(size) = received else {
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
