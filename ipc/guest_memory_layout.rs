#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Shared guest memory layout for IPC: fixed guest addresses, page structs and
// build-time budgets (threads, endpoints, tables) used by monitor and guests.
// Each direction has a dedicated 4 KiB page. Its sender writes the payload,
// publication counter and acknowledgment for the reverse direction.
use core::sync::atomic::{
    AtomicU16, AtomicU32, AtomicU64, AtomicU8,
    Ordering::{Acquire, Relaxed, Release},
};

use crate::{byte_ring, reply_wait, shared_region};
pub use reply_wait::PollWait;
pub mod local_stream;
pub mod stream_read_ahead;

use toy_abi::guest_layout;
pub use guest_layout::*;

const _: () = assert!(core::mem::align_of::<RpcPage>() == 4096);
mod package_table;
pub use package_table::{PackageDescriptorPool, PackageTable};

pub const PACKAGE_FD: u64 = 24;
// Keep the default pool size independent of how its handles are distributed.
// A busy process can use spare descriptions up to its descriptor budget.
const PACKAGE_DESCRIPTIONS: usize = LAUNCH.package_descriptions.resolve(
    8 * PROCESS_TABLES, EVENT_DESCRIPTORS * PROCESS_TABLES,
);
pub const PACKAGE_HANDLE_COUNT: usize = if PACKAGE_DESCRIPTIONS < EVENT_DESCRIPTORS {
    PACKAGE_DESCRIPTIONS
} else {
    EVENT_DESCRIPTORS
};
// The final handle is reserved for stdin redirected from an image file.
const PACKAGE_HANDLES: usize = PACKAGE_HANDLE_COUNT + 1;
// Fork copies handles and shares descriptions. Spread both across the
// service's existing reply pages. No extra mappings or writers are needed.
const TABLES_PER_PAGE: usize = PROCESS_TABLES.div_ceil(SOCKET_ENDPOINTS);
const DESCRIPTIONS_PER_PAGE: usize = PACKAGE_DESCRIPTIONS.div_ceil(SOCKET_ENDPOINTS);
const _: () = assert!(PACKAGE_DESCRIPTIONS >= 8);
// One atomic word publishes the one-based description and descriptor flag
// together. Zero is vacant. Only the service mutates flags, the monitor
// copies the whole word at fork and reads the description for mmap.
const CLOSE_ON_EXEC: u16 = 1 << 15;
const _: () = assert!(PACKAGE_DESCRIPTIONS < CLOSE_ON_EXEC as usize);
// Each live handle or queued descriptor owns one reference. A service
// queues one batch per event object and can be preparing one more.
const _: () = assert!(PACKAGE_HANDLES * PROCESS_TABLES + (EVENT_OBJECTS + 1) * RIGHTS_LIMIT < u32::MAX as usize);
// Guests may observe process state but cannot publish it. EPT enforces
// this even for raw guest stores. Host tests also simulate the monitor.
mod process_state {
    #[cfg(target_os = "none")]
    use core::sync::atomic::{AtomicU16, AtomicU32, Ordering};

    #[repr(transparent)]
    pub struct PublishedValue<T>(T);
    impl<T> PublishedValue<T> {
        pub(super) const fn new(value: T) -> Self { Self(value) }
    }
    #[cfg(not(target_os = "none"))]
    impl<T> core::ops::Deref for PublishedValue<T> {
        type Target = T;
        fn deref(&self) -> &T { &self.0 }
    }
    #[cfg(target_os = "none")]
    impl PublishedValue<AtomicU16> {
        pub fn load(&self, order: Ordering) -> u16 { self.0.load(order) }
    }
    #[cfg(target_os = "none")]
    impl PublishedValue<AtomicU32> {
        pub fn load(&self, order: Ordering) -> u32 { self.0.load(order) }
    }
}
use process_state::PublishedValue;

// File mappings use the first pages of a mounted tmpfs. Only the monitor
// updates reference counts. Spread them over the existing control pages.
// A service can back different windows in multiple processes. Its aggregate
// file pool is bounded by the frame index and control-page space, independently
// of how many pages one process can map at once.
const fn default_file_pages(mounts: [usize; 3], window: usize, capacity: usize) -> usize {
    // A private snapshot needs space for both the original and its copy.
    // Every service uses the same RPC layout, including those without a mount.
    let mut pages = 0;
    let mut remaining = mounts.as_slice();
    while let [size, rest @ ..] = remaining {
        let half = *size / 2;
        if half != 0 && (pages == 0 || half < pages) {
            pages = half;
        }
        remaining = rest;
    }
    if pages > window { pages = window; }
    if pages > capacity { pages = capacity; }
    pages
}

const fn mount_pages(mib: Option<&str>) -> usize {
    budget(mib, 0, MAX_TMPFS_MIB).checked_mul(1024 * 1024 / 4096).expect("tmpfs page count overflow")
}

// One x86-64 leaf table covers the gap below the executable.
pub const DEFAULT_SHARED_MEMORY_PAGES: usize = 4096 / size_of::<u64>();
const FILE_REF_CAPACITY: usize = {
    let counters = DIRECTION_WORDS * SOCKET_ENDPOINTS;
    let limit = u16::MAX as usize;
    if counters < limit { counters } else { limit }
};
pub const FILE_PAGES: usize = LAUNCH.shared_file_pages.resolve(
    default_file_pages(
        [
            mount_pages(LAUNCH.workload_tmpfs_mib),
            mount_pages(LAUNCH.peer_tmpfs_mib),
            mount_pages(LAUNCH.loopback_tmpfs_mib),
        ],
        LAUNCH.shared_memory_pages.resolve(DEFAULT_SHARED_MEMORY_PAGES, usize::MAX),
        FILE_REF_CAPACITY,
    ),
    FILE_REF_CAPACITY,
);

#[test]
fn file_mapping_budget_leaves_room_for_the_source_and_fits_the_control_pages() {
    assert_eq!(default_file_pages([0; 3], 512, 1000), 0);
    assert_eq!(default_file_pages([0, 256, 4096], 512, 1000), 128);
    assert_eq!(default_file_pages([4096, 0, 0], 512, 1000), 512);
    assert_eq!(default_file_pages([0, 0, 4096], 512, 300), 300);
}
// Internal MAP_TMPFS mode, distinct from shared permission bits.
pub const PRIVATE_SNAPSHOT: u64 = 1 << 32;
const PATH_BYTES: usize = 256;
const FILE_REFS: usize = FILE_PAGES.div_ceil(SOCKET_ENDPOINTS);
// Keep every byte addressable, including the unused tail. Guest writers
// can fill padding too. Group fields by alignment and reject any hidden gap.
// SocketCall and SocketReturn are distinct pages. Only calls carry mapping
// pins, and only replies hold image descriptors. Give each direction the
// entire word budget so increasing one table cannot crowd out the other.
const DIRECTION_BYTES: usize = 4096
    - 8 * (3 + DESCRIPTIONS_PER_PAGE)
    - 4 * 9
    - RPC_FRAME_BYTES - PATH_BYTES - 7;
const DIRECTION_WORDS: usize = DIRECTION_BYTES / size_of::<AtomicU32>();
const RPC_RESERVED_BYTES: usize = DIRECTION_BYTES % size_of::<AtomicU32>();
const _: () = assert!(DESCRIPTIONS_PER_PAGE + PACKAGE_HANDLES * TABLES_PER_PAGE <= DIRECTION_WORDS);
const _: () = assert!(DIRECTION_WORDS.checked_sub(FILE_REFS).is_some());
#[repr(C, align(4096))]
pub struct RpcPage {
    published: AtomicU32,
    acknowledged: AtomicU32,
    interrupted: AtomicU64, // valid bit and generation of one interrupted blocking read
    pub realtime_ms: AtomicU64, // Service wall clock, published on endpoint zero.
    pub monotonic_ms: AtomicU64, // Monitor-written while waiting for readiness or an outbound connection.
    package_descriptions: [AtomicU64; DESCRIPTIONS_PER_PAGE],
    direction_words: [AtomicU32; DIRECTION_WORDS],
    length: AtomicU32,
    pub inherited_pid: AtomicU32, // reply page: file descriptors installed by the service
    pub fork_vm_program: PublishedValue<AtomicU32>, // one-based executable grant, zero before exec
    pub service_generation: PublishedValue<AtomicU32>, // primary call page: new supervised prefork process
    pub exited_generation: PublishedValue<AtomicU32>, // primary call page: release this process's file table after fork inheritance
    pub fork_generation: PublishedValue<AtomicU32>, // published before parent or child returns to userspace
    pub vfork_generation: PublishedValue<AtomicU32>, // child borrowing this process address space, including its exec phase
    pub file_table: PublishedValue<AtomicU16>,
    pub fork_parent_table: PublishedValue<AtomicU16>,
    payload: [AtomicU8; RPC_FRAME_BYTES],
    pub canary: AtomicU8,
    pub writer_closed: AtomicU8,
    pub waiting_for_reply: AtomicU8,
    working_directory: [AtomicU8; PATH_BYTES],
    reserved: [AtomicU8; RPC_RESERVED_BYTES],
}
const _: () = assert!(core::mem::size_of::<RpcPage>() == 4096);
const _: () = assert!(core::mem::offset_of!(RpcPage, reserved) + RPC_RESERVED_BYTES == 4096);
impl RpcPage {
    /// Mapping reference counts on the monitor-owned socket call page.
    pub fn mapped_files(&self) -> &[AtomicU32] {
        self.direction_words.split_at(FILE_REFS).0
    }

    // Host diagnostics consume the existing frame fields in a private VM.
    pub const FRAME_OFFSETS: [usize; 4] = [
        core::mem::offset_of!(Self, published), core::mem::offset_of!(Self, acknowledged),
        core::mem::offset_of!(Self, length), core::mem::offset_of!(Self, payload),
    ];
    /// The monitor has withdrawn all guest mappings of this private page.
    /// Reinitialize before publishing a new owner through admission.
    #[cfg(not(target_os = "none"))]
    pub fn reset_retired(&self) {
        for word in [&self.interrupted, &self.realtime_ms, &self.monotonic_ms]
            .into_iter().chain(&self.package_descriptions)
        {
            word.store(0, Relaxed);
        }
        for word in [&self.published, &self.acknowledged, &self.length, &self.inherited_pid,
                     &*self.fork_vm_program, &*self.service_generation, &*self.exited_generation,
                     &*self.fork_generation, &*self.vfork_generation]
            .into_iter().chain(&self.direction_words)
        {
            word.store(0, Relaxed);
        }
        for byte in [&self.canary, &self.writer_closed, &self.waiting_for_reply]
            .into_iter().chain(&self.payload).chain(&self.working_directory).chain(&self.reserved)
        {
            byte.store(0, Relaxed);
        }
        self.fork_parent_table.store(0, Relaxed);
        self.file_table.store(u16::MAX, Relaxed);
    }

    // The service publishes the worker cwd before acknowledging inheritance
    // or a directory change. Workers run a single thread during exec.
    pub fn publish_exec_cwd(&self, path: &[u8]) {
        let len = u8::try_from(path.len()).unwrap_or(0);
        for (dst, &byte) in self.working_directory[1..].iter().zip(path) {
            dst.store(byte, Relaxed);
        }
        self.working_directory[0].store(len, Release);
    }

    pub fn exec_cwd<'a>(&self, out: &'a mut [u8; 255]) -> &'a [u8] {
        let len = usize::from(self.working_directory[0].load(Acquire));
        for (dst, src) in out[..len].iter_mut().zip(&self.working_directory[1..]) {
            *dst = src.load(Relaxed);
        }
        &out[..len]
    }

    pub const fn empty() -> Self {
        Self {
            working_directory: [const { AtomicU8::new(0) }; PATH_BYTES],
            direction_words: [const { AtomicU32::new(0) }; DIRECTION_WORDS],
            published: AtomicU32::new(0),
            acknowledged: AtomicU32::new(0),
            interrupted: AtomicU64::new(0),
            length: AtomicU32::new(0),
            payload: [const { AtomicU8::new(0) }; RPC_FRAME_BYTES],
            canary: AtomicU8::new(0),
            writer_closed: AtomicU8::new(0),
            waiting_for_reply: AtomicU8::new(0),
            file_table: PublishedValue::new(AtomicU16::new(u16::MAX)),
            inherited_pid: AtomicU32::new(0),
            fork_vm_program: PublishedValue::new(AtomicU32::new(0)),
            fork_parent_table: PublishedValue::new(AtomicU16::new(0)),
            service_generation: PublishedValue::new(AtomicU32::new(0)),
            exited_generation: PublishedValue::new(AtomicU32::new(0)),
            fork_generation: PublishedValue::new(AtomicU32::new(0)),
            vfork_generation: PublishedValue::new(AtomicU32::new(0)),
            package_descriptions: [const { AtomicU64::new(0) }; DESCRIPTIONS_PER_PAGE],
            reserved: [const { AtomicU8::new(0) }; RPC_RESERVED_BYTES],
            realtime_ms: AtomicU64::new(0),
            monotonic_ms: AtomicU64::new(0),
        }
    }
}
#[test]
fn retired_page_discards_messages_and_process_metadata() {
    let page = RpcPage::empty();
    page.published.store(1, Relaxed);
    page.payload[RPC_FRAME_BYTES - 1].store(42, Relaxed);
    for word in &page.direction_words { word.store(5, Relaxed); }
    page.file_table.store(513, Relaxed);
    page.fork_parent_table.store(257, Relaxed);
    assert_eq!(page.file_table.load(Relaxed), 513);
    assert_eq!(page.fork_parent_table.load(Relaxed), 257);
    page.fork_generation.store(12, Relaxed);
    page.publish_exec_cwd(b"/private");
    for byte in &page.reserved { byte.store(1, Relaxed); }
    page.reset_retired();
    assert_eq!(page.published.load(Relaxed), 0);
    assert_eq!(page.file_table.load(Relaxed), u16::MAX);
    assert_eq!(page.fork_parent_table.load(Relaxed), 0);
    assert_eq!(page.fork_generation.load(Relaxed), 0);
    assert!(page.direction_words.iter().all(|word| word.load(Relaxed) == 0));
    assert!(page.payload.iter().chain(&page.working_directory).chain(&page.reserved)
        .all(|byte| byte.load(Relaxed) == 0));
}

#[test]
fn fork_vm_reply_replaces_the_entire_working_directory() {
    let page = RpcPage::empty();
    let mut out = [0; 255];
    for path in [b"/first/child".as_slice(), b"/", &[b'x'; 255]] {
        page.publish_exec_cwd(path);
        assert_eq!(page.exec_cwd(&mut out), path);
    }
    page.publish_exec_cwd(&[b'x'; 256]);
    assert!(page.exec_cwd(&mut out).is_empty());
}

mod rpc_endpoint;
pub use rpc_endpoint::{RpcEndpoint, ReceiveResult};
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mounted_file_budget_preserves_defaults_and_accepts_explicit_limits() {
        assert_eq!(tmpfs_file_count(None), 192);
        assert_eq!(tmpfs_file_count(Some("")), 192);
        assert_eq!(tmpfs_file_count(Some("32")), 32);
        assert_eq!(tmpfs_file_count(Some("384")), 384);
        assert_eq!(tmpfs_file_count(Some("385")), 385);
        assert_eq!(tmpfs_file_count(Some("1024")), 1024);
        assert_eq!(tmpfs_file_count(Some("2048")), 2048);
        assert_eq!(tmpfs_file_count(Some("8192")), 8192);
    }

    #[test]
    #[should_panic(expected = "requested resource exceeds capacity")]
    fn mounted_file_budget_rejects_oversized_tables() {
        tmpfs_file_count(Some("65536"));
    }

    #[test]
    fn an_early_reply_prevents_parking_and_a_late_reply_requests_a_bell() {
        for early in [true, false] {
            let (call, reply) = (RpcPage::empty(), RpcPage::empty());
            let client = RpcEndpoint { outbound: RpcDirection::SocketCall, own: &call, peer: &reply };
            let service = RpcEndpoint { outbound: RpcDirection::SocketReturn, own: &reply, peer: &call };
            if early {
                assert!(service.send(&[0;8]));
                assert!(!service.peer_armed());
                assert!(!client.arm_for_reply());
                assert!(!service.peer_armed());
            } else {
                assert!(client.arm_for_reply());
                assert!(service.send(&[0;8]));
                assert!(service.peer_armed());
            }
            assert_eq!(client.receive(&mut [0;8]), ReceiveResult::Message(8));
        }
    }
    #[test]
    fn receiver_bounds_untrusted_lengths_and_handles_counter_wrap() {
        let (own, peer) = (RpcPage::empty(), RpcPage::empty());
        let endpoint = RpcEndpoint {
            outbound: RpcDirection::Request,
            own: &own,
            peer: &peer,
        };
        let mut dst = [9; 12];
        peer.length.store(u32::MAX, Relaxed);
        peer.published.store(1, Release);
        assert_eq!(endpoint.receive(&mut dst), ReceiveResult::Invalid);
        assert_eq!(dst, [9; 12]);
        assert_eq!(endpoint.receive(&mut dst), ReceiveResult::Empty);
        peer.length.store(12, Relaxed);
        peer.published.store(u32::MAX, Release);
        assert_eq!(endpoint.receive(&mut dst), ReceiveResult::Invalid);
        peer.published.store(0, Release);
        assert_eq!(endpoint.receive(&mut dst), ReceiveResult::Message(12));
        assert_eq!(dst, [0; 12]);
    }
    #[test]
    fn each_direction_enforces_its_wire_size() {
        for (dir, lo, hi) in [
            (RpcDirection::Request, 14, 14),
            (RpcDirection::Response, 12, 12),
            (RpcDirection::Tx, 14, 2048),
            (RpcDirection::Rx, 20, 2054),
            (RpcDirection::SocketCall, 32, 32 + super::SOCKET_PAYLOAD),
            (RpcDirection::SocketReturn, 8, 8 + super::SOCKET_PAYLOAD),
        ] {
            for size in 0..=2055 {
                assert_eq!(dir.permits(size), (lo..=hi).contains(&size));
            }
        }
    }
}

#[test]
fn both_socket_directions_use_the_monitor_published_call_page() {
    let call = RpcPage::empty();
    let reply = RpcPage::empty();
    let client = RpcEndpoint { own: &call, peer: &reply, outbound: RpcDirection::SocketCall };
    let service = RpcEndpoint { own: &reply, peer: &call, outbound: RpcDirection::SocketReturn };
    assert!(core::ptr::eq(client.socket_control(), &call));
    assert!(core::ptr::eq(service.socket_control(), &call));
}


#[test]
fn reply_binding_rejects_another_process_endpoint_index_in_the_same_bank() {
    let roles = [DomainKind::Process(LaunchGrants::APPLICATION), DomainKind::Process(LaunchGrants::stream_writer())];
    assert!(DomainKind::Process(LaunchGrants::APPLICATION).accepts_reply(0, 0, &roles));
    assert!(!DomainKind::Process(LaunchGrants::APPLICATION).accepts_reply(1, 0, &roles));
    let stream_writer = DomainKind::Process(LaunchGrants::stream_writer()).application_endpoint_index().unwrap();
    assert!(!DomainKind::Process(LaunchGrants::APPLICATION).accepts_reply(stream_writer, stream_writer, &roles));
    assert!(!DomainKind::Process(LaunchGrants::stream_writer()).accepts_reply(0, 0, &roles));
    assert!(DomainKind::Process(LaunchGrants::stream_writer()).accepts_reply(stream_writer, 0, &roles));
}

#[test]
fn leased_peer_endpoint_bank_exclude_all_process_leaders() {
    if !LAUNCH.has_fork_pool() { return; }
    assert!(THREAD_POOL_ENDPOINTS.iter().copied().eq(1..=THREAD_POOL_LIMIT));
    for leader in core::iter::once(0).chain((0..MAX_FORK_VMS_PER_BANK).map(fork_vm_endpoint_index)) {
        assert!(!THREAD_POOL_ENDPOINTS.contains(&leader));
    }
    for endpoint_index in 1..=THREAD_POOL_LIMIT {
        assert!(endpoint_index < PEER_THREAD_CAPACITY);
        assert!(!DomainKind::Process(LaunchGrants::SHARED_POOL).accepts_reply(endpoint_index, 0, &[]));
    }
}

#[test]
fn application_threads_never_receive_exec_replies() {
    if !LAUNCH.container { return; }
    let roles = [DomainKind::Process(LaunchGrants::APPLICATION), DomainKind::Process(LaunchGrants::EXEC_GROUP)];
    let mut used = [false; APPLICATION_ENDPOINTS];
    used[exec_thread_endpoint_index(0)] = true;
    for vcpu_index in 0..application_endpoint_capacity(&roles) {
        let endpoint_index = application_thread_endpoint_index(vcpu_index);
        assert!(!used[endpoint_index]);
        used[endpoint_index] = true;
        assert!(DomainKind::Process(LaunchGrants::APPLICATION).accepts_reply(endpoint_index, vcpu_index, &roles));
        assert!(!DomainKind::Process(LaunchGrants::APPLICATION).accepts_reply(exec_thread_endpoint_index(0), vcpu_index, &roles));
    }
}
