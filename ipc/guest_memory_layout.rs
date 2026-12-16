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

#[path = "reply_wait.rs"]
mod reply_wait;
#[path = "lane.rs"]
pub mod lane;
#[path = "shared_region.rs"]
pub mod shared_region;
#[path = "local_stream.rs"]
pub mod local_stream;
#[path = "stream_read_ahead.rs"]
pub mod stream_read_ahead;

#[cfg(test)]
#[path = "../abi/guest_layout.rs"]
mod guest_layout;
#[cfg(not(test))]
use toy_abi::guest_layout;
pub use guest_layout::*;

const _: () = assert!(core::mem::align_of::<Page>() == 4096);
// Diagnostic builds use a reserved byte of the request page as a harmless canary.
pub const TEST_WRITE: usize = Direction::Request.address() + core::mem::offset_of!(Page, canary);

#[path = "package_table.rs"]
mod package_table;
pub use package_table::{PackageSlots, PackageTable};

pub const PACKAGE_FD: u64 = 24;
pub const PACKAGE_SLOTS: usize = 8;
// The final handle is reserved for stdin redirected from an image file.
const PACKAGE_HANDLES: usize = PACKAGE_SLOTS + 1;
// Fork copies handles and shares descriptions. Spread both across the
// service's existing reply pages. No extra mappings or writers are needed.
const TABLES_PER_PAGE: usize = PROCESS_TABLES.div_ceil(SOCKET_ENDPOINTS);
const PACKAGE_DESCRIPTIONS: usize = budget(option_env!("PACKAGE_DESCRIPTIONS"),
    PACKAGE_SLOTS * PROCESS_TABLES, PACKAGE_SLOTS * PROCESS_TABLES);
const DESCRIPTIONS_PER_PAGE: usize = PACKAGE_DESCRIPTIONS.div_ceil(SOCKET_ENDPOINTS);
const _: () = assert!(PACKAGE_DESCRIPTIONS >= PACKAGE_SLOTS);
// One atomic slot publishes the one-based description and descriptor flag
// together. Zero is vacant. Only the service mutates flags, the monitor
// copies the whole slot at fork and reads the description for mmap.
const CLOSE_ON_EXEC: u16 = 1 << 15;
const _: () = assert!(PACKAGE_DESCRIPTIONS < CLOSE_ON_EXEC as usize);
// Each live handle or queued descriptor owns one reference. A service
// queues at most one batch per event object, indexed by its u128 mask.
const _: () = assert!(PACKAGE_HANDLES * PROCESS_TABLES + (u128::BITS as usize + 1) * RIGHTS_LIMIT < u16::MAX as usize);
struct PackageShard {
    handles: [[AtomicU32; PACKAGE_HANDLES]; TABLES_PER_PAGE],
    descriptions: [AtomicU64; DESCRIPTIONS_PER_PAGE],
    references: [AtomicU16; DESCRIPTIONS_PER_PAGE],
}
impl PackageShard {
    const fn new() -> Self {
        Self {
            handles: [const { [const { AtomicU32::new(0) }; PACKAGE_HANDLES] }; TABLES_PER_PAGE],
            descriptions: [const { AtomicU64::new(0) }; DESCRIPTIONS_PER_PAGE],
            references: [const { AtomicU16::new(0) }; DESCRIPTIONS_PER_PAGE],
        }
    }
}


// Guests may observe process state but cannot publish it. EPT enforces
// this even for raw guest stores. Host tests also simulate the monitor.
mod process_state {
    #[cfg(target_os = "none")]
    use core::sync::atomic::{AtomicU8, AtomicU32, Ordering};

    #[repr(transparent)]
    pub struct Published<T>(T);
    impl<T> Published<T> {
        pub(super) const fn new(value: T) -> Self { Self(value) }
    }
    #[cfg(not(target_os = "none"))]
    impl<T> core::ops::Deref for Published<T> {
        type Target = T;
        fn deref(&self) -> &T { &self.0 }
    }
    #[cfg(target_os = "none")]
    impl Published<AtomicU8> {
        pub fn load(&self, order: Ordering) -> u8 { self.0.load(order) }
    }
    #[cfg(target_os = "none")]
    impl Published<AtomicU32> {
        pub fn load(&self, order: Ordering) -> u32 { self.0.load(order) }
    }
}
use process_state::Published;

// File mappings use the first pages of a mounted tmpfs. Only the monitor
// updates reference counts. Spread them over the existing control pages.
// Allow up to 32 MiB per window. The Page layout below and the monitor's
// frame index checks still constrain which budgets can be combined.
const MAX_SHARED_PAGES: usize = (32 << 20) / 4096;
pub const SHARED_PAGES: usize = budget(option_env!("SHARED_MEMORY_PAGES"), 8, MAX_SHARED_PAGES);
// A service can back different windows in multiple processes. Its aggregate
// file pool is bounded by the frame index and control-page space, independently
// of how many pages one process can map at once.
pub const FILE_PAGES: usize = budget(option_env!("SHARED_FILE_PAGES"), 0, u16::MAX as usize);
// Internal MAP_TMPFS mode, distinct from shared permission bits.
pub const PRIVATE_SNAPSHOT: u64 = 1 << 32;
const PATH_BYTES: usize = 256;
const FILE_REFS: usize = FILE_PAGES.div_ceil(SOCKET_ENDPOINTS);
#[repr(C, align(4096))]
pub struct Page {
    published: AtomicU32,
    acknowledged: AtomicU32,
    interrupted: AtomicU64, // valid bit and generation of one interrupted blocking read
    length: AtomicU32,
    payload: [AtomicU8; MAX_FRAME],
    pub canary: AtomicU8,
    pub writer_closed: AtomicU8,
    pub waiting_for_reply: AtomicU8,
    // Only the monitor writes these fields on the socket call page.
    pub file_table: Published<AtomicU8>,
    pub inherited_pid: AtomicU32, // reply page: file descriptors installed by the kernel
    pub worker_program: Published<AtomicU32>, // one-based executable grant, zero before exec
    pub service_generation: Published<AtomicU32>, // primary call page: new supervised prefork process
    pub exited_generation: Published<AtomicU32>, // primary call page: release this process's file table after fork inheritance
    pub fork_generation: Published<AtomicU32>, // published before parent or child returns to userspace
    pub vfork_generation: Published<AtomicU32>, // child borrowing this process address space, including its exec phase
    packages: PackageShard,
    pub fork_parent_table: Published<AtomicU8>,
    // Length-prefixed working directory on worker replies.
    working_directory: [AtomicU8; PATH_BYTES],
    pub mapped_files: [AtomicU16; FILE_REFS],
    pub realtime_ms: AtomicU64, // Service wall clock, published on endpoint zero.
    pub monotonic_ms: AtomicU64, // Monitor-written while waiting for readiness or an outbound connection.
}
const _: () = assert!(core::mem::size_of::<Page>() == 4096);
impl Page {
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
            mapped_files: [const { AtomicU16::new(0) }; FILE_REFS],
            published: AtomicU32::new(0),
            acknowledged: AtomicU32::new(0),
            interrupted: AtomicU64::new(0),
            length: AtomicU32::new(0),
            payload: [const { AtomicU8::new(0) }; MAX_FRAME],
            canary: AtomicU8::new(0),
            writer_closed: AtomicU8::new(0),
            waiting_for_reply: AtomicU8::new(0),
            file_table: Published::new(AtomicU8::new(u8::MAX)),
            inherited_pid: AtomicU32::new(0),
            worker_program: Published::new(AtomicU32::new(0)),
            fork_parent_table: Published::new(AtomicU8::new(0)),
            service_generation: Published::new(AtomicU32::new(0)),
            exited_generation: Published::new(AtomicU32::new(0)),
            fork_generation: Published::new(AtomicU32::new(0)),
            vfork_generation: Published::new(AtomicU32::new(0)),
            packages: PackageShard::new(),
            realtime_ms: AtomicU64::new(0),
            monotonic_ms: AtomicU64::new(0),
        }
    }
}
#[test]
fn worker_reply_replaces_the_entire_working_directory() {
    let page = Page::empty();
    let mut out = [0; 255];
    for path in [b"/first/child".as_slice(), b"/", &[b'x'; 255]] {
        page.publish_exec_cwd(path);
        assert_eq!(page.exec_cwd(&mut out), path);
    }
    page.publish_exec_cwd(&[b'x'; 256]);
    assert!(page.exec_cwd(&mut out).is_empty());
}

#[path = "rpc_endpoint.rs"]
mod rpc_endpoint;
pub use rpc_endpoint::{Endpoint, Received};
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mounted_file_budget_preserves_defaults_and_accepts_explicit_limits() {
        assert_eq!(tmpfs_slots(None), 192);
        assert_eq!(tmpfs_slots(Some("")), 192);
        assert_eq!(tmpfs_slots(Some("32")), 32);
        assert_eq!(tmpfs_slots(Some("384")), 384);
    }

    #[test]
    #[should_panic(expected = "requested resource exceeds capacity")]
    fn mounted_file_budget_rejects_oversized_tables() {
        tmpfs_slots(Some("385"));
    }

    #[test]
    fn an_early_reply_prevents_parking_and_a_late_reply_requests_a_bell() {
        for early in [true, false] {
            let (call, reply) = (Page::empty(), Page::empty());
            let client = Endpoint { outbound: Direction::SocketCall, own: &call, peer: &reply };
            let kernel = Endpoint { outbound: Direction::SocketReturn, own: &reply, peer: &call };
            if early {
                assert!(kernel.send(&[0;8]));
                assert!(!kernel.peer_armed());
                assert!(!client.arm_for_reply());
                assert!(!kernel.peer_armed());
            } else {
                assert!(client.arm_for_reply());
                assert!(kernel.send(&[0;8]));
                assert!(kernel.peer_armed());
            }
            assert_eq!(client.receive(&mut [0;8]), Received::Message(8));
        }
    }
    #[test]
    fn receiver_bounds_untrusted_lengths_and_handles_counter_wrap() {
        let (own, peer) = (Page::empty(), Page::empty());
        let endpoint = Endpoint {
            outbound: Direction::Request,
            own: &own,
            peer: &peer,
        };
        let mut dst = [9; 12];
        peer.length.store(u32::MAX, Relaxed);
        peer.published.store(1, Release);
        assert_eq!(endpoint.receive(&mut dst), Received::Invalid);
        assert_eq!(dst, [9; 12]);
        assert_eq!(endpoint.receive(&mut dst), Received::Empty);
        peer.length.store(12, Relaxed);
        peer.published.store(u32::MAX, Release);
        assert_eq!(endpoint.receive(&mut dst), Received::Invalid);
        peer.published.store(0, Release);
        assert_eq!(endpoint.receive(&mut dst), Received::Message(12));
        assert_eq!(dst, [0; 12]);
    }
    #[test]
    fn each_direction_enforces_its_wire_size() {
        for (dir, lo, hi) in [
            (Direction::Request, 14, 14),
            (Direction::Response, 12, 12),
            (Direction::Tx, 14, 2048),
            (Direction::Rx, 20, 2054),
            (Direction::SocketCall, 32, 32 + super::SOCKET_PAYLOAD),
            (Direction::SocketReturn, 8, 8 + super::SOCKET_PAYLOAD),
        ] {
            for size in 0..=2055 {
                assert_eq!(dir.permits(size), (lo..=hi).contains(&size));
            }
        }
    }
}

#[test]
fn both_socket_directions_use_the_monitor_published_call_page() {
    let call = Page::empty();
    let reply = Page::empty();
    let client = Endpoint { own: &call, peer: &reply, outbound: Direction::SocketCall };
    let service = Endpoint { own: &reply, peer: &call, outbound: Direction::SocketReturn };
    assert!(core::ptr::eq(client.socket_control(), &call));
    assert!(core::ptr::eq(service.socket_control(), &call));
}


#[test]
fn reply_binding_rejects_another_process_mailbox_in_the_same_bank() {
    let roles = [Role::Linux, Role::Shell];
    assert!(Role::Linux.accepts_reply(0, 0, &roles));
    assert!(!Role::Linux.accepts_reply(1, 0, &roles));
    let shell = Role::Shell.primary_socket_slot().unwrap();
    assert!(!Role::Linux.accepts_reply(shell, shell, &roles));
    assert!(!Role::Shell.accepts_reply(0, 0, &roles));
    assert!(Role::Shell.accepts_reply(shell, 0, &roles));
}

#[test]
fn leased_peer_mailboxes_exclude_all_process_leaders() {
    if !PEER_FORK { return; }
    assert!(THREAD_POOL_ENDPOINTS.iter().copied().eq(1..=THREAD_POOL_LIMIT));
    for leader in core::iter::once(0).chain((0..BANK_WORKERS).map(worker_mailbox)) {
        assert!(!THREAD_POOL_ENDPOINTS.contains(&leader));
    }
    for slot in 1..=THREAD_POOL_LIMIT {
        assert!(slot < PEER_THREAD_SLOTS);
        assert!(!Role::PeerProcess.accepts_reply(slot, 0, &[]));
    }
}

#[test]
fn primary_threads_never_receive_exec_replies() {
    if !CONTAINER_PROCESS { return; }
    let roles = [Role::Linux, Role::ExecChild];
    let mut used = [false; PRIMARY_ENDPOINTS];
    used[exec_thread_mailbox(0)] = true;
    for lane in 0..primary_socket_capacity(&roles) {
        let mailbox = primary_thread_mailbox(lane);
        assert!(!used[mailbox]);
        used[mailbox] = true;
        assert!(Role::Linux.accepts_reply(mailbox, lane, &roles));
        assert!(!Role::Linux.accepts_reply(exec_thread_mailbox(0), lane, &roles));
    }
}
