#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Guest memory model: per-VM RAM, EPT construction, guest page tables, endpoint bank and shared regions, and checked copies in and out of guest memory.
// Note: the monitor still owns process page tables here; see the README for the plan to move them into the shim.
// Each guest owns its RAM. StreamEndpoints and explicitly inherited shared mappings may alias.
use crate::guest_memory_layout::ProcessBinding;
use super::{guest_memory_layout::ComponentKind, v8_code_range_reservation};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering::Relaxed};

mod clock_slots;
mod page_entries;
mod file_mappings;
mod free_pages;
mod shared_mappings;
mod reservations;
mod sparse_pages;
use sparse_pages::Sparse;
use page_entries::{AtomicLeaf, EptDirectory, EptLeaf, GuestPage, OwnedPage, Perms};

pub mod workload { include!(env!("WORKLOAD_FILES")); }
mod command_line;
pub(super) use command_line::CommandLine;
mod page_table;
pub use page_table::{PageTable, PAGE};
pub const ENTRY: usize = 0x10_0000;
use super::guest_memory_layout::{RpcDirection, RpcPage, RPC_ENDPOINT_COUNT};
use super::guest_memory_layout::local_stream::StreamEndpoints;
/// A point-to-point Ethernet grant. Each service writes its transmit page and
/// reads the other end's transmit page. Neither end receives a physical NIC.
pub struct EthernetPair([RpcPage; 2], super::guest_memory_layout::shared_region::RegionControl, [StreamEndpoints; 2]);
impl EthernetPair {
    pub const fn new() -> Self { Self([const { RpcPage::empty() }; 2], super::guest_memory_layout::shared_region::RegionControl::pair(), [const { StreamEndpoints::empty() }; 2]) }
}
#[derive(Clone, Copy)]
pub enum EthernetEnd { First, Second }
const COMMAND_SLOTS: usize = if super::guest_memory_layout::PEER_FORK { super::guest_memory_layout::BANK_WORKERS } else { 0 };
pub struct EndpointBank {
    pub(super) worker_commands: [super::monitor_lock::MonitorLock<CommandLine>; COMMAND_SLOTS],
    // PublishedValue once by the owning service before any client starts.
    file_data: super::monitor_lock::MonitorLock<Option<&'static [AtomicU8]>>,
    ethernet: Option<(&'static EthernetPair, EthernetEnd)>,
    loopback: Option<&'static EthernetPair>,
    upstream_link: Option<&'static EthernetPair>,
    pages: [RpcPage; RPC_ENDPOINT_COUNT],
    clock_slots: clock_slots::ClockSlots<{ clock_slots::words(super::guest_memory_layout::SOCKET_ENDPOINTS) }>,
}
static DEPLOYMENT_ETHERNET: EthernetPair = EthernetPair::new();
pub(super) static PEER_ENDPOINTS: EndpointBank = EndpointBank::with_ethernet(&DEPLOYMENT_ETHERNET, EthernetEnd::Second);
static SECOND_LINK: EthernetPair = EthernetPair::new();
pub(super) static SECOND_ENDPOINTS: EndpointBank = EndpointBank::with_ethernet(&SECOND_LINK, EthernetEnd::Second);
static LOOPBACK_LINK: EthernetPair = EthernetPair::new();
pub(super) static FOURTH_ENDPOINTS: EndpointBank = if super::guest_memory_layout::LOOPBACK_SERVICE {
    EndpointBank::with_ethernet(&LOOPBACK_LINK, EthernetEnd::Second)
} else { EndpointBank::with_ethernet(&SECOND_LINK, EthernetEnd::First) };
pub(super) const PROCESS_BANKS: &[&EndpointBank] = if super::guest_memory_layout::FOURTH_SERVICE {
    &[&SECOND_ENDPOINTS, &FOURTH_ENDPOINTS]
} else if super::guest_memory_layout::SECOND_SERVICE { &[&SECOND_ENDPOINTS] } else { &[] };
const _: () = assert!(PROCESS_BANKS.len() == super::guest_memory_layout::PROCESS_SLOTS.len());

pub(super) static PRIMARY_ENDPOINTS: EndpointBank = if super::guest_memory_layout::SECOND_SERVICE && !super::guest_memory_layout::PAIR_COPY {
    EndpointBank {
        loopback: if super::guest_memory_layout::LOOPBACK_SERVICE { Some(&LOOPBACK_LINK) } else { None },
        ..EndpointBank::with_streams(&DEPLOYMENT_ETHERNET, &SECOND_LINK)
    }
} else if super::guest_memory_layout::PRIVATE_ETHERNET {
    EndpointBank::with_ethernet(&DEPLOYMENT_ETHERNET, EthernetEnd::First)
} else { EndpointBank::new() };

impl EndpointBank {
    // Select stack and storage budgets from the same service identity.
    // A replica runs the primary image with fresh backing of its own.
    pub(super) fn storage_budget(&self) -> (Option<&'static str>, Option<&'static str>) {
        if core::ptr::eq(self, &PEER_ENDPOINTS) {
            (option_env!("PEER_TMPFS_PATH"), option_env!("PEER_TMPFS_MIB"))
        } else if core::ptr::eq(self, &PRIMARY_ENDPOINTS)
            || super::guest_memory_layout::PAIR_COPY && core::ptr::eq(self, &FOURTH_ENDPOINTS) {
            (option_env!("WORKLOAD_TMPFS_PATH"), option_env!("WORKLOAD_TMPFS_MIB"))
        } else if super::guest_memory_layout::LOOPBACK_SERVICE && core::ptr::eq(self, &FOURTH_ENDPOINTS) {
            (option_env!("LOOPBACK_TMPFS_PATH"), option_env!("LOOPBACK_TMPFS_MIB"))
        } else { (None, None) }
    }

    pub const fn new() -> Self {
        Self {
            worker_commands: [const { super::monitor_lock::MonitorLock::new(CommandLine::new()) }; COMMAND_SLOTS],
            file_data: super::monitor_lock::MonitorLock::new(None),
            ethernet: None, loopback: None, upstream_link: None,
            pages: [const { RpcPage::empty() }; RPC_ENDPOINT_COUNT],
            clock_slots: clock_slots::ClockSlots::new(),
        }
    }

    pub const fn with_ethernet(pair: &'static EthernetPair, end: EthernetEnd) -> Self {
        Self { ethernet: Some((pair, end)), ..Self::new() }
    }

    // Only the client receives two grants. Both servers use their ordinary
    // Tx/Rx pages, and neither can map the other server's connection.
    pub const fn with_streams(first: &'static EthernetPair, second: &'static EthernetPair) -> Self {
        Self { upstream_link: Some(second), ..Self::with_ethernet(first, EthernetEnd::First) }
    }

    fn process_slots(&self) -> Option<&'static super::guest_memory_layout::ProcessSlots> {
        let index = PROCESS_BANKS.iter().position(|&bank| core::ptr::eq(self, bank))?;
        super::guest_memory_layout::PROCESS_SLOTS.get(index)
    }

    /// Translate a manager endpoint number only within the receiving container's grant.
    pub fn reply_slot(&self, endpoint_index: usize) -> Option<usize> {
        if let Some(slots) = self.process_slots() {
            slots.local(endpoint_index)
        } else if core::ptr::eq(self, &PEER_ENDPOINTS) {
            endpoint_index.checked_sub(super::guest_memory_layout::SOCKET_ENDPOINTS)
                .filter(|&local_index| local_index < super::guest_memory_layout::PEER_ENDPOINTS)
        } else if core::ptr::eq(self, &PRIMARY_ENDPOINTS) && endpoint_index < super::guest_memory_layout::PRIMARY_ENDPOINTS {
            Some(endpoint_index)
        } else { None }
    }

    fn grant(&self, grant_index: usize) -> Option<(&'static EthernetPair, EthernetEnd)> {
        match grant_index {
            0 => self.ethernet,
            1 => Some((self.upstream_link?, EthernetEnd::First)),
            2 => Some((self.loopback?, EthernetEnd::First)),
            _ => None,
        }
    }

    fn stream_endpoints(&self, grant: usize, peer: bool) -> Option<&'static StreamEndpoints> {
        let (pair, end) = self.grant(grant)?;
        Some(&pair.2[end as usize ^ peer as usize])
    }

    pub fn close_ethernet(&self) {
        for grant_index in 0..3 {
            if let Some((pair, end)) = self.grant(grant_index) {
                pair.1.depart(end as u32);
            }
        }
    }

    fn guest_page(&self, role: ComponentKind, direction: RpcDirection, page_index: usize) -> Option<&RpcPage> {
        // Private services never use the demo app/web protocol. Only the primary
        // service can substitute granted streams at these virtual addresses.
        if role == ComponentKind::Service {
            let grant = match direction {
                RpcDirection::Request | RpcDirection::Response => self.loopback,
                RpcDirection::AuxiliaryRequest | RpcDirection::AuxiliaryResponse => self.upstream_link,
                _ => None,
            };
            if let Some(pair) = grant {
                if page_index != 0 { return None; }
                return pair.0.get(matches!(direction, RpcDirection::Response | RpcDirection::AuxiliaryResponse) as usize);
            }
        }
        if let Some((pair, end)) = self.ethernet {
            if role == ComponentKind::Service && matches!(direction, RpcDirection::Tx | RpcDirection::Rx) {
                if page_index != 0 { return None; }
                let transmit = matches!(end, EthernetEnd::Second) as usize;
                return pair.0.get(transmit ^ matches!(direction, RpcDirection::Rx) as usize);
            }
        }
        self.page(direction, page_index)
    }

    fn page(&self, direction: RpcDirection, page_index: usize) -> Option<&RpcPage> {
        if page_index >= direction.pages() { return None; }
        self.pages.get(direction.index() + page_index)
    }

    pub fn set_clock(&self, endpoint_index: usize, enabled: bool) {
        if endpoint_index >= super::guest_memory_layout::SOCKET_ENDPOINTS { return; }
        self.clock_slots.set(endpoint_index, enabled);
    }

    pub fn advance_clocks(&self, ms: u64) {
        // Reuse the vDSO sample. No timestamp work on the syscall path.
        if let Some(endpoint) = self.socket_endpoint(0) {
            endpoint.socket_control().realtime_ms.store(CLOCK.realtime_ms.load(Relaxed), Relaxed);
        }
        self.clock_slots.visit(|endpoint_index| {
            if let Some(endpoint) = self.socket_endpoint(endpoint_index) { endpoint.socket_control().monotonic_ms.fetch_max(ms, Relaxed); }
        });
    }

    pub fn read_command(&self, pid: u32, offset: usize, out: &mut [u8]) -> Option<usize> {
        use super::guest_memory_layout::{EXEC_GENERATION, worker_endpoint_index};
        super::guest_memory_layout::command_index(pid)?;
        self.worker_commands.iter().enumerate().find_map(|(worker, command_lock)| {
            let generation = &self.socket_endpoint(worker_endpoint_index(worker))?.socket_control().fork_generation;
            if generation.load(core::sync::atomic::Ordering::Acquire) != (pid | EXEC_GENERATION) { return None; }
            command_lock.wait(|cmd| cmd.read(pid, offset, out))
        })
    }

    pub fn packages(&self) -> super::guest_memory_layout::PackageSlots<'_> {
        super::guest_memory_layout::PackageSlots::replies(&self.pages[RpcDirection::SocketReturn.index()..])
    }

    pub fn socket_endpoint(&self, endpoint_index: usize) -> Option<super::guest_memory_layout::RpcEndpoint<'_>> {
        Some(super::guest_memory_layout::RpcEndpoint {
            outbound: RpcDirection::SocketCall,
            own: self.page(RpcDirection::SocketCall, endpoint_index)?,
            peer: self.page(RpcDirection::SocketReturn, endpoint_index)?,
        })
    }
}
const SERVICE_FILE_STORAGE: usize = 0x1a_0000;
const _: () = {
    use super::resource_manager_calls::{PAGE_SLOTS, PAGE_WINDOW};
    assert!(super::guest_memory_layout::SERVICE_INDEX_BASE == PAGE_WINDOW + PAGE_SLOTS * PAGE);
};
pub const DMA: usize = super::guest_memory_layout::DMA_BASE;
pub const STACK_TOP: usize = 0x20_0000;
const SOCKET_TABLE: usize = 0x9000;
const _: () = assert!(super::guest_memory_layout::SOCKET_BASE == STACK_TOP
    && STACK_TOP + 2 * super::guest_memory_layout::SOCKET_ENDPOINTS * PAGE <= HIGH_BASE
    && SOCKET_TABLE + PAGE < super::guest_memory_layout::SERVICE_LIBRARY_BASE);
use super::guest_memory_layout::{LARGE_SERVICE_STACK, SERVICE_STACK_BYTES};
#[allow(dead_code)]
#[cfg(test)]
#[path = "../linux_abi/guest_page_tables.rs"]
pub mod guest_page_tables;
#[cfg(not(test))]
pub use toy_linux_abi::guest_page_tables;
#[cfg(test)]
#[path = "../abi/launch_packet_limits.rs"]
pub mod launch_packet_limits;
#[cfg(not(test))]
pub use toy_abi::launch_packet_limits;
pub const BOOT_ROOT: usize = guest_page_tables::PROCESS_ROOT;
use super::shim_local_syscalls;
pub use shim_local_syscalls::SHIM_ENTRY;
pub const SHIM_STACK_TOP: usize = SHIM_ENTRY + 2 * PAGE;
#[repr(C, align(4096))]
struct SharedCode([u8; 5 * PAGE]);
static SHIM: SharedCode = SharedCode(*include_bytes!(env!("SHIM_IMAGE")));

pub const GDT: usize = 0x4000;
const TSS: usize = 0x5000;
const TSS_BYTES: usize = 104;
// Keep each hardware task-state segment 16-byte aligned.
const TSS_STRIDE: usize = TSS_BYTES.next_multiple_of(16);
// Reserve the first KiB for GDT descriptors.
const EXTRA_TSS: usize = GDT + 1024;
const PRIMARY_TSS_SLOTS: usize = PAGE / TSS_STRIDE;
const TSS_CAPACITY: usize = PRIMARY_TSS_SLOTS + (TSS - EXTRA_TSS) / TSS_STRIDE;
const _: () = assert!(EXTRA_TSS % 16 == 0 && super::guest_memory_layout::THREAD_CONTEXT_LIMIT <= TSS_CAPACITY);
const FIRST_TSS_SELECTOR: usize = 5 * 8;
use shim_local_syscalls::VDSO;
use super::shim_local_syscalls::{ClockPage, CLOCK_PAGE};
const _: () = assert!(CLOCK_PAGE == SHIM_ENTRY + size_of::<SharedCode>());
const TRAP_STACK_BASE: usize = VDSO + PAGE;

static CLOCK: ClockPage = ClockPage::new();
#[repr(C, align(4096))]
struct Vdso([u8; PAGE]);
static VDSO_CODE: Vdso = Vdso(*include_bytes!(concat!(env!("SHIM_IMAGE"), ".vdso")));

// Only core zero publishes. Each clock is a complete aligned snapshot.
pub(super) fn publish_clock(ms: u64) {
    CLOCK.monotonic_ms.store(ms, Relaxed);
    if let Some((seconds, ns)) = crate::tsc_ticks::clock(0) {
        CLOCK.realtime_ms.store(seconds * 1000 + ns / 1_000_000, Relaxed);
    }
}

pub use super::shim_local_syscalls::SIGNAL_ACTIONS;
// Process-wide supervisor state, copied along with signal dispositions on fork.
pub const SESSION_LEADER: usize = SIGNAL_ACTIONS + size_of::<shim_local_syscalls::SignalDispositions>();
const _: () = assert!(SESSION_LEADER + 8 <= SIGNAL_ACTIONS + PAGE);
// Worker contexts beyond the shim prefix use a separate supervisor-only bank.
const PREFIX_STACKS: usize = (SIGNAL_ACTIONS - TRAP_STACK_BASE) / (2 * PAGE);
// A large peer uses the top of its private bank for trap stacks. Exclude
// these supervisor pages from ELF loading, heap grants and fork copies.
const LOW_STACK_BASE: usize = super::guest_memory_layout::TEST_REPORT + PAGE;
const HIGH_TRAP_STACKS: bool = LOW_STACK_BASE + EXTRA_STACK_BYTES > super::resource_manager_calls::PAGE_WINDOW;
const EXTRA_STACK_BYTES: usize = super::guest_memory_layout::MAX_THREAD_CONTEXTS.saturating_sub(PREFIX_STACKS) * 2 * PAGE;
// High stacks must end at the current bank's limit. A sibling with a
// larger address space cannot determine a smaller process's supervisor addresses.
const fn extra_stacks(limit: usize) -> core::ops::Range<usize> {
    let base = if HIGH_TRAP_STACKS { limit - EXTRA_STACK_BYTES } else { LOW_STACK_BASE };
    base..base + EXTRA_STACK_BYTES
}
const _: () = assert!(super::guest_memory_layout::MAX_THREAD_CONTEXTS <= TSS_CAPACITY
    && FIRST_TSS_SELECTOR + super::guest_memory_layout::MAX_THREAD_CONTEXTS * 16 <= EXTRA_TSS - GDT
    && (EXTRA_STACK_BYTES == 0 || super::guest_memory_layout::RPC_ENDPOINT_END <= extra_stacks(LINUX_END).start)
    && (HIGH_TRAP_STACKS || extra_stacks(LINUX_END).end <= super::resource_manager_calls::PAGE_WINDOW)
    && SIGNAL_ACTIONS + PAGE <= LINUX_USER_START
    && size_of::<super::shim_local_syscalls::SignalAction>() * super::shim_local_syscalls::SIGNAL_COUNT <= PAGE);
pub fn tss_address(thread_index: usize) -> usize {
    if thread_index < PRIMARY_TSS_SLOTS { TSS + thread_index * TSS_STRIDE }
    else { EXTRA_TSS + (thread_index - PRIMARY_TSS_SLOTS) * TSS_STRIDE }
}

#[test]
fn thread_task_segments_fit_between_descriptor_and_leaf_tables() {
    let mut segments: Vec<_> = (0..TSS_CAPACITY).map(|thread_index| {
        let start = tss_address(thread_index);
        start..start + TSS_BYTES
    }).collect();
    segments.sort_by_key(|segment| segment.start);
    assert!(segments.iter().all(|s| s.start % 16 == 0));
    assert!(segments.first().unwrap().start >= EXTRA_TSS);
    assert!(segments.last().unwrap().end <= guest_page_tables::FIRST_USER_TABLE);
    assert!(segments.windows(2).all(|pair| pair[0].end <= pair[1].start));
}
pub fn tss_selector(thread_index: usize) -> usize { FIRST_TSS_SELECTOR + thread_index * 16 }
impl GuestRam {
    pub(super) fn extra_stacks(&self) -> core::ops::Range<usize> {
        extra_stacks(self.limit())
    }
    // Reserve a 16-byte aligned header above the hardware interrupt frame.
    pub fn shim_context(&self, thread_index: usize) -> usize { self.trap_stack_top(thread_index) - core::mem::size_of::<super::shim_local_syscalls::ThreadContext>() }
    pub fn process_ids_slot(&self, thread_index: usize) -> usize {
        self.shim_context(thread_index) + core::mem::offset_of!(super::shim_local_syscalls::ThreadContext, pid)
    }
    pub fn clear_tid_slot(&self, thread_index: usize) -> usize {
        self.shim_context(thread_index) + core::mem::offset_of!(super::shim_local_syscalls::ThreadContext, clear_tid)
    }
    pub fn signal_mask_slot(&self, thread_index: usize) -> usize {
        self.shim_context(thread_index) + core::mem::offset_of!(super::shim_local_syscalls::ThreadContext, signal_mask)
    }
    fn trap_stack_top(&self, thread_index: usize) -> usize {
        if thread_index < PREFIX_STACKS { TRAP_STACK_BASE + (thread_index + 1) * 2 * PAGE }
        else { self.extra_stacks().start + (thread_index - PREFIX_STACKS + 1) * 2 * PAGE }
    }
}
fn context_count(role: ComponentKind, ram: &GuestRam) -> usize {
    match role {
        ComponentKind::Process(ProcessBinding::Application) => super::guest_memory_layout::PRIMARY_THREADS,
        ComponentKind::Process(ProcessBinding::Peer) => super::guest_memory_layout::PEER_THREAD_SLOTS,
        ComponentKind::Process(ProcessBinding::Upstream) => ram.endpoint_bank().process_slots().map_or(0, |slots| slots.threads),
        ComponentKind::Process(ProcessBinding::ExecGroup) => super::guest_memory_layout::EXEC_THREADS,
        ComponentKind::Process(ProcessBinding::ForkGroup) => super::guest_memory_layout::CORE_THREADS,
        ComponentKind::Process(ProcessBinding::ForkVm(_)) => super::guest_memory_layout::MAX_THREAD_CONTEXTS,
        _ => 1,
    }
}

// The low 2 MiB retain the original layout. Only the Linux task gets private
// backing above 4 MiB for conventional static x86-64 Linux executables.
// Large process page tables and shim stacks can extend past the native
// guest entry point. Keep the whole prefix supervisor-only for Linux.
pub const LINUX_USER_START: usize = if shim_local_syscalls::PREFORK_MIB >= 512 { SIGNAL_ACTIONS + PAGE } else { ENTRY };
const _: () = assert!(LINUX_USER_START == shim_local_syscalls::COPY_START
    && LINUX_USER_START <= super::guest_memory_layout::BASE && shim_local_syscalls::COPY_END <= super::guest_memory_layout::BASE
    && GDT == 0x4000 && TSS + PAGE <= 1 << 16);
// The initial stack grows down within the private low bank. Keep the
// grant window and a guard page below even the largest requested stack.
// The default reserves 16 pages for strings plus the original 26 pages for
// the launch header, fixed ELF page and downward-growing runtime stack.
pub(super) const LINUX_STACK_BYTES: usize = super::guest_memory_layout::budget(
    option_env!("INITIAL_STACK_PAGES"), 42, STACK_TOP / PAGE,
) * PAGE;
const _: () = assert!(STACK_TOP - LINUX_STACK_BYTES <= launch_packet_limits::STACK_COPY_START
    && launch_packet_limits::STACK_COPY_START < launch_packet_limits::INITIAL_STACK_END && launch_packet_limits::INITIAL_STACK_END <= STACK_TOP &&
    STACK_TOP - LINUX_STACK_BYTES >= super::resource_manager_calls::PAGE_WINDOW
        + (super::resource_manager_calls::PAGE_SLOTS + 1) * PAGE);
const _: () = assert!(super::guest_memory_layout::TEST_REPORT < super::resource_manager_calls::PAGE_WINDOW ||
    (super::guest_memory_layout::TEST_REPORT >= super::resource_manager_calls::PAGE_WINDOW + super::resource_manager_calls::PAGE_SLOTS * PAGE &&
     super::guest_memory_layout::TEST_REPORT + PAGE <= STACK_TOP - LINUX_STACK_BYTES));
// The fixed-address ELF exception begins beyond the entire IPC window.
const _: () = assert!(launch_packet_limits::INITIAL_STACK_END >= super::guest_memory_layout::RPC_ENDPOINT_END);
const HIGH_BASE: usize = 4 << 20;
// Passenger can start a fixed ELF whose PT_LOAD crosses the normal shared-mmap
// window. Its own bank backs those pages exclusively for that executable.
const BANK_BASE: usize = if super::guest_memory_layout::WORKER_VMS != 0 || super::guest_memory_layout::CONTAINER_PROCESS { STACK_TOP } else { HIGH_BASE };
const LIBRARY_BYTES: usize = include_bytes!(env!("PYTHON_ZIP")).len();
pub(super) static JIT_PUBLISH: AtomicU64 = AtomicU64::new(0);
pub(super) static JIT_REOPEN: AtomicU64 = AtomicU64::new(0);
pub const NODE: bool = matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"node")
    || matches!(env!("LINUX_MODE").as_bytes(), b"jit");
pub const LINUX_END: usize = if shim_local_syscalls::LARGE_PREFORK {
    assert!(super::guest_memory_layout::PREFORK || super::guest_memory_layout::PRIVATE_ETHERNET);
    shim_local_syscalls::PREFORK_MIB << 20
} else if NODE || super::guest_memory_layout::PREFORK || super::guest_memory_layout::PRIVATE_ETHERNET
    || matches!(env!("LINUX_MODE").as_bytes(), b"python-web") {
    // The second image has its own interpreter and imports, even when the primary is Redis.
    128 << 20
} else if super::guest_memory_layout::CONTAINER_PROCESS || matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"redis-server" | b"haproxy" | b"memcached") {
    64 << 20
} else if LIBRARY_BYTES == 0 {
    32 << 20
} else {
    48 << 20
};
// A private primary (including its exec VM) can use a smaller slice of
// its assigned bank. The guest page directories cover whole 2 MiB regions.
pub(super) const PRIMARY_END: usize = match option_env!("PRIMARY_MEMORY_MIB") {
    None => 128 << 20,
    Some(value) if value.is_empty() => 128 << 20,
    Some(value) => {
        let Ok(mib) = usize::from_str_radix(value, 10) else { panic!("invalid PRIMARY_MEMORY_MIB") };
        assert!(mib >= 128 && mib <= LINUX_END >> 20 && mib % 2 == 0);
        mib << 20
    }
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapBudget(usize);
impl HeapBudget {
    pub const FULL: Self = Self(LINUX_END - HIGH_BASE);
    pub fn pages(count: u32) -> Option<Self> {
        let bytes = (count as usize).checked_mul(PAGE)?;
        (bytes <= Self::FULL.0).then_some(Self(bytes))
    }
}

const JIT_BYTES: usize = if NODE { v8_code_range_reservation::BACKED } else { 0 };
// One guest page table covers the entire physically backed code window.
const JIT_PT: usize = 0x50000;
const USER_PTE: u64 = 0x67; // present, writable, user, accessed, dirty
const STAGING_PTE: u64 = USER_PTE | (1 << 9); // software-owned marker

pub(super) fn guest_pte_address(addr: usize) -> usize {
    guest_leaf_table(addr / STACK_TOP) + (addr % STACK_TOP / PAGE) * size_of::<u64>()
}
const fn guest_leaf_table(bank: usize) -> usize {
    guest_page_tables::leaf_table(guest_page_tables::FIRST_USER_TABLE, bank)
}
const fn low_leaf_end(banks: usize) -> usize {
    let count = if banks > guest_page_tables::LOW_LEAF_BANKS { guest_page_tables::LOW_LEAF_BANKS } else { banks };
    guest_page_tables::FIRST_USER_TABLE + count * PAGE
}
const LEAF_TABLE_END: usize = low_leaf_end(LINUX_END / STACK_TOP);
const _: () = if LINUX_END / STACK_TOP > guest_page_tables::LOW_LEAF_BANKS {
    let upper_end = if LINUX_END / STACK_TOP > 512 { guest_page_tables::SECOND_PD + PAGE } else { guest_leaf_table(LINUX_END / STACK_TOP) };
    assert!(upper_end <= LINUX_END && (!HIGH_TRAP_STACKS || upper_end <= extra_stacks(LINUX_END).start));
};
const _: () = assert!(LEAF_TABLE_END <= SHIM_ENTRY && (!NODE || LEAF_TABLE_END <= JIT_PT));
const FILE_BANKS: usize = if workload::FILES.is_empty() { 0 } else { LINUX_END / STACK_TOP };
// Storage grants can span two GiB. The executable aliases for a large
// process may require a third directory even though its own RAM fits in two.
const EPT_DIRECTORIES: usize = {
    let count = (LINUX_END / STACK_TOP + FILE_BANKS).div_ceil(512);
    if count < 2 { 2 } else { count }
};
const _: () = assert!(LINUX_END / STACK_TOP + FILE_BANKS <= 512 * EPT_DIRECTORIES);
const _: () = assert!(!NODE || LINUX_END / STACK_TOP + FILE_BANKS <= v8_code_range_reservation::BASE / STACK_TOP);

#[repr(C, align(4096))]
struct LeafTable([AtomicLeaf; 512]);
impl LeafTable {
    const fn empty() -> Self { Self([const { AtomicLeaf::empty() }; 512]) }
}

// Only the heap banks of an interpreted process use these EPT leaves.
struct FileViews {
    data: [LeafTable; FILE_BANKS],
    exec: [LeafTable; FILE_BANKS],
    active: AtomicBool,
}
impl FileViews {
    const fn new() -> Self {
        Self {
            data: [const { LeafTable::empty() }; FILE_BANKS],
            exec: [const { LeafTable::empty() }; FILE_BANKS],
            active: AtomicBool::new(false),
        }
    }

    fn inherit(&self, child: &GuestRam, page: usize, execute: bool) -> Option<()> {
        // Most of the heap has no executable alias in either process. Avoid
        // resolving (and locking) its backing bank just to store EMPTY again.
        if !execute && self.exec[page / STACK_TOP].0[page % STACK_TOP / PAGE].get() == EptLeaf::EMPTY {
            return Some(());
        }
        self.protect(page, OwnedPage::ram(child, page)?, execute);
        Some(())
    }

    fn protect(&self, page: usize, physical: OwnedPage, execute: bool) -> bool {
        let bank = page / STACK_TOP;
        let page_index = page % STACK_TOP / PAGE;
        let data = &self.data[bank].0[page_index];
        let exec = &self.exec[bank].0[page_index];

        let alias = if execute { physical.leaf(Perms::Execute) } else { EptLeaf::EMPTY };
        if exec.get() == alias { return false; }
        if execute {
            data.set(physical.leaf(Perms::Read));
            exec.set(physical.leaf(Perms::Execute));
        } else {
            exec.set(EptLeaf::EMPTY);
            data.set(physical.leaf(Perms::Write));
        }
        true
    }
}
// Reserve multi-process banks through UEFI. Even small banks exceed the
// EFI image size limit when multiplied by enough workers.
const FIRMWARE_BANKS: bool = super::guest_memory_layout::WORKER_VMS != 0 || super::guest_memory_layout::PRIVATE_ETHERNET;
const STATIC_BANK_BYTES: usize = if FIRMWARE_BANKS { 0 } else { LINUX_END - BANK_BASE };
#[cfg(not(test))]
pub(crate) fn reserve_worker_banks(mut allocate: impl FnMut(usize) -> Option<&'static mut [AtomicU8]>) -> Option<()> {
    if FIRMWARE_BANKS {
        for bank in &BANKS {
            let bytes = allocate(LINUX_END - BANK_BASE)?;
            if bytes.len() != LINUX_END - BANK_BASE || bytes.as_ptr() as usize % PAGE != 0 { return None; }
            bank.8.wait(|backing| if backing.is_some() { None } else { *backing = Some(bytes); Some(()) })?;
        }
    }
    Some(())
}
#[cfg(test)]
mod test_backing;
#[repr(C, align(4096))]
pub struct LinuxPages(
    #[cfg(not(test))] [AtomicU8; STATIC_BANK_BYTES],
    #[cfg(test)] test_backing::TestBacking,
    [AtomicU8; JIT_BYTES],
    AtomicUsize,
    FileViews,
    [LeafTable; if NODE { 2 } else { 0 }],
    file_mappings::FileMappings,
    [shared_mappings::Mappings; shared_mappings::ENABLED as usize],
    AtomicBool, // fixed executable owns the normally shared low range
    #[cfg(not(test))] super::monitor_lock::MonitorLock<Option<&'static mut [AtomicU8]>>,
);
const _: () = assert!(core::mem::offset_of!(LinuxPages, 1) % PAGE == 0);
fn clear_exclusive(bytes: &mut [AtomicU8]) {
    // Fixed-size assignments let the size-optimized UEFI build emit a
    // bulk clear even when the bank length is only known at runtime.
    let (pages, tail) = bytes.as_chunks_mut::<PAGE>();
    for page in pages {
        *page = const { [const { AtomicU8::new(0) }; PAGE] };
    }
    for byte in tail { *byte.get_mut() = 0; }
}

#[test]
fn exclusive_clear_covers_full_pages_and_preserves_neighbors() {
    let mut bytes = [const { AtomicU8::new(0xa5) }; 2 * PAGE + 2];
    for len in [0, 1, PAGE - 1, PAGE, PAGE + 1, 2 * PAGE] {
        clear_exclusive(&mut bytes[1..1 + len]);
        assert_eq!(bytes[0].load(Relaxed), 0xa5);
        assert_eq!(bytes[1 + len].load(Relaxed), 0xa5);
        assert!(bytes[1..1 + len].iter().all(|b| b.load(Relaxed) == 0));
    }
}

// Only a stopped image's private UEFI bank provides exclusive access.
// Keep the temporary page between locks, never a borrow of either bank.
enum PageTransfer<'a> {
    Read(&'a mut [u8; PAGE]),
    Write(&'a [u8; PAGE]),
}

impl PageTransfer<'_> {
    fn apply(self, bank: &mut [AtomicU8], addr: usize) -> Option<()> {
        if addr % PAGE != 0 { return None; }
        let offset = addr.checked_sub(BANK_BASE)?;
        let bytes = bank.get_mut(offset..offset.checked_add(PAGE)?)?;
        match self {
            Self::Read(out) => {
                for (dst, src) in out.iter_mut().zip(bytes) { *dst = *src.get_mut(); }
            }
            Self::Write(input) => {
                for (dst, src) in bytes.iter_mut().zip(input) { *dst.get_mut() = *src; }
            }
        }
        Some(())
    }
}

#[test]
fn stopped_page_transfer_checks_the_entire_bank_span() {
    let mut bank = [const { AtomicU8::new(0x55) }; 3 * PAGE - 1];
    let mut page = [0; PAGE];
    for (i, b) in page.iter_mut().enumerate() { *b = i as u8; }
    for bad in [BANK_BASE - PAGE, BANK_BASE + 1, BANK_BASE + 2 * PAGE, usize::MAX & !(PAGE - 1)] {
        assert!(PageTransfer::Write(&page).apply(&mut bank, bad).is_none());
    }
    assert!(bank.iter().all(|b| b.load(Relaxed) == 0x55));
    PageTransfer::Write(&page).apply(&mut bank, BANK_BASE + PAGE).unwrap();
    let mut copy = [0; PAGE];
    PageTransfer::Read(&mut copy).apply(&mut bank, BANK_BASE + PAGE).unwrap();
    assert_eq!(copy, page);
    assert!(bank[..PAGE].iter().chain(&bank[2 * PAGE..]).all(|b| b.load(Relaxed) == 0x55));
}

impl LinuxPages {
    // Keep shared views scoped to the bank lock.
    fn with_bytes<T>(&self, f: impl FnOnce(&[AtomicU8]) -> Option<T>) -> Option<T> {
        #[cfg(not(test))]
        if FIRMWARE_BANKS { return self.8.wait(|backing| f(backing.as_deref()?)); }
        f(&self.0[..])
    }

    // Only for stopped images or unmapped private pages. Validate the
    // entire span before clearing, then publish the PTEs after releasing it.
    fn clear_bytes(&self, start: usize, end: usize) -> Option<()> {
        let range = start.checked_sub(BANK_BASE)?..end.checked_sub(BANK_BASE)?;
        #[cfg(not(test))]
        if FIRMWARE_BANKS {
            return self.8.wait(|backing| {
                clear_exclusive(backing.as_deref_mut()?.get_mut(range)?);
                Some(())
            });
        }
        for byte in self.0.get(range)? { byte.store(0, Relaxed); }
        Some(())
    }

    pub const fn new() -> Self {
        Self(
            #[cfg(not(test))]
            [const { AtomicU8::new(0) }; STATIC_BANK_BYTES],
            #[cfg(test)]
            test_backing::TestBacking::new(),
            [const { AtomicU8::new(0) }; JIT_BYTES],
            AtomicUsize::new(0),
            FileViews::new(),
            [const { LeafTable::empty() }; if NODE { 2 } else { 0 }],
            file_mappings::FileMappings::new(),
            [const { shared_mappings::Mappings::empty() }; shared_mappings::ENABLED as usize],
            AtomicBool::new(false),
            #[cfg(not(test))] super::monitor_lock::MonitorLock::new(None),
        )
    }
}

pub const MEMORY_BANKS: usize = super::guest_memory_layout::ADDITIONAL_PROCESSES + super::guest_memory_layout::WORKER_VMS + super::guest_memory_layout::PRIVATE_ETHERNET as usize + 1 + (super::guest_memory_layout::FILE_RECOVERY_TEST || super::guest_memory_layout::EXEC_CHILD) as usize
    + (super::guest_memory_layout::FILE_RECOVERY_TEST || super::guest_memory_layout::PREFORK || matches!(env!("LINUX_EXECUTABLE").as_bytes(), b"dropbearmulti")) as usize;
static BANK_CLAIMED: [AtomicBool; MEMORY_BANKS] = [const { AtomicBool::new(false) }; MEMORY_BANKS];
static BANKS: [LinuxPages; MEMORY_BANKS] = [const { LinuxPages::new() }; MEMORY_BANKS];

pub type ImageFiles = &'static [(&'static str, &'static [u8])];
static PRIMARY_FILES: ImageFiles = workload::FILES;

#[derive(Clone, Copy)]
struct StorageGrant {
    data: &'static [AtomicU8],
    // Hardware leaf tables are built before publication and never guest-mapped.
    leaves: &'static [AtomicU8],
}
impl StorageGrant {
    fn filesystem(self) -> &'static [AtomicU8] {
        &self.data[SERVICE_STACK_BYTES..]
    }
    fn table(self, bank: usize) -> Option<&'static [AtomicU8]> {
        self.leaves.chunks_exact(PAGE).nth(bank.checked_sub(HIGH_BASE / STACK_TOP)?)
    }
}

#[repr(C, align(4096))]
pub struct GuestRam(
    [AtomicU8; STACK_TOP],
    [AtomicU8; LINUX_END / PAGE],
    AtomicUsize,
    AtomicUsize, // leased high-memory bank or usize::MAX
    AtomicUsize, // initial process break
    AtomicUsize, // current process break
    AtomicU64, // EPT generation for this VM, including native images
    AtomicUsize, // maximum heap bytes above the loaded image
    ImageFiles, // immutable filesystem assigned to this address space
    &'static EndpointBank, // IPC backing granted to this address space
    super::monitor_lock::MonitorLock<Option<StorageGrant>>, // private service filesystem grant
    super::monitor_lock::MonitorLock<Sparse>,
    #[cfg(test)] Option<&'static LinuxPages>, // independent backing for parallel test fixtures
);
const LINUX_SP: usize = launch_packet_limits::INITIAL_SP;
pub const BOOT_INFO: usize = SHIM_STACK_TOP - PAGE;
#[cfg(test)]
pub fn socket_endpoint(endpoint_index: usize) -> Option<super::guest_memory_layout::RpcEndpoint<'static>> {
    PRIMARY_ENDPOINTS.socket_endpoint(endpoint_index)
}
impl GuestRam {
    pub const fn new() -> Self { Self::with_image_files(PRIMARY_FILES) }
    pub const fn with_image_files(files: ImageFiles) -> Self {
        Self::with_endpoint_bank(files, &PRIMARY_ENDPOINTS)
    }
    pub const fn with_endpoint_bank(files: ImageFiles, endpoint_bank: &'static EndpointBank) -> Self {
        Self(
            [const { AtomicU8::new(0) }; STACK_TOP],
            [const { AtomicU8::new(0) }; LINUX_END / PAGE],
            AtomicUsize::new(0),
            AtomicUsize::new(usize::MAX),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicU64::new(0),
            AtomicUsize::new(LINUX_END),
            files,
            endpoint_bank,
            super::monitor_lock::MonitorLock::new(None),
            super::monitor_lock::MonitorLock::new(Sparse::EMPTY),
            #[cfg(test)] None,
        )
    }
    // A service with no filesystem quota still needs its own guarded stack.
    pub(super) fn reserve_service_memory(&self, allocate: impl FnOnce(usize) -> Option<&'static mut [AtomicU8]>) -> Option<()> {
        let (_, quota) = self.endpoint_bank().storage_budget();
        let quota = quota.filter(|s| !s.is_empty());
        self.reserve_storage(quota, allocate)?;
        if quota.is_some() { self.publish_file_data()?; }
        Some(())
    }
    pub(super) fn reserve_storage(&self, mib: Option<&str>, allocate: impl FnOnce(usize) -> Option<&'static mut [AtomicU8]>) -> Option<()> {
        let mib = match mib {
            Some(value) => value.parse::<usize>().ok().filter(|n| (1..=1500).contains(n))?,
            None if SERVICE_STACK_BYTES == 0 => return Some(()),
            None => 0,
        };
        // Each 4 KiB payload carries two index words. A whole MiB of payload
        // and its indexes together occupy a whole number of firmware pages.
        let bytes = SERVICE_STACK_BYTES + mib * 256 * (PAGE + 2 * core::mem::size_of::<usize>());
        self.10.wait(|storage| {
            if storage.is_some() { return None; }
            let total = bytes + bytes.div_ceil(STACK_TOP) * PAGE;
            let pages = allocate(total)?;
            if pages.len() != total || pages.as_ptr() as usize % PAGE != 0 { return None; }
            let (data, leaves) = pages.split_at_mut(bytes);
            for (page, entry) in data.chunks_exact(PAGE).zip(leaves.chunks_exact_mut(8)) {
                let bits = page.as_ptr() as u64 | WB | Perms::Write as u64;
                for (dst, byte) in entry.iter_mut().zip(bits.to_le_bytes()) { *dst.get_mut() = byte; }
            }
            for byte in &mut leaves[data.len() / PAGE * 8..] { *byte.get_mut() = 0; }
            *storage = Some(StorageGrant { data, leaves });
            Some(())
        })
    }
    // Called after the service and its clients have all detached. The
    // published tmpfs view excludes the private service stack.
    fn revoke_storage(&self) {
        let Some(grant) = self.10.wait(|storage| storage.take()) else { return; };
        self.endpoint_bank().file_data.wait(|data| {
            if data.is_some_and(|view| view.as_ptr() == grant.filesystem().as_ptr()) {
                *data = None;
            }
        });
        for byte in grant.leaves.iter().chain(grant.data) { byte.store(0, Relaxed); }
    }

    pub(super) fn publish_file_data(&self) -> Option<()> {
        let count = super::guest_memory_layout::FILE_PAGES;
        if count == 0 { return Some(()); }
        let grant = self.10.wait(|owner| *owner)?;
        if count >= grant.filesystem().len() / (PAGE + 16) { return Some(()); }
        self.endpoint_bank().file_data.wait(|data| {
            if data.is_some() { return None; }
            *data = Some(grant.filesystem().get(..count * PAGE)?);
            Some(())
        })
    }
    pub(super) fn map_tmpfs(&self, first: usize, len: usize, prot: u8) -> Result<usize, i32> {
        self.shared().ok_or(19)?.map_file(self, first, len, prot)
    }
    fn storage_segment(&self, role: ComponentKind, addr: usize, mem: usize, file_size: usize, flags: u32) -> Option<StorageGrant> {
        if role != ComponentKind::Service || addr != HIGH_BASE || file_size != 0 || flags != 6 { return None; }
        self.10.wait(|storage| storage.filter(|grant| grant.data.len() == mem))
    }
    pub fn endpoint_bank(&self) -> &'static EndpointBank { self.9 }
    pub fn image_files(&self) -> ImageFiles { self.8 }
    pub fn same_container_resources(&self, other: &Self) -> bool {
        core::ptr::eq(self.endpoint_bank(), other.endpoint_bank()) && core::ptr::eq(self.image_files(), other.image_files())
    }
    pub fn high(&self) -> Option<&'static LinuxPages> {
        #[cfg(test)]
        if self.12.is_some() { return self.12; }
        BANKS.get(self.3.load(core::sync::atomic::Ordering::Acquire))
    }
    // The manager consumes the bank's unique grant on successful assignment.
    pub fn assign_bank(&self, bank: usize) -> Option<()> {
        use core::sync::atomic::Ordering::{Acquire, Release};
        if self.high().is_some() { return None; }
        let claim = BANK_CLAIMED.get(bank)?;
        claim.compare_exchange(false, true, Acquire, Relaxed).ok()?;
        if self.3.compare_exchange(usize::MAX, bank, Release, Relaxed).is_err() {
            // Another grant won this VM. No mapping has exposed our bank.
            claim.store(false, Release);
            return None;
        }
        Some(())
    }
    #[cfg(test)]
    pub const fn with_linux_pages(high: &'static LinuxPages) -> Self {
        Self::with_test_image(high, PRIMARY_FILES)
    }
    #[cfg(test)]
    pub const fn with_test_image(high: &'static LinuxPages, files: ImageFiles) -> Self {
        Self::with_test_bank(high, files, &PRIMARY_ENDPOINTS)
    }
    #[cfg(test)]
    pub const fn with_test_bank(high: &'static LinuxPages, files: ImageFiles, endpoint_bank: &'static EndpointBank) -> Self {
        let mut ram = Self::with_endpoint_bank(files, endpoint_bank);
        ram.12 = Some(high);
        ram
    }
    pub fn reserve_code_range(&self, len: usize) -> Result<usize, i32> {
        let high = self.high().filter(|_| NODE).ok_or(12)?;
        let size = len.checked_next_multiple_of(PAGE).ok_or(12)?;
        if !(v8_code_range_reservation::BACKED..=v8_code_range_reservation::MAX_RESERVATION).contains(&size) {
            return Err(12);
        }
        high.2
            .compare_exchange(0, size, Relaxed, Relaxed)
            .map_err(|_| 12)?;
        Ok(v8_code_range_reservation::BASE)
    }
    pub fn release_code_range(&self, address: usize, len: usize) -> Result<(), i32> {
        let high = self.high().filter(|_| NODE).ok_or(22)?;
        let offset = address.checked_sub(v8_code_range_reservation::BASE).ok_or(22)?;
        let end = offset
            .checked_add(len.checked_next_multiple_of(PAGE).ok_or(22)?)
            .ok_or(22)?;
        if len == 0 || offset % PAGE != 0 || end != high.2.load(Relaxed) {
            return Err(22);
        }
        for i in (offset / PAGE)..(end.min(v8_code_range_reservation::BACKED) / PAGE) {
            self.set_code_pte(i, v8_code_range_reservation::PageState::Uncommitted);
        }
        high.2.store(offset, Relaxed);
        Ok(())
    }
    fn code_pte(&self, index: usize) -> u64 {
        let mut bytes = [0; 8];
        self.read(JIT_PT + index * 8, &mut bytes);
        u64::from_le_bytes(bytes)
    }
    pub fn prepare_code(&self, address: usize, len: usize, protection: u64) -> Result<(), i32> {
        let high = self.high().filter(|_| NODE).ok_or(22)?;
        let pages = v8_code_range_reservation::backed_pages(address, len).ok_or(12)?;
        if pages.end * PAGE > high.2.load(Relaxed) {
            return Err(12);
        }
        let state = v8_code_range_reservation::PageState::prepare(protection).ok_or(13)?;
        for i in pages {
            if self.code_pte(i) == 0 && state != v8_code_range_reservation::PageState::Uncommitted {
                for b in &high.1[i * PAGE..(i + 1) * PAGE] {
                    b.store(0, Relaxed);
                }
            }
            self.set_code_pte(i, state);
        }
        Ok(())
    }
    fn set_code_pte(&self, i: usize, state: v8_code_range_reservation::PageState) {
        let addr = v8_code_range_reservation::BASE + i * PAGE;
        // The user mapping and the sole active EPT leaf select the same view.
        // The guest cannot write its own page tables. The VM-wide rendezvous
        // stops its vCPUs; VPID and global PTEs are disabled.
        let pte = match state {
            v8_code_range_reservation::PageState::Uncommitted => 0,
            v8_code_range_reservation::PageState::Data => addr as u64 | USER_PTE,
            v8_code_range_reservation::PageState::Staging => addr as u64 | STAGING_PTE,
            v8_code_range_reservation::PageState::PublishedValue => (addr + v8_code_range_reservation::BACKED) as u64 | USER_PTE,
        };
        let Some(high) = self.high() else { return };
        if pte == self.code_pte(i) { return; }
        let [data, exec] = high.4.as_slice() else { return };
        let Some(backing) = OwnedPage::jit(self, i) else { return };
        // All sibling vCPUs are stopped. Revoke both aliases before granting one.
        if option_env!("LINUX_DIAGNOSTIC") == Some("1") {
            if state == v8_code_range_reservation::PageState::PublishedValue && data.0[i].get() != EptLeaf::EMPTY {
                JIT_PUBLISH.fetch_add(1, Relaxed);
            } else if matches!(state, v8_code_range_reservation::PageState::Staging | v8_code_range_reservation::PageState::Data)
                && exec.0[i].get() != EptLeaf::EMPTY {
                JIT_REOPEN.fetch_add(1, Relaxed);
            }
        }
        data.0[i].set(EptLeaf::EMPTY);
        exec.0[i].set(EptLeaf::EMPTY);
        match state {
            v8_code_range_reservation::PageState::Uncommitted => (),
            v8_code_range_reservation::PageState::PublishedValue => exec.0[i].set(backing.leaf(Perms::Execute)),
            _ => data.0[i].set(backing.leaf(Perms::Write)),
        }
        self.word(JIT_PT + i * 8, pte);
        self.mapping_changed();
    }
    pub fn code_fault(&self, physical: usize, access: u64) -> bool {
        if !NODE || self.high().is_none() {
            return false;
        }
        let page = physical & !(PAGE - 1);
        let Some(offset) = page.checked_sub(v8_code_range_reservation::BASE) else {
            return false;
        };
        if offset >= 2 * v8_code_range_reservation::BACKED {
            return false;
        }
        let i = (offset % v8_code_range_reservation::BACKED) / PAGE;
        let pte = self.code_pte(i);
        // A sibling may have handled the same fault while this core was
        // waiting for the VM-wide rendezvous. Retry its current mapping.
        let writable = (v8_code_range_reservation::BASE + i * PAGE) as u64;
        if (access & 7 == 4
            && offset < v8_code_range_reservation::BACKED
            && pte == (writable + v8_code_range_reservation::BACKED as u64 | USER_PTE))
            || (matches!(access & 7, 2 | 3)
                && offset >= v8_code_range_reservation::BACKED
                && pte == (writable | STAGING_PTE))
        {
            return true;
        }
        let next = match access & 7 {
            4 if offset < v8_code_range_reservation::BACKED && pte == (page as u64 | STAGING_PTE) => {
                v8_code_range_reservation::PageState::Staging.publish()
            }
            2 | 3 if offset >= v8_code_range_reservation::BACKED && pte == (page as u64 | USER_PTE) => {
                v8_code_range_reservation::PageState::PublishedValue.reopen()
            }
            _ => None,
        };
        if let Some(state) = next {
            self.set_code_pte(i, state);
            true
        } else {
            false
        }
    }
    pub(super) fn with_backing<T>(&self, addr: usize, len: usize, f: impl FnOnce(&[AtomicU8]) -> T) -> Option<T> {
        let addr = if addr >= sparse_pages::START {
            self.11.wait(|s| s.translate(self, addr, len, 0))?
        } else { addr };
        if addr >= HIGH_BASE && self.high().is_none() {
            let start = addr - HIGH_BASE;
            return self.10.wait(|grant| (*grant)?.data.get(start..start.checked_add(len)?)).map(f);
        }
        let window = self.shared_range();
        if window.contains(&addr) { return self.shared()?.bytes(self, addr, len).map(f); }
        if addr < window.start && addr.checked_add(len)? > window.start { return None; }
        if (STACK_TOP..HIGH_BASE).contains(&addr) && !self.low_elf() { return None; }
        if addr < STACK_TOP { return self.low_bytes(addr, len).map(f); }
        if addr.checked_add(len)? > self.limit() { return None; }
        let start = addr.checked_sub(BANK_BASE)?;
        self.high()?.with_bytes(|bytes| bytes.get(start..start.checked_add(len)?).map(f))
    }
    pub(super) fn low_bytes(&self, addr: usize, len: usize) -> Option<&[AtomicU8]> {
        self.0.get(addr..addr.checked_add(len)?)
    }
    fn zero(&self, addr: usize, len: usize) -> Option<()> {
        self.with_backing(addr, len, |bytes| {
            for byte in bytes { byte.store(0, Relaxed); }
        })
    }
    fn clear_new_heap_pages(&self, start: usize, end: usize) -> Option<()> {
        if start < HIGH_BASE || end > self.heap_end() || end > self.limit() { return None; }
        self.high()?.clear_bytes(start, end)
    }
    fn limit(&self) -> usize {
        if self.high().is_none() { return STACK_TOP; }
        if super::guest_memory_layout::PRIVATE_ETHERNET && !super::guest_memory_layout::PREFORK
            && !core::ptr::eq(self.endpoint_bank(), &PEER_ENDPOINTS) {
            return LINUX_END.min(PRIMARY_END);
        }
        LINUX_END
    }
    /// Both tasks must be stopped, with the same ELF and independently initialized EPTs.
    /// On failure the caller must keep the destination inactive.
    pub(super) fn copy_process_image(&self, child: &Self) -> Option<()> {
        let floor = self.4.load(Relaxed);
        let end = self.heap_end();
        let source_bank = self.high()?;
        let child_bank = child.high()?;
        if !self.same_container_resources(child) || NODE || self.low_elf() != child.low_elf() || floor < HIGH_BASE || floor != child.4.load(Relaxed)
            || end != child.heap_end() || core::ptr::eq(source_bank, child_bank) {
            return None;
        }
        let child_views = child.file_views();
        if self.file_views().is_some() != child_views.is_some() { return None; }
        if let Some(mappings) = self.shared() { mappings.inherit(self, child, child.shared()?); }
        // These are the only user address ranges granted to an ELF task. Keep
        // each VM's own supervisor structures, resource grants and EPT pointers.
        let pages = (LINUX_USER_START..super::guest_memory_layout::BASE).step_by(PAGE)
            .chain((STACK_TOP - LINUX_STACK_BYTES..STACK_TOP).step_by(PAGE))
            .chain(((if self.low_elf() { BANK_BASE } else { HIGH_BASE })..self.private_end()).step_by(PAGE));
        for addr in pages {
            let index = addr / PAGE;
            let flags = self.1[index].load(Relaxed);
            let perms = if flags & sparse_pages::HIDDEN != 0 { 0 } else { flags & !(ANONYMOUS | CALLBACK_STAGING | IMMUTABLE | RESTORABLE) };
            let file_exec = flags == (ANONYMOUS | EXEC as u8 | READ as u8) || flags == sparse_pages::PUBLISHED;
            let pte = match perms {
                0 => GuestPage::Absent,
                1 => GuestPage::Read,
                3 => GuestPage::Write,
                5 if file_exec => GuestPage::FileExec,
                5 => GuestPage::Read,
                _ => return None,
            };
            if addr >= floor && addr < end {
                if let Some(views) = child_views { views.inherit(child, addr, file_exec)?; }
                // Both images are stopped. In the private heap, zero flags mean
                // no PTE or file tag. Hidden sparse frames and PROT_NONE have
                // nonzero flags. Never skip a mapping left by an earlier child.
                if flags == 0 && child.1[index].load(Relaxed) == 0 {
                    debug_assert!({
                        let mut entry = [0; 8];
                        child.read(guest_pte_address(addr), &mut entry) && entry == [0; 8]
                            && child_bank.5.get(index) == 0 && source_bank.5.get(index) == 0
                    });
                    continue;
                }
            }
            // PROT_NONE mappings still contain data visible after mprotect.
            if flags != 0 {
                self.copy_private_page(child, addr)?;
            }
            child.word(guest_pte_address(addr), pte.encode(addr));
            child.1[index].store(flags, Relaxed);
            child_bank.5.set(index, source_bank.5.get(index));
        }
        // Both private CR3s use the same guest-physical directory layout.
        for n in 0..guest_page_tables::DIRECTORY_PAGES {
            self.copy_private_page(child, guest_page_tables::PROCESS_ROOT + n * PAGE)?;
        }
        if self.limit() / STACK_TOP > 512 {
            self.copy_private_page(child, guest_page_tables::SECOND_PD)?;
        }
        self.copy_private_page(child, SIGNAL_ACTIONS)?;
        let reservations = self.11.wait(|ranges| *ranges);
        child.11.wait(|ranges| *ranges = reservations);
        child.5.store(self.5.load(Relaxed), Relaxed);
        child.mapping_changed();
        Some(())
    }

    fn copy_private_page(&self, child: &Self, addr: usize) -> Option<()> {
        // Never nest the source and destination bank locks.
        let mut page = [0; PAGE];
        #[cfg(not(test))]
        if FIRMWARE_BANKS && addr >= HIGH_BASE && addr < self.private_end() && addr < child.private_end() {
            self.high()?.8.wait(|bank| PageTransfer::Read(&mut page).apply(bank.as_deref_mut()?, addr))?;
            return child.high()?.8.wait(|bank| PageTransfer::Write(&page).apply(bank.as_deref_mut()?, addr));
        }
        (self.read(addr, &mut page) && child.write(addr, &page)).then_some(())
    }
    pub fn set_heap_budget(&self, budget: HeapBudget) {
        self.7.store(budget.0, Relaxed);
    }
    fn user_memory_end(&self) -> usize {
        let limit = if HIGH_TRAP_STACKS && self.high().is_some() { self.extra_stacks().start } else { self.limit() };
        if shim_local_syscalls::PREFORK_MIB > 512 { limit.min(guest_page_tables::UPPER_LEAF_BASE) } else { limit }
    }
    // One table fits in the gap below fixed-address executables. Larger
    // windows occupy whole banks below the supervisor reservations instead.
    fn shared_range(&self) -> core::ops::Range<usize> {
        if self.shared().is_none() { return 0..0; }
        if shared_mappings::TABLES == 1 { return STACK_TOP..HIGH_BASE; }
        let end = self.user_memory_end() / STACK_TOP * STACK_TOP;
        end.saturating_sub(shared_mappings::TABLES * STACK_TOP)..end
    }
    fn private_end(&self) -> usize {
        let window = self.shared_range();
        if window.end > HIGH_BASE { window.start } else { self.user_memory_end() }
    }
    fn heap_end(&self) -> usize {
        self.4.load(Relaxed).saturating_add(self.7.load(Relaxed)).min(self.private_end())
    }
    // The heap belongs to this process. EPT grants RW/NX only to its bounded
    // backing. Guest PTEs control presence. VPID and global pages are disabled,
    // so the next VM entry starts with fresh guest linear translations.
    pub fn program_break(&self, requested: usize) -> usize {
        let old = self.5.load(Relaxed);
        let floor = self.4.load(Relaxed);
        if floor == 0 || requested < floor || requested > self.heap_end() {
            return old;
        }
        let before = old.next_multiple_of(PAGE);
        let after = requested.next_multiple_of(PAGE);
        if after > before
            && (before..after)
                .step_by(PAGE)
                .any(|p| self.1[p / PAGE].load(Relaxed) & (ANONYMOUS | sparse_pages::HIDDEN) != 0)
        {
            return old;
        }
        if after > before && self.clear_new_heap_pages(before, after).is_none() { return old; }
        for page in (before.min(after)..before.max(after)).step_by(PAGE) {
            if after > before {
                self.word(guest_pte_address(page), GuestPage::Write.encode(page));
                self.1[page / PAGE].store((READ | WRITE) as u8, Relaxed);
            } else {
                self.word(guest_pte_address(page), 0);
                self.1[page / PAGE].store(0, Relaxed);
            }
        }
        self.5.store(requested, Relaxed);
        requested
    }
    fn file_views(&self) -> Option<&'static FileViews> {
        self.high().map(|high| &high.3).filter(|v| v.active.load(Relaxed))
    }

    pub fn ept_generation(&self) -> u64 {
        self.6.load(core::sync::atomic::Ordering::Acquire)
    }
    fn mapping_changed(&self) {
        // EPT writers are serialized by this VM's translation rendezvous.
        // Saturation permanently forces a local invalidation before re-entry.
        self.6.store(self.6.load(Relaxed).saturating_add(1), core::sync::atomic::Ordering::Release);
    }

    pub fn has_file_views(&self) -> bool { self.file_views().is_some() }

    fn revoke_file_exec(&self, page: usize) {
        if let (Some(views), Some(physical)) = (self.file_views(), OwnedPage::ram(self, page)) {
            if views.protect(page, physical, false) { self.mapping_changed(); }
        }
    }

    fn anon_protection(&self, page: usize, prot: u8) {
        let pte = match prot {
            0 => GuestPage::Absent,
            1 => GuestPage::Read,
            3 => GuestPage::Write,
            5 => GuestPage::FileExec,
            _ => return,
        };
        self.word(guest_pte_address(page), pte.encode(page));
        self.1[page / PAGE].store(ANONYMOUS | prot, Relaxed);
    }
    pub fn allocation_stats(&self) -> [usize; 4] {
        let floor = self.5.load(Relaxed).next_multiple_of(PAGE);
        let mut free = 0;
        let mut run = 0;
        let mut largest = 0;
        for page in (floor..self.heap_end()).step_by(PAGE) {
            if self.1[page / PAGE].load(Relaxed) == 0 {
                free += PAGE;
                run += PAGE;
                largest = largest.max(run);
            } else {
                run = 0;
            }
        }
        [self.4.load(Relaxed), floor, free, largest]
    }
    fn low_elf(&self) -> bool {
        BANK_BASE == STACK_TOP && self.high().is_some_and(|bank| bank.7.load(Relaxed))
    }
    fn shared(&self) -> Option<&'static shared_mappings::Mappings> {
        // Only the single-table window competes with a low ET_EXEC segment.
        // Larger windows sit above private_end(), outside the image and heap.
        if self.low_elf() && shared_mappings::TABLES == 1 { None } else { self.high()?.6.first() }
    }
    // Whole-process exit and image replacement both exclude all guest vCPUs.
    pub(super) fn release_shared(&self) {
        if let Some(mappings) = self.shared() { mappings.clear(self); }
    }
    pub fn map_shared(&self, len: usize, prot: u64) -> Result<usize, i32> {
        self.shared().ok_or(22)?.allocate(self, len, prot)
    }
    // A private foreign-function callback is initialized as data. Its first
    // instruction fetch seals that page through the same EPT views as ELF code.
    pub fn stage_callback(&self) -> Result<usize, i32> {
        if !self.low_elf() || !self.has_file_views() { return Err(22); }
        let page = self.map_anonymous(PAGE, 3)?;
        self.1[page / PAGE].fetch_or(CALLBACK_STAGING, Relaxed);
        Ok(page)
    }
    pub(super) fn seal_callback(&self, physical: usize, access: u64) -> bool {
        if access & 7 != 4 { return false; }
        let page = physical & !(PAGE - 1);
        if self.1.get(page / PAGE).map(|flags| flags.load(Relaxed)) != Some(ANONYMOUS | CALLBACK_STAGING | 3) { return false; }
        let (Some(views), Some(frame)) = (self.file_views(), OwnedPage::ram(self, page)) else { return false };
        views.protect(page, frame, true);
        self.anon_protection(page, 5);
        self.mapping_changed();
        true
    }
    pub fn reserve_address_space(&self, hint: usize, len: usize) -> Result<usize, i32> {
        self.11.wait(|s| s.ranges.reserve(hint, len))
    }

    pub fn map_anonymous(&self, len: usize, prot: u8) -> Result<usize, i32> {
        if !matches!(prot, 0 | 1 | 3) { return Err(22); }
        let floor = self.5.load(Relaxed).next_multiple_of(PAGE);
        let size = len
            .checked_next_multiple_of(PAGE)
            .filter(|&n| n != 0)
            .ok_or(22)?;
        if floor == 0 { return Err(12); }
        let pages = floor / PAGE..self.heap_end() / PAGE;
        let first = free_pages::highest_run(pages, size / PAGE, |i| self.1[i].load(Relaxed) != 0)
            .ok_or(12)? * PAGE;
        self.clear_new_heap_pages(first, first + size).ok_or(12)?;
        for p in (first..first + size).step_by(PAGE) {
            self.anon_protection(p, prot);
        }
        Ok(first)
    }
    pub fn map_file(&self, data: &[u8], offset: usize, addr: usize, len: usize, prot: u8, fixed: bool) -> Result<usize, i32> {
        if !self.has_file_views() || !matches!(prot, 1 | 3 | 5) || offset % PAGE != 0 || offset >= data.len() { return Err(22); }
        let dest = if fixed {
            // File mappings require a contiguous low view for anon_protection.
            self.update_anonymous(addr, len, Some(0), true)?;
            addr
        } else { self.map_anonymous(len, 0)? };
        let size = len.checked_next_multiple_of(PAGE).ok_or(22)?;
        let source = &data[offset..];
        self.write(dest, &source[..source.len().min(size)]);
        for page in (dest..dest + size).step_by(PAGE) {
            if prot == 5 {
                if self.file_views().ok_or(22)?.protect(page, OwnedPage::ram(self, page).ok_or(12)?, true) { self.mapping_changed(); }
            }
            self.anon_protection(page, prot);
        }
        Ok(dest)
    }
    // Linux MADV_DONTNEED on private anonymous pages discards their contents.
    // Validate the whole range before zeroing even when it is currently PROT_NONE.
    pub fn discard(&self, addr: usize, len: usize) -> Result<(), i32> {
        if !addr.is_multiple_of(PAGE) {
            return Err(22);
        }
        let end = addr
            .checked_add(len)
            .and_then(|n| n.checked_next_multiple_of(PAGE))
            .ok_or(22)?;
        if len == 0 {
            return Ok(());
        }
        if addr >= sparse_pages::START {
            return self.11.wait(|s| s.discard(self, addr, end));
        }
        if let Some(high) = self.high().filter(|_| NODE && addr >= v8_code_range_reservation::BASE) {
            let pages = v8_code_range_reservation::backed_pages(addr, len).ok_or(12)?;
            if pages.end * PAGE > high.2.load(Relaxed) {
                return Err(12);
            }
            // PublishedValue pages may only change through the staging transition.
            if pages
                .clone()
                .any(|i| self.code_pte(i) & !(PAGE as u64 - 1) >= (v8_code_range_reservation::BASE + v8_code_range_reservation::BACKED) as u64)
            {
                return Err(13);
            }
            for byte in &high.1[pages.start * PAGE..pages.end * PAGE] {
                byte.store(0, Relaxed);
            }
            return Ok(());
        }
        if addr < HIGH_BASE
            || end > self.heap_end()
            || !(addr..end)
                .step_by(PAGE)
                .all(|p| self.1[p / PAGE].load(Relaxed) & (ANONYMOUS | EXEC as u8 | IMMUTABLE) == ANONYMOUS)
        {
            return Err(12);
        }
        self.zero(addr, end - addr).ok_or(12)?;
        Ok(())
    }
    pub fn change_anonymous(&self, addr: usize, len: usize, prot: Option<u8>) -> Result<(), i32> {
        if self.shared_range().contains(&addr) { return self.shared().ok_or(12)?.change(self, addr, len, prot); }
        if addr >= sparse_pages::START { return self.11.wait(|s| s.change(self, addr, len, prot)); }
        self.update_anonymous(addr, len, prot, false)
    }
    // MAP_FIXED can replace only data pages already reserved by this process.
    pub fn replace_anonymous(&self, addr: usize, len: usize, prot: u8) -> Result<usize, i32> {
        if !matches!(prot, 0 | 1 | 3) {
            return Err(22);
        }
        if addr >= sparse_pages::START && prot == 0 {
            // MAP_FIXED replaces the contents as well as the permissions.
            // Holes in an existing reservation need no physical backing.
            self.11.wait(|s| {
                s.change(self, addr, len, Some(0))?;
                s.discard(self, addr, (addr + len).next_multiple_of(PAGE))
            })?;
        } else {
            self.update_anonymous(addr, len, Some(prot), true)?;
        }
        Ok(addr)
    }
    fn update_anonymous(&self, addr: usize, len: usize, prot: Option<u8>, zero: bool) -> Result<(), i32> {
        if !matches!(prot, None | Some(0 | 1 | 3)) { return Err(22); }
        if addr % PAGE != 0 || len == 0 {
            return Err(22);
        }
        let end = addr
            .checked_add(len)
            .and_then(|n| n.checked_next_multiple_of(PAGE))
            .ok_or(12)?;
        if addr < HIGH_BASE || end > self.heap_end() {
            return Err(12);
        }
        let pages = (addr..end).step_by(PAGE);
        if !zero && prot == Some(3) && pages.clone().all(|p|
            self.1[p / PAGE].load(Relaxed) & !(WRITE as u8) == (RESTORABLE | READ as u8))
        {
            for page in pages {
                self.word(guest_pte_address(page), GuestPage::Write.encode(page));
                self.1[page / PAGE].fetch_or(WRITE as u8, Relaxed);
            }
            return Ok(());
        }
        if !pages
            .clone()
            .all(|p| self.1[p / PAGE].load(Relaxed) & ANONYMOUS != 0)
        {
            return Err(12);
        }
        if !zero && prot == Some(3) && pages.clone().any(|p| self.1[p / PAGE].load(Relaxed) & IMMUTABLE != 0) {
            return Err(13);
        }
        for page in pages.clone() { self.revoke_file_exec(page); }
        if zero {
            self.zero(addr, end - addr).ok_or(12)?;
        }
        for page in pages {
            if zero || prot.is_none() {
                if let Some(high) = self.high() { high.5.set(page / PAGE, 0); }
            }
            let immutable = !zero && self.1[page / PAGE].load(Relaxed) & IMMUTABLE != 0;
            self.anon_protection(page, prot.unwrap_or(0));
            if immutable { self.1[page / PAGE].fetch_or(IMMUTABLE, Relaxed); }
            if prot.is_none() {
                self.1[page / PAGE].store(0, Relaxed);
            }
        }
        Ok(())
    }
    // Remember the original write grant on private data only. Validate before
    // changing any PTE. The read-only paging structures are monitor-owned.
    pub fn read_only(&self, addr: usize, len: usize) -> Result<(), i32> {
        if addr >= sparse_pages::START { return self.change_anonymous(addr, len, Some(1)); }
        if addr % PAGE != 0 {
            return Err(22);
        }
        let size = len.checked_next_multiple_of(PAGE).ok_or(12)?;
        if !self.user_range(addr, size, false) {
            return Err(12);
        }
        let pages = (addr..addr.checked_add(size).ok_or(12)?).step_by(PAGE);
        // Executability is an EPT decision. This path only removes write
        // permission from non-executable data (glibc RELRO).
        if pages
            .clone()
            .any(|p| self.1[p / PAGE].load(Relaxed) & EXEC as u8 != 0)
        {
            return Err(13);
        }
        for page in pages {
            self.word(guest_pte_address(page), GuestPage::Read.encode(page));
            let flags = &self.1[page / PAGE];
            let old = flags.fetch_and(!(WRITE as u8), Relaxed);
            if page >= HIGH_BASE && old == (READ | WRITE) as u8 {
                flags.fetch_or(RESTORABLE, Relaxed);
            }
        }
        Ok(())
    }
    pub fn physical(&self, guest: usize) -> Option<u64> {
        self.with_backing(guest, 1, |bytes| bytes.as_ptr() as u64)
    }
    fn copy_chunks(&self, addr: usize, len: usize, write: bool, mut copy: impl FnMut(usize, &[AtomicU8])) -> bool {
        if addr < sparse_pages::START {
            // A low ET_EXEC can straddle the two separately allocated banks.
            // Resolve both slices before committing any part of the copy.
            if addr < STACK_TOP && len > STACK_TOP - addr && self.low_elf() {
                let split = STACK_TOP - addr;
                let Some(low) = self.low_bytes(addr, split) else { return false };
                return self.with_backing(STACK_TOP, len - split, |high| {
                    copy(0, low);
                    copy(split, high);
                }).is_some();
            }
            return self.with_backing(addr, len, |range| copy(0, range)).is_some();
        }
        self.11.wait(|s| {
            if !s.permits(self, addr, len, if write { 2 } else { 1 }) { return false; }
            let mut offset = 0;
            while offset < len {
                let at = addr + offset;
                let n = (len - offset).min(PAGE - at % PAGE);
                let Some(frame) = s.translate(self, at, n, 0) else { return false };
                if self.with_backing(frame, n, |range| copy(offset, range)).is_none() { return false; }
                offset += n;
            }
            true
        })
    }
    pub fn write(&self, addr: usize, bytes: &[u8]) -> bool {
        self.copy_chunks(addr, bytes.len(), true, |offset, range| {
            for (cell, b) in range.iter().zip(&bytes[offset..]) { cell.store(*b, Relaxed); }
        })
    }
    pub fn start(&self, role: ComponentKind) -> (u64, u64) {
        if role.is_process() {
            (self.2.load(Relaxed) as u64, LINUX_SP as u64)
        } else if role == ComponentKind::Service && LARGE_SERVICE_STACK {
            (ENTRY as u64, (HIGH_BASE + SERVICE_STACK_BYTES - 8) as u64)
        } else {
            (ENTRY as u64, (STACK_TOP - 8) as u64)
        }
    }
    // Called under the VM's mapping lock. The interrupt stack has a guard
    // page below it and private thread state above RSP0.
    pub fn copy_shim_output(&self, thread_index: usize, dst: usize, source: usize, len: usize) -> bool {
        let mut scratch = [0; shim_local_syscalls::UTS_BYTES];
        let Some(bytes) = scratch.get_mut(..len) else { return false };
        thread_index < super::guest_memory_layout::MAX_THREAD_CONTEXTS && source >= self.trap_stack_top(thread_index) - PAGE
            && source.checked_add(len).is_some_and(|end| end <= self.shim_context(thread_index))
            && self.user_range(dst, len, true) && self.read(source, bytes) && self.write(dst, bytes)
    }
    // Callers hold the address space stable for the duration of the copy.
    // Check the entire range before touching either side of a page boundary.
    pub(super) fn copy_in(&self, addr: usize, out: &mut [u8]) -> Result<(), i32> {
        (self.user_range(addr, out.len(), false) && self.read(addr, out)).then_some(()).ok_or(14)
    }
    pub(super) fn copy_out(&self, dst: usize, data: &[u8]) -> bool {
        data.is_empty() || (self.user_range(dst, data.len(), true) && self.write(dst, data))
    }
    pub fn user_range(&self, addr: usize, size: usize, write: bool) -> bool {
        self.permitted(addr, size, if write { WRITE } else { READ })
    }
    fn permitted(&self, addr: usize, len: usize, perm: u64) -> bool {
        if len == 0 {
            return true;
        }
        let Some(end) = addr.checked_add(len - 1) else {
            return false;
        };
        if addr >= sparse_pages::START {
            return self.11.wait(|s| s.permits(self, addr, len, perm as u8));
        }
        addr >= if self.high().is_some() { LINUX_USER_START } else { ENTRY }
            && end < self.user_memory_end()
            && !(self.high().is_some() && EXTRA_STACK_BYTES != 0 && addr < self.extra_stacks().end && end >= self.extra_stacks().start)
            && (addr / PAGE..=end / PAGE).all(|p| self.1[p].load(Relaxed) & perm as u8 != 0)
    }
    pub fn executable_address(&self, addr: u64) -> bool { self.permitted(addr as usize, 1, EXEC) }
    pub fn is_syscall(&self, rip: usize) -> bool {
        if (VDSO..VDSO + PAGE - 1).contains(&rip) {
            return VDSO_CODE.0[rip - VDSO..][..2] == [0x0f, 0x05];
        }
        self.code_pair(rip, [0x0f, 0x05])
    }
    pub fn code_pair(&self, rip: usize, bytes: [u8; 2]) -> bool {
        self.permitted(rip, 2, EXEC)
            && self.with_backing(rip, 2, |v| {
                v[0].load(Relaxed) == bytes[0] && v[1].load(Relaxed) == bytes[1]
            }).unwrap_or(false)
    }
    pub fn read(&self, addr: usize, dst: &mut [u8]) -> bool {
        self.copy_chunks(addr, dst.len(), false, |offset, range| {
            for (b, cell) in dst[offset..].iter_mut().zip(range) { *b = cell.load(Relaxed); }
        })
    }
    fn word(&self, addr: usize, value: u64) {
        self.write(addr, &value.to_le_bytes());
    }
}

enum Reset { Exec, Reclaim }

#[repr(C)]
pub struct ExtendedPageTable {
    root: EptDirectory,
    pointers: EptDirectory,
    directories: [EptDirectory; EPT_DIRECTORIES],
    storage: Option<StorageGrant>,
    ram: [LeafTable; LINUX_END / STACK_TOP],
    #[cfg(test)]
    views: Option<&'static FileViews>,
    #[cfg(test)]
    shared_bank: Option<(usize, &'static shared_mappings::Mappings)>,
}
const RESTORABLE: u8 = 128; // Private writable data temporarily made read-only.
const IMMUTABLE: u8 = 64; // Only on anonymous-backed package mappings.
const CALLBACK_STAGING: u8 = 16;
const ANONYMOUS: u8 = 8; // Software ownership bit, never copied into an EPT entry.
const READ: u64 = 1;
const WRITE: u64 = 2;
const EXEC: u64 = 4;
const WB: u64 = 6 << 3;
impl ExtendedPageTable {
    pub const fn new() -> Self {
        Self {
            root: EptDirectory::empty(),
            pointers: EptDirectory::empty(),
            directories: [const { EptDirectory::empty() }; EPT_DIRECTORIES],
            storage: None,
            ram: [const { LeafTable::empty() }; LINUX_END / STACK_TOP],
            #[cfg(test)]
            views: None,
            #[cfg(test)]
            shared_bank: None,
        }
    }
    pub fn pointer(&self) -> u64 {
        self.root.addr() | (3 << 3) | 6
    }
    // The caller holds this VM's translation rendezvous. The reserved frame
    // remains owned by this RAM even while unmapped, and has no DMA grant.
    pub fn set_grant(&self, ram: &GuestRam, index: usize, writable: Option<bool>) -> Option<()> {
        use super::resource_manager_calls::{PAGE_SLOTS, PAGE_WINDOW};
        if index >= PAGE_SLOTS { return None; }
        let address = PAGE_WINDOW + index * PAGE;
        let page = address / PAGE;
        let leaf = &self.ram[0].0[page];
        let next = match writable {
            Some(write) => OwnedPage::ram(ram, address)?.leaf(if write { Perms::Write } else { Perms::Read }),
            None => EptLeaf::EMPTY,
        };
        if next == leaf.get() { return Some(()); }
        leaf.set(next);
        ram.1[page].store((next.bits() & 7) as u8, Relaxed);
        ram.mapping_changed();
        Some(())
    }
    fn map(&mut self, ram: &GuestRam, addr: usize, end: usize, perms: Perms) -> Option<()> {
        use super::resource_manager_calls::{PAGE_SLOTS, PAGE_WINDOW};
        if (addr < PAGE_WINDOW + PAGE_SLOTS * PAGE && end > PAGE_WINDOW)
            || addr % PAGE != 0
            || end > ram.limit()
            || addr >= end
            || (end > STACK_TOP && addr < HIGH_BASE && !ram.low_elf())
        {
            return None;
        }
        for page in (addr..end).step_by(PAGE) {
            let leaf = &mut self.ram[page / STACK_TOP].0[(page % STACK_TOP) / PAGE];
            if leaf.get() != EptLeaf::EMPTY {
                return None;
            }
            leaf.set(OwnedPage::ram(ram, page)?.leaf(perms));
            ram.1[page / PAGE].store(perms as u8, Relaxed);
        }
        Some(())
    }
    // The native service uses one low page table at 0x6000. The following
    // two pages are available to the monitor for this service's storage view.
    fn storage_guest_pages(&mut self, ram: &GuestRam, len: usize) -> Option<()> {
        const SECOND_DIRECTORY: usize = 0x7000;
        const TAIL_TABLE: usize = 0x8000;
        const _: () = assert!(TAIL_TABLE + PAGE <= SOCKET_TABLE);
        const DIRECTORY_BYTES: usize = 512 * STACK_TOP;
        const TABLE_FLAGS: u64 = 0x27; // present, writable, user, accessed
        const LARGE_PAGE: u64 = 1 << 7;
        let end = HIGH_BASE.checked_add(len)?;
        if len == 0 || len % PAGE != 0 || end > 2 * DIRECTORY_BYTES || ram.limit() != STACK_TOP {
            return None;
        }
        if end > DIRECTORY_BYTES {
            self.map(ram, SECOND_DIRECTORY, SECOND_DIRECTORY + PAGE, Perms::Read)?;
            ram.word(0x2000 + 8, SECOND_DIRECTORY as u64 | TABLE_FLAGS);
        }
        for base in (HIGH_BASE..end).step_by(STACK_TOP) {
            let directory = if base < DIRECTORY_BYTES { 0x3000 } else { SECOND_DIRECTORY };
            let entry_address = directory + ((base / STACK_TOP) % 512) * 8;
            if end - base >= STACK_TOP {
                ram.word(entry_address, GuestPage::Write.encode(base) | LARGE_PAGE);
            } else {
                self.map(ram, TAIL_TABLE, TAIL_TABLE + PAGE, Perms::Read)?;
                for page in (base..end).step_by(PAGE) {
                    ram.word(TAIL_TABLE + (page - base) / PAGE * 8, GuestPage::Write.encode(page));
                }
                ram.word(entry_address, TAIL_TABLE as u64 | TABLE_FLAGS);
            }
        }
        Some(())
    }
    /// Replace a stopped prefork process image in its current bank.
    /// The caller must exclude guest entry through the complete reload. A failed
    /// reload leaves the process stopped. Device and service images are ineligible.
    pub(super) fn reload_process(&mut self, ram: &GuestRam, role: ComponentKind, elf: &[u8]) -> Option<usize> {
        let reloadable = super::guest_memory_layout::PREFORK && matches!(role, ComponentKind::Process(ProcessBinding::Application) | ComponentKind::Process(ProcessBinding::ForkVm(_)) | ComponentKind::Process(ProcessBinding::ForkGroup) | ComponentKind::Process(ProcessBinding::ExecGroup))
            || super::guest_memory_layout::CONTAINER_PROCESS && matches!(role, ComponentKind::Process(ProcessBinding::ExecGroup) | ComponentKind::Process(ProcessBinding::Peer))
            || super::guest_memory_layout::PEER_FORK && matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_)))
            || role == ComponentKind::Process(ProcessBinding::Upstream) && ram.endpoint_bank().process_slots().is_some_and(|s| s.workers != 0);
        if !reloadable {
            return None;
        }
        ram.high()?;
        self.scrub(ram, Reset::Exec)?;
        self.init(ram, role, elf)
    }

    // The scheduler holds the translation gate after all vCPUs have detached.
    // Revoke every leaf before publishing the bank to another address space.
    pub(super) fn reclaim(&mut self, ram: &GuestRam, expected: Option<usize>) -> Option<()> {
        use core::sync::atomic::Ordering::{Acquire, Release};
        if ram.3.load(Acquire) != expected.unwrap_or(usize::MAX) { return None; }
        self.scrub(ram, Reset::Reclaim)?;
        self.root = EptDirectory::empty();
        self.storage = None;
        ram.revoke_storage();
        ram.11.wait(|ranges| *ranges = Sparse::EMPTY);
        if let Some(bank) = expected {
            let claimed = BANK_CLAIMED.get(bank)?;
            ram.3.store(usize::MAX, Release);
            claimed.store(false, Release);
        }
        Some(())
    }

    fn scrub(&mut self, ram: &GuestRam, reset: Reset) -> Option<()> {
        use super::resource_manager_calls::{PAGE_SLOTS, PAGE_WINDOW};
        // Exec retains the same Ram and its immutable address limit. Only
        // reclaim can release a bank to a VM with a larger address space.
        let (grants, end) = match reset {
            Reset::Exec => (PAGE_WINDOW / PAGE..PAGE_WINDOW / PAGE + PAGE_SLOTS, ram.limit()),
            Reset::Reclaim => (0..0, LINUX_END),
        };
        ram.release_shared();
        // The capability manager owns the optional grant window across exec.
        // RpcPage frames live outside Ram and keep their own lifetime.
        for (index, page) in ram.0.chunks_exact(PAGE).enumerate() {
            if !grants.contains(&index) {
                for byte in page { byte.store(0, Relaxed); }
            }
        }
        let bank = ram.high();
        if let Some(bank) = bank {
            bank.clear_bytes(BANK_BASE, end)?;
            for byte in &bank.1 { byte.store(0, Relaxed); }
            bank.2.store(0, Relaxed);
            bank.7.store(false, Relaxed);
        }
        for (index, leaf) in self.ram.iter().flat_map(|table| &table.0).enumerate() {
            if !grants.contains(&index) {
                leaf.set(EptLeaf::EMPTY);
                ram.1[index].store(0, Relaxed);
            }
            if let Some(bank) = bank { bank.5.set(index, 0); }
        }
        if let Some(bank) = bank {
            for table in bank.3.data.iter().chain(&bank.3.exec).chain(&bank.4) {
                for leaf in &table.0 { leaf.set(EptLeaf::EMPTY); }
            }
            bank.3.active.store(false, Relaxed);
        }
        self.directories = [const { EptDirectory::empty() }; EPT_DIRECTORIES];
        self.pointers = EptDirectory::empty();
        ram.mapping_changed();
        Some(())
    }
    pub fn init(&mut self, ram: &GuestRam, role: ComponentKind, elf: &[u8]) -> Option<usize> {
        ram.11.wait(|ranges| *ranges = Sparse::EMPTY);
        if let Some(bank) = ram.high() {
            let mut low = false;
            let private_low_image = matches!(role, ComponentKind::Process(ProcessBinding::ForkVm(_)))
                || super::guest_memory_layout::CONTAINER_PROCESS && matches!(role, ComponentKind::Process(ProcessBinding::Application) | ComponentKind::Process(ProcessBinding::Peer) | ComponentKind::Process(ProcessBinding::Upstream) | ComponentKind::Process(ProcessBinding::ExecGroup));
            if BANK_BASE == STACK_TOP && private_low_image && u16_at(elf, 16)? == 2 {
                let ph = usize::try_from(u64_at(elf, 32)?).ok()?;
                for i in 0..usize::from(u16_at(elf, 56)?) {
                    let h = elf.get(ph.checked_add(i * 56)?..)?.get(..56)?;
                    if u32_at(h, 0)? == 1 && u64_at(h, 16)? == launch_packet_limits::INITIAL_STACK_END as u64 { low = true; }
                }
            }
            bank.7.store(low, Relaxed);
        }
        #[cfg(test)]
        { self.shared_bank = None; self.views = None; }
        self.root.link(0, &self.pointers);
        for i in 0..ram.limit().div_ceil(512 * STACK_TOP) {
            self.pointers.link(i, self.directories.get(i)?);
        }
        for n in 0..ram.limit() / STACK_TOP {
            self.directories[n / 512].link_leaves(n % 512, &self.ram[n]);
        }
        if let Some(mappings) = ram.shared().filter(|_| role.is_process()) {
            let window = ram.shared_range();
            if window.start < STACK_TOP || window.len() != mappings.tables.len() * STACK_TOP { return None; }
            for (i, table) in mappings.tables.iter().enumerate() {
                let n = window.start / STACK_TOP + i;
                self.directories[n / 512].link_leaves(n % 512, table);
            }
            #[cfg(test)]
            { self.shared_bank = Some((window.start, mappings)); }
        }
        // Guest CR3, PDPT and PD. Pre-set accessed/dirty bits so the processor
        // need not write the read-only stage-one tables. EPT sets final rights.
        let banks = ram.limit() / STACK_TOP;
        let jit = NODE && role.is_process();
        let shape = [guest_page_tables::FIRST_USER_TABLE, banks,
            if jit { JIT_PT } else { 0 }, if jit { v8_code_range_reservation::BASE / STACK_TOP } else { 0 }];
        guest_page_tables::install(BOOT_ROOT, &shape, |addr, word| {
            ram.write(addr, &word.to_le_bytes()).then_some(())
        })?;
        // Only payload pages are user-accessible. Paging and descriptor tables
        // remain supervisor-only, including in the service and driver guests.
        let stacks = ram.extra_stacks();
        for addr in (0..ram.limit()).step_by(PAGE) {
            let user_start = if role.is_process() { LINUX_USER_START } else { ENTRY };
            // Every Linux ABI role can have contexts beyond the low prefix.
            // The EPT below backs only the active stacks, leaving guards unmapped.
            let access = if addr < user_start || role.is_process() && stacks.contains(&addr) {
                GuestPage::Supervisor
            } else if role.is_process() && (addr < super::guest_memory_layout::BASE || addr >= STACK_TOP - LINUX_STACK_BYTES) {
                // ELF, stack and heap acquire user access only when backed.
                GuestPage::Absent
            } else {
                GuestPage::Write
            };
            ram.word(guest_pte_address(addr), access.encode(addr));
        }
        self.map(ram, BOOT_ROOT, low_leaf_end(banks), Perms::Read)?;
        if banks > guest_page_tables::LOW_LEAF_BANKS {
            self.map(ram, guest_page_tables::UPPER_LEAF_BASE, guest_leaf_table(banks), Perms::Read)?;
            if banks > 512 {
                self.map(ram, guest_page_tables::SECOND_PD, guest_page_tables::SECOND_PD + PAGE, Perms::Read)?;
            }
        }
        if NODE && role.is_process() {
            let high = ram.high()?;
            self.map(ram, JIT_PT, JIT_PT + PAGE, Perms::Read)?;
            for (alias, table) in high.4.iter().enumerate() {
                self.directories[0].link_leaves(v8_code_range_reservation::BASE / STACK_TOP + alias, table);
            }
        }
        if role.is_process() {
            self.ram[0].0[CLOCK_PAGE / PAGE].set(OwnedPage::clock());
            self.ram[0].0[VDSO / PAGE].set(OwnedPage::vdso());
            for addr in [CLOCK_PAGE, VDSO] {
                ram.word(guest_pte_address(addr), GuestPage::Read.encode(addr));
            }
            self.ram[0].0[SHIM_ENTRY / PAGE].set(OwnedPage::shim_code());
            for index in 2..5 {
                self.ram[0].0[SHIM_ENTRY / PAGE + index].set(OwnedPage::shim_data(index)?);
            }
            self.map(ram, SHIM_ENTRY + PAGE, SHIM_STACK_TOP, Perms::Write)?;
            self.map(ram, SIGNAL_ACTIONS, SIGNAL_ACTIONS + PAGE, Perms::Write)?;
            ram.word(SESSION_LEADER, 1);
        }
        for (i, desc) in [
            0,
            if role.is_process() { 0x00af9b000000ffff } else { 0 },
            if role.is_process() { 0x00cf93000000ffff } else { 0 },
            0x00cff3000000ffff,
            0x00affb000000ffff,
        ]
        .into_iter()
        .enumerate()
        {
            ram.word(GDT + i * 8, desc);
        }
        for thread_index in 0..context_count(role, ram) {
            let base = tss_address(thread_index);
            let descriptor = ((base as u64) << 16) | (0x8b << 40) | (TSS_BYTES - 1) as u64;
            ram.word(GDT + tss_selector(thread_index), descriptor);
            ram.word(GDT + tss_selector(thread_index) + 8, 0);
            ram.write(base + 102, &(TSS_BYTES as u16).to_le_bytes()).then_some(())?;
            if role.is_process() {
                let top = ram.trap_stack_top(thread_index);
                self.map(ram, top - PAGE, top, Perms::Write)?;
                // RSP0 follows the reserved first four bytes of a 64-bit TSS.
                let context = ram.shim_context(thread_index);
                ram.write(base + 4, &(context as u64).to_le_bytes()).then_some(())?;
            }
        }
        let library_limit = if LARGE_SERVICE_STACK { ENTRY - PAGE } else { ENTRY };
        let mut interpreter = None;
        let mut interpreter_base = 0;
        let mut dma_len = 0;
        let mut header_segment = None;
        let mut image_end: usize = 0;
        let mut program_bias = 0;
        let mut entry = 0;
        for is_interpreter in [false, true] {
            let elf = if is_interpreter {
                let Some(loader) = interpreter else { break };
                interpreter_base = image_end.max(HIGH_BASE).checked_next_multiple_of(PAGE)?;
                loader
            } else { elf };
            let pie = role.is_process() && u16_at(elf, 16)? == 3;
            let bias = if is_interpreter { interpreter_base } else if pie { HIGH_BASE } else { 0 };
            if is_interpreter && !pie { return None; }
            if elf.get(..7)? != b"\x7fELF\x02\x01\x01"
                || u16_at(elf, 18)? != 62
                || (!pie && u16_at(elf, 16)? != 2)
                || (!role.is_process() && u64_at(elf, 24)? != ENTRY as u64)
            {
                return None;
            }
            let ph = usize::try_from(u64_at(elf, 32)?).ok()?;
            if u16_at(elf, 54)? != 56 {
                return None;
            }
            let image_entry = usize::try_from(u64_at(elf, 24)?).ok()?.checked_add(bias)?;
            let mut executable_entry = false;
            for i in 0..usize::from(u16_at(elf, 56)?) {
                let h = elf.get(ph.checked_add(i * 56)?..)?.get(..56)?;
                if u32_at(h, 0)? == 3 {
                    if !role.is_process() || interpreter.is_some() || is_interpreter { return None; }
                    let pos = usize::try_from(u64_at(h, 8)?).ok()?;
                    let len = usize::try_from(u64_at(h, 32)?).ok()?;
                    let path = elf.get(pos..pos.checked_add(len)?)?.strip_suffix(&[0])?;
                    interpreter = Some(ram.image_files().iter().find(|(name, _)| name.as_bytes() == path)?.1);
                }
                if !role.is_process() && !pie && u32_at(h, 0)? == 2 {
                    return None;
                }
                if u32_at(h, 0)? != 1 {
                    continue;
                }
                let flags = u32_at(h, 4)?;
                let file = usize::try_from(u64_at(h, 8)?).ok()?;
                let virtual_addr = usize::try_from(u64_at(h, 16)?).ok()?;
                let addr = virtual_addr.checked_add(bias)?;
                let size = usize::try_from(u64_at(h, 32)?).ok()?;
                let mem = usize::try_from(u64_at(h, 40)?).ok()?;
                if mem == 0 {
                    continue;
                }
                let end = addr.checked_add(mem)?;
                if size > mem || virtual_addr != u64_at(h, 24)? as usize {
                    return None;
                }
                if role == ComponentKind::Service && addr >= HIGH_BASE {
                    let grant = ram.storage_segment(role, addr, mem, size, flags)?;
                    if self.storage.is_some() { return None; }
                    self.storage_guest_pages(ram, mem)?;
                    for (i, table) in grant.leaves.chunks_exact(PAGE).enumerate() {
                        let bank = HIGH_BASE / STACK_TOP + i;
                        let directory = self.directories.get_mut(bank / 512)?;
                        directory.link_storage(bank % 512, table)?;
                    }
                    if end > 512 * STACK_TOP { self.pointers.link(1, &self.directories[1]); }
                    self.storage = Some(grant);
                    continue;
                }
                let perms = match flags {
                    4 => Perms::Read,
                    5 => Perms::Execute,
                    6 => Perms::Write,
                    _ => return None,
                };
                // Only the service guest may populate these two zero-filled private storage regions.
                let temp_blocks = role == ComponentKind::Service && addr == super::guest_memory_layout::TEMP_BLOCK_BASE && size == 0
                    && end <= super::guest_memory_layout::TEMP_BLOCK_BASE + 0x20000 && matches!(perms, Perms::Write);
                let service_files = role == ComponentKind::Service && addr == SERVICE_FILE_STORAGE && size == 0
                    && end <= super::resource_manager_calls::PAGE_WINDOW && matches!(perms, Perms::Write);
                if addr == DMA && role == ComponentKind::NicDriver && end <= DMA + super::guest_memory_layout::DMA_BYTES && size == 0 && perms as u64 == 3 {
                    dma_len = mem;
                } else if role == ComponentKind::Service && LARGE_SERVICE_STACK
                    && addr == super::guest_memory_layout::SERVICE_INDEX_BASE && end <= STACK_TOP
                    && perms as u64 == READ && size == mem
                {
                    // map() also excludes grant slots and previously occupied pages.
                    for p in (addr..end).step_by(PAGE) {
                        ram.word(guest_pte_address(p), GuestPage::Read.encode(p));
                    }
                } else if role == ComponentKind::Service
                    && addr == super::guest_memory_layout::SERVICE_LIBRARY_BASE
                    && addr >= low_leaf_end(banks)
                    && end <= library_limit
                    && perms as u64 == READ
                    && size == mem
                {
                    // Read-only library segment inside the service sibling's own low memory.
                    for p in (addr..end).step_by(PAGE) {
                        ram.word(guest_pte_address(p), GuestPage::Read.encode(p));
                    }
                } else if addr < (if role.is_process() { LINUX_USER_START } else { ENTRY })
                    || (end > super::guest_memory_layout::BASE
                        && !service_files && !temp_blocks && !(role.is_process() && end <= ram.private_end()
                            && (addr >= HIGH_BASE || ram.low_elf() && addr >= launch_packet_limits::INITIAL_STACK_END)))
                {
                    return None;
                }
                executable_entry |= perms as u64 & EXEC != 0 && (addr..end).contains(&image_entry);
                image_end = image_end.max(end);
                let page = addr & !(PAGE - 1);
                if role.is_process() {
                    if addr % PAGE != file % PAGE {
                        return None;
                    }
                    let headers_end = ph.checked_add(usize::from(u16_at(elf, 56)?) * 56)?;
                    if file <= ph && headers_end <= file.checked_add(size)? {
                        if !is_interpreter { header_segment = Some((addr, file)); }
                    }
                } else if page != addr {
                    return None;
                }
                self.map(ram, page, end, perms)?;
                if role.is_process() {
                    for addr in (page..end).step_by(PAGE) {
                        let access = if matches!(perms, Perms::Write) { GuestPage::Write } else { GuestPage::Read };
                        ram.word(guest_pte_address(addr), access.encode(addr));
                    }
                }
                if size != 0 { ram.write(addr, elf.get(file..file.checked_add(size)?)?).then_some(())?; }
            }
            if !executable_entry { return None; }
            entry = image_entry;
            if !is_interpreter { program_bias = bias; }
        }
        // Do not start a service with its stack in an absent ELF segment.
        if role == ComponentKind::Service && LARGE_SERVICE_STACK && self.storage.is_none() { return None; }
        let (mount_path, _) = ram.endpoint_bank().storage_budget();
        let stack_size = match role {
            role if role.is_process() => LINUX_STACK_BYTES,
            // The storage segment already maps the stack and its guard gap.
            ComponentKind::Service if LARGE_SERVICE_STACK => 0,
            // The mounted inode table and its constructor coexist during service startup.
            ComponentKind::Service if mount_path.is_some_and(|path| !path.is_empty()) => {
                if super::guest_memory_layout::PEER_FORK { STACK_TOP - (super::resource_manager_calls::PAGE_WINDOW + super::resource_manager_calls::PAGE_SLOTS * PAGE) } else { 224 * 1024 }
            }
            ComponentKind::Service if super::guest_memory_layout::PREFORK || super::guest_memory_layout::CONTAINER_PROCESS => 160 * 1024,
            ComponentKind::Service => 96 * 1024, // network queues and per-thread pending I/O
            _ => 32 * 1024,
        };
        let top = STACK_TOP;
        let stack_end = if ram.low_elf() { launch_packet_limits::INITIAL_STACK_END } else { top };
        if stack_size != 0 {
            self.map(ram, top - stack_size, stack_end, Perms::Write)?;
        }
        if role.is_process() {
            for page in (top - stack_size..stack_end).step_by(PAGE) {
                ram.word(guest_pte_address(page), GuestPage::Write.encode(page));
            }
        }
        if role.is_process() {
            if ram.high().is_some() {
                let heap = image_end.max(HIGH_BASE).next_multiple_of(PAGE);
                if heap > ram.private_end() { return None; }
                ram.4.store(heap, Relaxed);
                ram.5.store(heap, Relaxed);
                let end = ram.heap_end();
                if heap < end {
                    // The initial user PTEs above are absent throughout this
                    // range. Install only RW/NX backing until brk or mmap
                    // publishes a page. Do not reenter the bank lock here.
                    OwnedPage::visit_heap(ram, heap, end, |page, frame| {
                        let leaf = &self.ram[page / STACK_TOP].0[(page % STACK_TOP) / PAGE];
                        if leaf.get() != EptLeaf::EMPTY { return None; }
                        leaf.set(frame.leaf(Perms::Write));
                        ram.1[page / PAGE].store(0, Relaxed);
                        Some(())
                    })?;
                    if interpreter.is_some() || (FILE_BANKS != 0 && !ram.image_files().is_empty()) {
                        let views = &ram.high()?.3;
                        for bank in heap / STACK_TOP..end.div_ceil(STACK_TOP) {
                            let data = views.data.get(bank)?;
                            let exec = views.exec.get(bank)?;
                            for (leaf, initial) in data.0.iter().zip(&self.ram[bank].0) {
                                leaf.set(initial.get());
                            }
                            self.directories[bank / 512].link_leaves(bank % 512, data);
                            let alias = LINUX_END / STACK_TOP + bank;
                            let directory = self.directories.get_mut(alias / 512)?;
                            directory.link_leaves(alias % 512, exec);
                            self.pointers.link(alias / 512, directory);
                        }
                        views.active.store(true, Relaxed);
                        #[cfg(test)]
                        { self.views = Some(views); }
                    }
                }
            }
            let (mapped, offset) = header_segment?;
            ram.write(BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, header), elf.get(..64)?).then_some(())?;
            for (field, value) in [
                (core::mem::offset_of!(launch_packet_limits::LaunchPacket, header_segment), mapped),
                (core::mem::offset_of!(launch_packet_limits::LaunchPacket, segment_offset), offset),
                (core::mem::offset_of!(launch_packet_limits::LaunchPacket, program_bias), program_bias),
                (core::mem::offset_of!(launch_packet_limits::LaunchPacket, interpreter_bias), interpreter_base),
            ] { ram.word(BOOT_INFO + field, value as u64); }
            if let Some(loader) = interpreter {
                ram.word(BOOT_INFO + core::mem::offset_of!(launch_packet_limits::LaunchPacket, interpreter_entry), u64_at(loader, 24)?);
            }
            ram.2.store(entry, Relaxed);
        }
        if !ram.permitted(entry, 1, EXEC) || (role == ComponentKind::NicDriver) != (dma_len > 0) {
            return None;
        }
        for region_index in 0..super::guest_memory_layout::REGION_PAGES {
            if let Some(leaf) = OwnedPage::control(ram, role, region_index) {
                let entry = &self.ram[0].0[super::guest_memory_layout::REGION_BASE / PAGE + region_index];
                entry.set(leaf);
                debug_assert_eq!(entry.get().bits() & 7, Perms::Read as u64);
            }
        }
        if role == ComponentKind::Service {
            if ram.limit() != STACK_TOP { return None; }
            self.map(ram, SOCKET_TABLE, SOCKET_TABLE + PAGE, Perms::Read)?;
            self.directories[0].link_leaves(1, &self.ram[1]);
            ram.word(0x3000 + 8, SOCKET_TABLE as u64 | 0x27);
            for i in 0..512 {
                let access = if i < super::guest_memory_layout::SOCKET_ENDPOINTS { GuestPage::Read }
                    else if i < 2 * super::guest_memory_layout::SOCKET_ENDPOINTS { GuestPage::Write }
                    else { GuestPage::Absent };
                ram.word(SOCKET_TABLE + i * 8, access.encode(STACK_TOP + i * PAGE));
            }
            for grant in 0..super::guest_memory_layout::REGION_PAGES {
                for peer in [false, true] {
                    for index in 0..StreamEndpoints::PAGES {
                        let Some(leaf) = OwnedPage::stream(ram, role, grant, index, peer) else { continue };
                        let page = (grant * 2 + peer as usize) * StreamEndpoints::PAGES + index;
                        let address = super::guest_memory_layout::STREAM_BASE + page * PAGE;
                        let page_index = (address - STACK_TOP) / PAGE;
                        let access = if peer { GuestPage::Read } else { GuestPage::Write };
                        self.ram[1].0[page_index].set(leaf);
                        ram.word(SOCKET_TABLE + page_index * 8, access.encode(address));
                    }
                }
            }
        }
        for direction in RpcDirection::ALL {
            for page_index in 0..direction.pages() {
                if let Some(leaf) = OwnedPage::rpc_page(ram, role, direction, page_index) {
                    let address = direction.address() + page_index * PAGE;
                    let entry = &self.ram[address / STACK_TOP].0[address % STACK_TOP / PAGE];
                    entry.set(leaf);
                    let writer = direction.guest_writer() == Some(role);
                    debug_assert_eq!(entry.get().bits() & 7,
                        if writer { Perms::Write } else { Perms::Read } as u64);
                }
            }
        }
        if role == ComponentKind::Service
            && super::guest_memory_layout::DIAGNOSTIC
        {
            let address = super::guest_memory_layout::TEST_REPORT;
            self.map(ram, address, address + PAGE, Perms::Read)?;
        }
        #[cfg(test)]
        self.check_isolation(ram, role);
        Some(dma_len)
    }
}
fn u16_at(b: &[u8], i: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(i..i + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], i: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(i..i + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], i: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?))
}

#[cfg(test)]
impl ExtendedPageTable {
    pub fn jit_translation(&self, ram: &GuestRam, virtual_addr: usize) -> Option<(u64, u64)> {
        let read_word = |address| {
            let mut bytes = [0; 8];
            ram.read(address, &mut bytes)
                .then(|| u64::from_le_bytes(bytes))
        };
        let directory = read_word(guest_page_tables::PROCESS_ROOT + 2 * PAGE + virtual_addr / STACK_TOP * 8)?;
        if directory & 5 != 5 {
            return None;
        }
        let pte =
            read_word((directory as usize & !(PAGE - 1)) + virtual_addr % STACK_TOP / PAGE * 8)?;
        if pte & 5 != 5 {
            return None;
        }
        let gpa = (pte as usize) & !(PAGE - 1);
        let index = gpa.checked_sub(v8_code_range_reservation::BASE)? / STACK_TOP;
        let leaf = ram.high()?.4.get(index)?.0.get(gpa % STACK_TOP / PAGE)?.get().bits();
        Some((leaf & !(PAGE as u64 - 1), leaf & 7))
    }
    pub fn permissions(&self, gpa: usize) -> u64 {
        if let Some(table) = self.storage.and_then(|grant| grant.table(gpa / STACK_TOP)) {
            return u64::from(table[gpa % STACK_TOP / PAGE * 8].load(Relaxed) & 7);
        }
        if let Some((start, mappings)) = self.shared_bank {
            if let Some(table) = gpa.checked_sub(start).and_then(|off| mappings.tables.get(off / STACK_TOP)) {
                return table.0[gpa % STACK_TOP / PAGE].get().bits() & 7;
            }
        }
        if let Some(views) = self.views {
            let bank = gpa / STACK_TOP;
            let tables = if gpa < LINUX_END { &views.data } else { &views.exec };
            let bank_index = (gpa % LINUX_END) / STACK_TOP;
            if let Some(table) = tables.get(bank_index) {
                if self.directories.iter().flat_map(|d| d.entries()).nth(bank) == Some(table.0.as_ptr() as u64 | 7) {
                    return table.0[gpa % STACK_TOP / PAGE].get().bits() & 7;
                }
            }
        }
        if gpa < LINUX_END {
            self.ram[gpa / STACK_TOP].0[gpa % STACK_TOP / PAGE].get().bits() & 7
        } else {
            0
        }
    }
}

mod isolation_checks;


#[cfg(test)]
mod private_ethernet_tests {
    use super::*;
    use super::super::guest_memory_layout::{RpcEndpoint, ReceiveResult, FRAME_CAPACITY};

    #[test]
    fn separate_server_grants_have_independent_data_and_lifetimes() {
        use super::super::guest_memory_layout::local_stream::{ConnectionIndex, LocalStream};
        static FIRST: EthernetPair = EthernetPair::new();
        static SECOND: EthernetPair = EthernetPair::new();
        static CLIENT: EndpointBank = EndpointBank::with_streams(&FIRST, &SECOND);
        static A: EndpointBank = EndpointBank::with_ethernet(&FIRST, EthernetEnd::Second);
        static B: EndpointBank = EndpointBank::with_ethernet(&SECOND, EthernetEnd::Second);
        // No endpoint overlaps another connection, direction or upstream.
        let mut pages = std::collections::BTreeSet::new();
        for (grant, server) in [&A, &B].into_iter().enumerate() {
            for connection_index in ConnectionIndex::all() {
                for peer in [false, true] {
                    let page = &CLIENT.stream_endpoints(grant, peer).unwrap().data[connection_index.index()];
                    let addr = core::ptr::from_ref(page) as usize;
                    assert_eq!(addr % PAGE, 0);
                    assert!(pages.insert(addr));
                    assert!(core::ptr::eq(page, &server.stream_endpoints(0, !peer).unwrap().data[connection_index.index()]));
                }
            }
        }
        let link = |bank: &'static EndpointBank, tx: RpcDirection| {
            let grant = matches!(tx, RpcDirection::AuxiliaryRequest) as usize;
            LocalStream::new(bank.stream_endpoints(grant, false).unwrap(),
                bank.stream_endpoints(grant, true).unwrap()).with_control(&bank.grant(grant).unwrap().0.1)
        };
        let a = link(&A, RpcDirection::Tx);
        let b = link(&B, RpcDirection::Tx);
        let first = link(&CLIENT, RpcDirection::Tx);
        let second = link(&CLIENT, RpcDirection::AuxiliaryRequest);
        for dir in [RpcDirection::AuxiliaryRequest, RpcDirection::AuxiliaryResponse] {
            let granted = CLIENT.guest_page(ComponentKind::Service, dir, 0).unwrap();
            assert!(CLIENT.guest_page(ComponentKind::Service, dir, 1).is_none());
            assert!(!core::ptr::eq(granted, CLIENT.guest_page(ComponentKind::AuxiliaryHandler, dir, 0).unwrap()));
            assert!(!core::ptr::eq(granted, A.guest_page(ComponentKind::Service, dir, 0).unwrap()));
        }
        a.set_listening(true);
        b.set_listening(true);
        first.connect().unwrap();
        assert!(a.accept());
        assert!(!b.accept_pending());
        second.connect().unwrap();
        assert!(b.accept());
        first.write(b"A").unwrap();
        second.write(b"B").unwrap();
        let mut byte = [0];
        assert_eq!(a.read(&mut byte, false), Ok(1));
        assert_eq!(&byte, b"A");
        a.write(b"discard").unwrap();
        A.close_ethernet();
        assert_eq!(first.read(&mut byte, false), Ok(0));
        assert_eq!(b.read(&mut byte, false), Ok(1));
        assert_eq!(&byte, b"B");
        assert_eq!(b.write(b"C"), Ok(1));
        assert_eq!(second.read(&mut byte, false), Ok(1));
        assert_eq!(&byte, b"C");
        CLIENT.close_ethernet();
        assert_eq!(b.read(&mut byte, false), Ok(0));
    }

    #[test]
    fn loopback_and_upstreams_have_disjoint_page_pairs() {
        if !super::super::guest_memory_layout::LOOPBACK_SERVICE { return; }
        use RpcDirection::*;
        let mut pages = Vec::new();
        for (dir, remote) in [(Tx, &PEER_ENDPOINTS), (AuxiliaryRequest, &SECOND_ENDPOINTS), (Request, &FOURTH_ENDPOINTS)] {
            for (local, peer) in [(dir, Rx), (dir.reverse(), Tx)] {
                let page = PRIMARY_ENDPOINTS.guest_page(ComponentKind::Service, local, 0).unwrap();
                assert!(core::ptr::eq(page, remote.guest_page(ComponentKind::Service, peer, 0).unwrap()));
                assert!(!pages.contains(&core::ptr::from_ref(page)));
                pages.push(core::ptr::from_ref(page));
                assert!(PRIMARY_ENDPOINTS.guest_page(ComponentKind::Service, local, 1).is_none());
                assert!(!core::ptr::eq(page, PRIMARY_ENDPOINTS.guest_page(ComponentKind::Process(ProcessBinding::Application), local, 0).unwrap()));
            }
        }
    }

    #[test]
    fn replicated_services_only_share_pages_with_their_own_partner() {
        if !super::super::guest_memory_layout::PAIR_COPY { return; }
        let page = |bank: &'static EndpointBank, dir| bank.guest_page(ComponentKind::Service, dir, 0).unwrap();
        for dir in [RpcDirection::Tx, RpcDirection::Rx] {
            let a = page(&PRIMARY_ENDPOINTS, dir);
            let b = page(&FOURTH_ENDPOINTS, dir);
            assert!(core::ptr::eq(a, page(&PEER_ENDPOINTS, dir.reverse())));
            assert!(core::ptr::eq(b, page(&SECOND_ENDPOINTS, dir.reverse())));
            for bank in [&FOURTH_ENDPOINTS, &SECOND_ENDPOINTS] {
                for other in [RpcDirection::Tx, RpcDirection::Rx, RpcDirection::AuxiliaryRequest, RpcDirection::AuxiliaryResponse] {
                    assert!(!core::ptr::eq(a, page(bank, other)));
                    assert!(!core::ptr::eq(b, page(&PRIMARY_ENDPOINTS, other)));
                }
            }
        }
    }

    #[test]
    fn ethernet_grants_connect_only_the_selected_services() {
        static FIRST: EthernetPair = EthernetPair::new();
        static SECOND: EthernetPair = EthernetPair::new();
        static A: EndpointBank = EndpointBank::with_ethernet(&FIRST, EthernetEnd::First);
        static B: EndpointBank = EndpointBank::with_ethernet(&FIRST, EthernetEnd::Second);
        static C: EndpointBank = EndpointBank::with_ethernet(&SECOND, EthernetEnd::First);
        let port = |bank: &'static EndpointBank| RpcEndpoint {
            outbound: RpcDirection::Tx,
            own: bank.guest_page(ComponentKind::Service, RpcDirection::Tx, 0).unwrap(),
            peer: bank.guest_page(ComponentKind::Service, RpcDirection::Rx, 0).unwrap(),
        };
        let (a, b, c) = (port(&A), port(&B), port(&C));
        assert!(core::ptr::eq(a.own, b.peer) && core::ptr::eq(a.peer, b.own));
        for dir in [RpcDirection::Tx, RpcDirection::Rx] {
            let nic = A.guest_page(ComponentKind::NicDriver, dir, 0).unwrap();
            assert!(!core::ptr::eq(nic, a.own) && !core::ptr::eq(nic, a.peer));
        }
        let short = [1; 14];
        let long = [2; FRAME_CAPACITY];
        let mut input = [0; FRAME_CAPACITY];
        assert!(a.send(&short) && b.send(&long));
        assert!(!a.send(&short));
        assert_eq!(c.receive_ethernet_peer(&mut input), ReceiveResult::Empty);
        assert_eq!(b.receive_ethernet_peer(&mut input), ReceiveResult::Message(short.len()));
        assert_eq!(&input[..short.len()], &short);
        assert_eq!(a.receive_ethernet_peer(&mut input), ReceiveResult::Message(long.len()));
        assert_eq!(input, long);
        assert!(a.send(&short));
        B.close_ethernet();
        assert!(!FIRST.1.pair_live());
        assert!(SECOND.1.pair_live());
        assert_eq!(a.peer.writer_closed.load(Relaxed), 0);
    }
}

#[test]
fn storage_grant_requires_exact_service_segment_and_unique_owner() {
    static BANK: EndpointBank = EndpointBank::new();
    static OWNER: GuestRam = GuestRam::with_endpoint_bank(&[], &BANK);
    static OTHER: GuestRam = GuestRam::new();
    assert!(OWNER.reserve_storage(Some("0"), |_| panic!()).is_none());
    assert!(OWNER.reserve_storage(Some("1501"), |_| panic!()).is_none());
    let len = SERVICE_STACK_BYTES + 256 * (PAGE + 16);
    OWNER.reserve_storage(Some("1"), |size| {
        assert_eq!(size, len + len.div_ceil(STACK_TOP) * PAGE);
        let bytes = Box::leak((0..size+PAGE).map(|_| AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice());
        let start = bytes.as_ptr().align_offset(PAGE);
        bytes.get_mut(start..start+size)
    }).unwrap();
    assert!(OWNER.reserve_storage(Some("1"), |_| panic!()).is_none());
    assert!(OWNER.storage_segment(ComponentKind::Service, HIGH_BASE, len, 0, 6).is_some());
    assert!(OTHER.storage_segment(ComponentKind::Service, HIGH_BASE, len, 0, 6).is_none());
    for (role, address, bytes, file, flags) in [
        (ComponentKind::Process(ProcessBinding::Application), HIGH_BASE, len, 0, 6), (ComponentKind::Service, HIGH_BASE+PAGE, len, 0, 6),
        (ComponentKind::Service, HIGH_BASE, len-PAGE, 0, 6), (ComponentKind::Service, HIGH_BASE, len, 1, 6),
        (ComponentKind::Service, HIGH_BASE, len, 0, 7),
    ] {
        assert!(OWNER.storage_segment(role, address, bytes, file, flags).is_none());
    }
    let grant = OWNER.storage_segment(ComponentKind::Service, HIGH_BASE, len, 0, 6).unwrap();
    grant.data[0].store(77, Relaxed);
    BANK.file_data.wait(|data| *data = Some(&grant.filesystem()[..PAGE]));
    ExtendedPageTable::new().reclaim(&OWNER, None).unwrap();
    assert!(OWNER.storage_segment(ComponentKind::Service, HIGH_BASE, len, 0, 6).is_none());
    assert!(BANK.file_data.wait(|view| view.is_none()));
    assert!(grant.data.iter().chain(grant.leaves).all(|byte| byte.load(Relaxed) == 0));
}

#[test]
fn storage_guest_walk_stops_at_the_exact_grant_boundary() {
    static RAM: GuestRam = GuestRam::new();
    let mut ept = ExtendedPageTable::new();
    let len = 1500 * 256 * (PAGE + 16);
    ept.storage_guest_pages(&RAM, len).unwrap();
    let word = |addr| {
        let mut bytes = [0; 8];
        assert!(RAM.read(addr, &mut bytes));
        u64::from_le_bytes(bytes)
    };
    let end = HIGH_BASE + len;
    let last = end / STACK_TOP * STACK_TOP;
    assert_eq!(word(0x3000 + 8), 0); // gap below the mount
    assert_eq!(word(0x3000 + 16), HIGH_BASE as u64 | 0xe7);
    assert_eq!(word(0x2000 + 8), 0x7027);
    assert_eq!(word(0x7000), (1 << 30) | 0xe7);
    let entry_address = 0x7000 + ((last / STACK_TOP) % 512) * 8;
    assert_eq!(word(entry_address), 0x8027);
    let tail = 0x8000 + (end - last) / PAGE * 8;
    assert_eq!(word(tail - 8), (end - PAGE) as u64 | 0x67);
    assert_eq!(word(tail), 0);
    assert_eq!(word(entry_address + 8), 0);
    assert_eq!(ept.permissions(0x7000), 1);
    assert_eq!(ept.permissions(0x8000), 1);
}


#[test]
fn linux_clients_have_no_shared_socket_page_in_their_ept() {
    static CLIENT: GuestRam = GuestRam::new();
    assert!(RpcDirection::SocketCall.guest_writer().is_none());
    for page_index in 0..RpcDirection::SocketCall.pages() {
        let call = OwnedPage::rpc_page(&CLIENT, ComponentKind::Service, RpcDirection::SocketCall, page_index).unwrap();
        let client = CLIENT.endpoint_bank().socket_endpoint(page_index).unwrap();
        let control = core::ptr::from_ref(client.socket_control()) as u64;
        assert_eq!(call.bits() & !(PAGE as u64 - 1), control);
        assert_eq!(call.bits() & 7, READ);
    }
    for role in [ComponentKind::ResourceManager, ComponentKind::RequestHandler, ComponentKind::AuxiliaryHandler, ComponentKind::NicDriver, ComponentKind::Process(ProcessBinding::Application), ComponentKind::Process(ProcessBinding::Peer), ComponentKind::Process(ProcessBinding::Upstream), ComponentKind::Process(ProcessBinding::ForkVm(0)), ComponentKind::Process(ProcessBinding::ForkGroup),
        ComponentKind::Process(ProcessBinding::ExecGroup), ComponentKind::Process(ProcessBinding::Dedicated(crate::guest_memory_layout::AUXILIARY_ENDPOINT)), ComponentKind::Process(ProcessBinding::Dedicated(crate::guest_memory_layout::RESERVED_EXEC_ENDPOINT)), ComponentKind::Process(ProcessBinding::StreamWriter)] {
        for direction in [RpcDirection::SocketCall, RpcDirection::SocketReturn] {
            for page_index in 0..direction.pages() {
                assert!(OwnedPage::rpc_page(&CLIENT, role, direction, page_index).is_none());
            }
        }
    }
}

#[test]
fn exec_clears_the_addressable_bank_and_reclaim_clears_the_tail() {
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let end = RAM.limit();
    let mut ept = ExtendedPageTable::new();
    let last = end - BANK_BASE - 1;
    HIGH.0[last].store(1, Relaxed);
    HIGH.0[LINUX_END - BANK_BASE - 1].store(2, Relaxed);
    ept.scrub(&RAM, Reset::Exec).unwrap();
    assert_eq!(HIGH.0[last].load(Relaxed), 0);
    if end < LINUX_END {
        assert!(RAM.physical(end).is_none());
        assert_eq!(HIGH.0[LINUX_END - BANK_BASE - 1].load(Relaxed), 2);
    }
    ept.reclaim(&RAM, None).unwrap();
    assert_eq!(HIGH.0[LINUX_END - BANK_BASE - 1].load(Relaxed), 0);
}

// Return the length including the terminator so two pathnames can be packed
// back to back. Stop at NUL before inspecting the next guest address.
pub(super) fn copy_cstr(ram: &GuestRam, start: usize, out: &mut [u8]) -> Result<usize, i32> {
    let mut copied = 0;
    while copied < out.len() {
        let addr = start.checked_add(copied).ok_or(14)?;
        let n = (PAGE - addr % PAGE).min(out.len() - copied);
        if !ram.user_range(addr, n, false) { return Err(14); }
        if ram.with_backing(addr, n, |bytes| {
            for byte in bytes {
                let value = byte.load(core::sync::atomic::Ordering::Relaxed);
                out[copied] = value;
                copied += 1;
                if value == 0 { return true; }
            }
            false
        }).ok_or(14)? { return Ok(copied); }
    }
    Err(36)
}
