#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Guest memory model: per-VM RAM, EPT construction, guest page tables, RPC endpoint table and shared regions, and checked copies in and out of guest memory.
// Note: the monitor still owns process page tables here; see the README for the plan to move them into the guest kernel.
// Each guest owns its RAM. StreamEndpoints and explicitly inherited shared mappings may alias.
use crate::guest_memory_layout::LAUNCH;
#[cfg(test)]
use crate::guest_memory_layout::LaunchGrants;
use super::{guest_memory_layout::DomainKind, jit_reservation};
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering::Relaxed};

mod timed_endpoints;
mod service_storage;
pub(super) use service_storage::ServiceStoragePool;
use service_storage::FreeServicePages;
mod private_frames;
pub(crate) mod file_payload;
#[cfg(not(test))]
type FirmwareFrames = private_frames::PrivateFrames<'static, { (LINUX_END - PAGE_POOL_BASE).div_ceil(STACK_TOP) }, STACK_TOP>;
mod page_entries;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum EptDomain {}
pub(super) type EptGeneration = super::generation::Generation<EptDomain>;
pub(crate) use page_entries::{GuestPhysAddr, GuestVirtAddr};
mod file_mappings;
mod free_pages;
mod shared_mappings;
#[cfg(test)]
pub(crate) use shared_mappings::FRAME_COUNT as SHARED_PAGES;
mod reservations;
mod sparse_pages;
use sparse_pages::SparsePages;
use page_entries::{AtomicLeaf, EptDirectory, EptLeaf, GuestPage, HostFrame, EptPermissions};

pub(crate) mod workload { include!(env!("WORKLOAD_FILES")); }
mod command_line;
pub(super) use command_line::CommandLine;
mod page_table;
pub(crate) use page_table::{PageTable, PAGE};
pub(crate) const ENTRY: usize = 0x10_0000;
use super::guest_memory_layout::RpcDirection;
use super::guest_memory_layout::local_stream::StreamEndpoints;
mod rpc_endpoint_table;
pub(crate) use rpc_endpoint_table::RpcEndpointTable;
pub(super) use rpc_endpoint_table::{
    APPLICATION_ENDPOINTS, PEER_ENDPOINTS, PROCESS_ENDPOINT_TABLES,
};
#[cfg(test)]
pub(super) use rpc_endpoint_table::{EthernetEnd, EthernetPair, UPSTREAM_ENDPOINTS, COMPANION_ENDPOINTS};

const SERVICE_FILE_STORAGE: usize = 0x1a_0000;
const _: () = {
    use super::resource_manager_calls::{GRANT_PAGE_COUNT, PAGE_WINDOW};
    assert!(PAGE_WINDOW + GRANT_PAGE_COUNT * PAGE <= STACK_TOP);
};
pub(crate) const DMA: usize = super::guest_memory_layout::DMA_BASE;
pub(crate) const STACK_TOP: usize = 0x20_0000;
const SOCKET_TABLE: usize = 0x9000;
const _: () = assert!(super::guest_memory_layout::SOCKET_BASE == STACK_TOP
    && STACK_TOP + 2 * super::guest_memory_layout::SOCKET_ENDPOINTS * PAGE <= HIGH_BASE
    && SOCKET_TABLE + PAGE < super::guest_memory_layout::SERVICE_LIBRARY_BASE);
use super::guest_memory_layout::{LARGE_SERVICE_STACK, SERVICE_PRIVATE_BYTES};
#[allow(dead_code)]
pub(crate) use toy_linux_abi::guest_page_tables;
pub(crate) use toy_abi::launch_packet_limits;
pub(crate) const BOOT_ROOT: usize = guest_page_tables::PROCESS_ROOT;
use super::guest_kernel_local_syscalls;
pub(crate) use guest_kernel_local_syscalls::GUEST_KERNEL_ENTRY;
pub(crate) const GUEST_KERNEL_STACK_TOP: usize = GUEST_KERNEL_ENTRY + 2 * PAGE;
#[repr(C, align(4096))]
struct SharedCode([u8; 5 * PAGE]);
pub(super) const GUEST_KERNEL_IMAGE: &[u8; 5 * PAGE] = include_bytes!(env!("GUEST_KERNEL_IMAGE"));
static GUEST_KERNEL: SharedCode = SharedCode(*GUEST_KERNEL_IMAGE);

pub(crate) const GDT: usize = 0x4000;
const TSS: usize = 0x5000;
const TSS_BYTES: usize = 104;
// Keep each hardware task-state segment 16-byte aligned.
const TSS_STRIDE: usize = TSS_BYTES.next_multiple_of(16);
use toy_abi::launch_config::FIRST_TSS_SELECTOR;
// Keep the boot TSS page. Reserve additional supervisor pages only for
// process contexts that do not fit there. No record crosses a page.
const TSS_RECORDS_PER_PAGE: usize = PAGE / TSS_STRIDE;
const TSS_CAPACITY: usize = super::guest_memory_layout::THREAD_CONTEXT_LIMIT;
const EXTRA_TSS_BASE: usize = super::guest_memory_layout::TEST_REPORT + PAGE;
const EXTRA_TSS_PAGES: usize = super::guest_memory_layout::MAX_THREAD_CONTEXTS
    .div_ceil(TSS_RECORDS_PER_PAGE) - 1;
pub(super) const EXTRA_TSS: core::ops::Range<usize> =
    EXTRA_TSS_BASE..EXTRA_TSS_BASE + EXTRA_TSS_PAGES * PAGE;
use guest_kernel_local_syscalls::VDSO;
use super::guest_kernel_local_syscalls::{ClockPage, CLOCK_PAGE};
const _: () = assert!(CLOCK_PAGE == GUEST_KERNEL_ENTRY + size_of::<SharedCode>());
const TRAP_STACK_BASE: usize = VDSO + PAGE;

static CLOCK: ClockPage = ClockPage::new();
#[repr(C, align(4096))]
struct ClockVdso([u8; PAGE]);
static VDSO_CODE: ClockVdso = ClockVdso(*include_bytes!(concat!(env!("GUEST_KERNEL_IMAGE"), ".vdso")));

// Only CPU zero publishes. Each clock is a complete aligned snapshot.
pub(super) fn publish_clock(ms: u64) {
    CLOCK.monotonic_ms.store(ms, Relaxed);
    if let Some((seconds, ns)) = crate::tsc_ticks::clock(0) {
        CLOCK.realtime_ms.store(seconds * 1000 + ns / 1_000_000, Relaxed);
    }
}

pub(crate) use super::guest_kernel_local_syscalls::SIGNAL_ACTIONS;
// Process-wide supervisor state, copied along with signal dispositions on fork.
pub(crate) const SESSION_LEADER: usize = SIGNAL_ACTIONS + size_of::<guest_kernel_local_syscalls::SignalDispositions>();
const _: () = assert!(SESSION_LEADER + 8 <= SIGNAL_ACTIONS + PAGE);
// Worker contexts beyond the guest kernel prefix use a separate supervisor-only bank.
const PREFIX_STACKS: usize = (SIGNAL_ACTIONS - TRAP_STACK_BASE) / (2 * PAGE);
// A large peer uses the top of its private bank for trap stacks. Exclude
// these supervisor pages from ELF loading, heap grants and fork copies.
const LOW_STACK_BASE: usize = EXTRA_TSS.end;
const HIGH_TRAP_STACKS: bool = LOW_STACK_BASE + EXTRA_STACK_BYTES > super::resource_manager_calls::PAGE_WINDOW;
const EXTRA_STACK_BYTES: usize = super::guest_memory_layout::MAX_THREAD_CONTEXTS.saturating_sub(PREFIX_STACKS) * 2 * PAGE;
// High stacks must end at the current bank's limit. A sibling with a
// larger address space cannot determine a smaller process's supervisor addresses.
const fn extra_stacks(limit: usize) -> core::ops::Range<usize> {
    let base = if HIGH_TRAP_STACKS { limit - EXTRA_STACK_BYTES } else { LOW_STACK_BASE };
    base..base + EXTRA_STACK_BYTES
}
const _: () = assert!(super::guest_memory_layout::MAX_THREAD_CONTEXTS <= TSS_CAPACITY
    && FIRST_TSS_SELECTOR + super::guest_memory_layout::MAX_THREAD_CONTEXTS * 16 <= PAGE
    && EXTRA_TSS.end <= guest_kernel_local_syscalls::TSS_BASE_MASK + 1
    && EXTRA_TSS.end <= super::resource_manager_calls::PAGE_WINDOW
    && (EXTRA_STACK_BYTES == 0 || super::guest_memory_layout::RPC_ENDPOINT_END <= extra_stacks(LINUX_END).start)
    && (HIGH_TRAP_STACKS || extra_stacks(LINUX_END).end <= super::resource_manager_calls::PAGE_WINDOW)
    && SIGNAL_ACTIONS + PAGE <= LINUX_USER_START
    && size_of::<super::guest_kernel_local_syscalls::SignalAction>() * super::guest_kernel_local_syscalls::SIGNAL_COUNT <= PAGE);
pub(crate) fn tss_address(thread_index: usize) -> usize {
    let page = thread_index / TSS_RECORDS_PER_PAGE;
    let base = if page == 0 { TSS } else { EXTRA_TSS_BASE + (page - 1) * PAGE };
    base + thread_index % TSS_RECORDS_PER_PAGE * TSS_STRIDE
}

#[test]
fn task_segments_fit_their_supervisor_pages() {
    let mut end = TSS;
    for index in 0..TSS_CAPACITY {
        let start = tss_address(index);
        let descriptor = (start << 16) | (0x8b << 40) | (TSS_BYTES - 1);
        assert_eq!((descriptor >> 16) & guest_kernel_local_syscalls::TSS_BASE_MASK, start);
        assert!(start >= end && start % 16 == 0);
        end = start + TSS_BYTES;
        assert_eq!(start / PAGE, (end - 1) / PAGE);
        assert!(tss_selector(index) + 16 <= PAGE);
        if index < TSS_RECORDS_PER_PAGE {
            assert!(end <= guest_page_tables::FIRST_USER_TABLE);
        } else if index < super::guest_memory_layout::MAX_THREAD_CONTEXTS {
            assert!(EXTRA_TSS.contains(&start) && end <= PROCESS_GRANT_BASE);
        }
    }
}
pub(crate) fn tss_selector(thread_index: usize) -> usize { FIRST_TSS_SELECTOR + thread_index * 16 }
impl GuestRam {
    pub(super) fn extra_stacks(&self) -> core::ops::Range<usize> {
        extra_stacks(self.limit())
    }
    // Reserve a 16-byte aligned header above the hardware interrupt frame.
    pub(crate) fn guest_kernel_context(&self, thread_index: usize) -> usize { self.trap_stack_top(thread_index) - core::mem::size_of::<super::guest_kernel_local_syscalls::ThreadContext>() }
    pub(crate) fn process_ids_address(&self, thread_index: usize) -> usize {
        self.guest_kernel_context(thread_index) + core::mem::offset_of!(super::guest_kernel_local_syscalls::ThreadContext, pid)
    }
    pub(crate) fn clear_tid_address(&self, thread_index: usize) -> usize {
        self.guest_kernel_context(thread_index) + core::mem::offset_of!(super::guest_kernel_local_syscalls::ThreadContext, clear_tid)
    }
    pub(crate) fn signal_mask_address(&self, thread_index: usize) -> usize {
        self.guest_kernel_context(thread_index) + core::mem::offset_of!(super::guest_kernel_local_syscalls::ThreadContext, signal_mask)
    }
    fn trap_stack_top(&self, thread_index: usize) -> usize {
        if thread_index < PREFIX_STACKS { TRAP_STACK_BASE + (thread_index + 1) * 2 * PAGE }
        else { self.extra_stacks().start + (thread_index - PREFIX_STACKS + 1) * 2 * PAGE }
    }
}
fn context_count(domain_kind: DomainKind) -> usize {
    match domain_kind {
        DomainKind::Process(grants) => grants.contexts,
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver => 1,
    }
}

// The low 2 MiB retain the original layout. Only the Linux task gets private
// backing above 4 MiB for conventional static x86-64 Linux executables.
// Large process page tables and guest kernel stacks can extend past the native
// guest entry point. Keep the whole prefix supervisor-only for Linux.
pub(crate) const LINUX_USER_START: usize = if guest_kernel_local_syscalls::PROCESS_MEMORY_MIB >= 512 { SIGNAL_ACTIONS + PAGE } else { ENTRY };
const _: () = assert!(LINUX_USER_START == guest_kernel_local_syscalls::COPY_START
    && LINUX_USER_START <= super::guest_memory_layout::BASE && guest_kernel_local_syscalls::COPY_END <= super::guest_memory_layout::BASE
    && GDT == 0x4000 && TSS + PAGE <= 1 << 16);
// Keep the device window clear. A process needs no service file storage,
// so its grants can follow the DMA range and any low supervisor stacks.
// Leave a guard below the user stack and use the remaining low pages.
pub(super) const PROCESS_GRANT_BASE: usize = {
    let after_dma = DMA + super::guest_memory_layout::DMA_BYTES;
    let after_stacks = if HIGH_TRAP_STACKS { LOW_STACK_BASE } else { LOW_STACK_BASE + EXTRA_STACK_BYTES };
    if after_stacks > after_dma { after_stacks } else { after_dma }
};
const STACK_CAPACITY: usize = (STACK_TOP - PROCESS_GRANT_BASE) / PAGE
    - super::resource_manager_calls::GRANT_PAGE_COUNT - 1;
pub(super) const LINUX_STACK_BYTES: usize =
    LAUNCH.initial_stack_pages.resolve(STACK_CAPACITY, STACK_CAPACITY) * PAGE;
const _: () = assert!(STACK_TOP - LINUX_STACK_BYTES <= launch_packet_limits::STACK_COPY_START
    && launch_packet_limits::STACK_COPY_START < launch_packet_limits::INITIAL_STACK_END
    && launch_packet_limits::INITIAL_STACK_END <= STACK_TOP
    && super::guest_memory_layout::TEST_REPORT + PAGE <= PROCESS_GRANT_BASE);
// The fixed-address ELF exception begins beyond the entire IPC window.
const _: () = assert!(launch_packet_limits::INITIAL_STACK_END >= super::guest_memory_layout::RPC_ENDPOINT_END);
const HIGH_BASE: usize = super::guest_memory_layout::SERVICE_STORAGE_BASE;
// A process can start a fixed ELF whose PT_LOAD crosses the normal shared-mmap
// window. Its own bank backs those pages exclusively for that executable.
const PAGE_POOL_BASE: usize = if super::guest_memory_layout::FORK_VM_COUNT != 0 || super::guest_memory_layout::LAUNCH.container { STACK_TOP } else { HIGH_BASE };
pub(super) static JIT_PUBLISH: AtomicU64 = AtomicU64::new(0);
pub(super) static JIT_REOPEN: AtomicU64 = AtomicU64::new(0);
pub(crate) const HAS_JIT_RESERVATION: bool = LAUNCH.reserve_jit_range;
pub(crate) const LINUX_END: usize = if guest_kernel_local_syscalls::LARGE_PROCESS {
    assert!(LAUNCH.auxiliary.has_fork_group() || super::guest_memory_layout::PRIVATE_ETHERNET);
    guest_kernel_local_syscalls::PROCESS_MEMORY_MIB << 20
} else if HAS_JIT_RESERVATION || LAUNCH.auxiliary.has_fork_group() || super::guest_memory_layout::PRIVATE_ETHERNET
    || LAUNCH.image_memory_mib > 64 {
    // The second image has its own interpreter and imports, even when the primary is Redis.
    128 << 20
} else if super::guest_memory_layout::LAUNCH.container || LAUNCH.image_memory_mib > 48 {
    64 << 20
} else if LAUNCH.image_memory_mib > 32 {
    48 << 20
} else {
    32 << 20
};
// A private primary (including its exec VM) can use a smaller slice of
// its assigned bank. The guest page directories cover whole 2 MiB regions.
pub(super) const APPLICATION_END: usize = match LAUNCH.application_memory_mib {
    None => 128 << 20,
    Some(value) if value.is_empty() => 128 << 20,
    Some(value) => {
        let Ok(mib) = usize::from_str_radix(value, 10) else { panic!("invalid PRIMARY_MEMORY_MIB") };
        assert!(mib >= 128, "PRIMARY_MEMORY_MIB must be at least 128");
        assert!(mib <= LINUX_END >> 20, "PRIMARY_MEMORY_MIB exceeds the memory bank");
        assert!(mib % 2 == 0, "PRIMARY_MEMORY_MIB must cover whole 2 MiB regions");
        mib << 20
    }
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeapBudget(usize);
impl HeapBudget {
    pub(crate) const FULL: Self = Self(LINUX_END - HIGH_BASE);
    pub(crate) fn pages(count: u32) -> Option<Self> {
        let bytes = (count as usize).checked_mul(PAGE)?;
        (bytes <= Self::FULL.0).then_some(Self(bytes))
    }
}

const JIT_BYTES: usize = if HAS_JIT_RESERVATION { jit_reservation::BACKED } else { 0 };
// One guest page table covers the entire physically backed code window.
const JIT_PT: usize = 0x50000;
const USER_PTE: u64 = 0x67; // present, writable, user, accessed, dirty
const STAGING_PTE: u64 = USER_PTE | (1 << 9); // software-owned marker

pub(super) fn guest_pte_address(GuestVirtAddr(addr): GuestVirtAddr) -> usize {
    guest_leaf_table(addr / STACK_TOP) + (addr % STACK_TOP / PAGE) * size_of::<u64>()
}
const fn guest_leaf_table(table_index: usize) -> usize {
    guest_page_tables::leaf_table(guest_page_tables::FIRST_USER_TABLE, table_index)
}
const fn low_leaf_end(banks: usize) -> usize {
    let count = if banks > guest_page_tables::LOW_LEAF_BANKS { guest_page_tables::LOW_LEAF_BANKS } else { banks };
    guest_page_tables::FIRST_USER_TABLE + count * PAGE
}
const LEAF_TABLE_END: usize = low_leaf_end(LINUX_END / STACK_TOP);
const _: () = if LINUX_END / STACK_TOP > guest_page_tables::LOW_LEAF_BANKS {
    let upper_end = if LINUX_END / STACK_TOP > 512 { guest_page_tables::UPPER_PAGE_DIRECTORY + PAGE } else { guest_leaf_table(LINUX_END / STACK_TOP) };
    assert!(upper_end <= LINUX_END && (!HIGH_TRAP_STACKS || upper_end <= extra_stacks(LINUX_END).start));
};
const _: () = assert!(LEAF_TABLE_END <= GUEST_KERNEL_ENTRY && (!HAS_JIT_RESERVATION || LEAF_TABLE_END <= JIT_PT));
// Runtime images can need an interpreter even on a boot with no packaged files.
const FILE_BANKS: usize = LINUX_END / STACK_TOP;
// Storage grants can span two GiB. The executable aliases for a large
// process may require a third directory even though its own RAM fits in two.
const EPT_DIRECTORIES: usize = {
    let count = (LINUX_END / STACK_TOP + FILE_BANKS).div_ceil(512);
    if count < 2 { 2 } else { count }
};
const _: () = assert!(LINUX_END / STACK_TOP + FILE_BANKS <= 512 * EPT_DIRECTORIES);
const _: () = assert!(!HAS_JIT_RESERVATION || LINUX_END / STACK_TOP + FILE_BANKS <= jit_reservation::BASE / STACK_TOP);

#[repr(C, align(4096))]
pub(crate) struct EptLeafTable([AtomicLeaf; 512]);
const _: () = assert!(size_of::<EptLeafTable>() == PAGE);
impl EptLeafTable {
    const fn empty() -> Self { Self([const { AtomicLeaf::empty() }; 512]) }
}

// Only the heap banks of an interpreted process use these EPT leaves.
struct FileViews {
    data: [EptLeafTable; FILE_BANKS],
    exec: [EptLeafTable; FILE_BANKS],
    active: AtomicBool,
}
impl FileViews {
    fn protect(&self, page: usize, physical: HostFrame, execute: bool) -> bool {
        let table_index = page / STACK_TOP;
        let page_index = page % STACK_TOP / PAGE;
        let data = &self.data[table_index].0[page_index];
        let exec = &self.exec[table_index].0[page_index];

        let alias = if execute { physical.leaf(EptPermissions::Execute) } else { EptLeaf::EMPTY };
        if exec.get() == alias && data.get() != EptLeaf::EMPTY { return false; }
        if execute {
            data.set(physical.leaf(EptPermissions::Read));
            exec.set(physical.leaf(EptPermissions::Execute));
        } else {
            exec.set(EptLeaf::EMPTY);
            data.set(physical.leaf(EptPermissions::Write));
        }
        true
    }
}
// Reserve multi-process banks through UEFI. Even small banks exceed the
// EFI image size limit when multiplied by enough workers.
const FIRMWARE_PAGE_POOLS: bool = super::guest_memory_layout::FORK_VM_COUNT != 0 || super::guest_memory_layout::PRIVATE_ETHERNET;
const STATIC_PAGE_POOL_BYTES: usize = if FIRMWARE_PAGE_POOLS { 0 } else { LINUX_END - PAGE_POOL_BASE };
#[cfg(not(test))]
pub(crate) fn reserve_page_pool(index: usize, allocate: impl FnOnce(usize) -> Option<&'static mut [AtomicU8]>) -> Option<()> {
    if FIRMWARE_PAGE_POOLS {
        let backing_pages = PAGE_POOL_STORAGE.get(index)?;
        let bytes = allocate(LINUX_END - PAGE_POOL_BASE)?;
        if bytes.len() != LINUX_END - PAGE_POOL_BASE || bytes.as_ptr() as usize % PAGE != 0 { return None; }
        backing_pages.8.wait(|backing| if backing.is_some() { None } else { *backing = Some(FirmwareFrames::new(bytes)?); Some(()) })?;
    }
    Some(())
}
#[cfg(test)]
mod test_backing;
#[repr(C, align(4096))]
pub(crate) struct LinuxPages(
    #[cfg(not(test))] [AtomicU8; STATIC_PAGE_POOL_BYTES],
    #[cfg(test)] test_backing::TestBacking,
    [AtomicU8; JIT_BYTES],
    AtomicUsize,
    FileViews,
    [EptLeafTable; if HAS_JIT_RESERVATION { 2 } else { 0 }],
    file_mappings::FileMappings,
    [shared_mappings::SharedPageMappings; shared_mappings::ENABLED as usize],
    AtomicBool, // fixed executable owns the normally shared low range
    #[cfg(not(test))] super::monitor_lock::MonitorLock<Option<FirmwareFrames>>,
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
    fn apply(self, backing_pages: &mut [AtomicU8], addr: usize) -> Option<()> {
        if addr % PAGE != 0 { return None; }
        let offset = addr.checked_sub(PAGE_POOL_BASE)?;
        let page: &mut [AtomicU8; PAGE] = backing_pages
            .get_mut(offset..offset.checked_add(PAGE)?)?.try_into().ok()?;
        // With exclusive access, eight adjacent byte operations compile into
        // a word copy even on the size-optimized UEFI target. No casts or
        // additional alignment requirements on the backing allocation.
        const _: () = assert!(PAGE % 8 == 0);
        let (words, _) = page.as_chunks_mut::<8>();
        match self {
            Self::Read(out) => {
                let (dst, _) = out.as_chunks_mut::<8>();
                for i in 0..words.len() {
                    let [a, b, c, d, e, f, g, h] = &mut words[i];
                    dst[i] = [
                        *a.get_mut(), *b.get_mut(), *c.get_mut(), *d.get_mut(),
                        *e.get_mut(), *f.get_mut(), *g.get_mut(), *h.get_mut(),
                    ];
                }
            }
            Self::Write(input) => {
                let (src, _) = input.as_chunks::<8>();
                for i in 0..words.len() {
                    let [a, b, c, d, e, f, g, h] = &mut words[i];
                    [
                        *a.get_mut(), *b.get_mut(), *c.get_mut(), *d.get_mut(),
                        *e.get_mut(), *f.get_mut(), *g.get_mut(), *h.get_mut(),
                    ] = src[i];
                }
            }
        }
        Some(())
    }
}

#[test]
fn stopped_page_transfer_checks_the_entire_bank_span() {
    let mut backing_pages = [const { AtomicU8::new(0x55) }; 3 * PAGE - 1];
    let mut page = [0; PAGE];
    for (i, b) in page.iter_mut().enumerate() { *b = i as u8; }
    for bad in [PAGE_POOL_BASE - PAGE, PAGE_POOL_BASE + 1, PAGE_POOL_BASE + 2 * PAGE, usize::MAX & !(PAGE - 1)] {
        assert!(PageTransfer::Write(&page).apply(&mut backing_pages, bad).is_none());
    }
    assert!(backing_pages.iter().all(|b| b.load(Relaxed) == 0x55));
    PageTransfer::Write(&page).apply(&mut backing_pages, PAGE_POOL_BASE + PAGE).unwrap();
    for (i, byte) in backing_pages[PAGE..2 * PAGE].iter().enumerate() {
        assert_eq!(byte.load(Relaxed), page[i]);
    }
    let mut copy = [0; PAGE];
    PageTransfer::Read(&mut copy).apply(&mut backing_pages, PAGE_POOL_BASE + PAGE).unwrap();
    assert_eq!(copy, page);
    assert!(backing_pages[..PAGE].iter().chain(&backing_pages[2 * PAGE..]).all(|b| b.load(Relaxed) == 0x55));
}

impl LinuxPages {
    // Keep shared views scoped to the bank lock.
    fn with_bytes<T>(&self, range: core::ops::Range<usize>, f: impl FnOnce(&[AtomicU8]) -> T) -> Option<T> {
        #[cfg(not(test))]
        if FIRMWARE_PAGE_POOLS { return self.8.wait(|backing| Some(f(backing.as_mut()?.expose(range)?))); }
        Some(f(self.0.get(range)?))
    }

    // Only for stopped images or unmapped private pages. Validate the
    // entire span before clearing, then publish the PTEs after releasing it.
    fn reset_bytes(&self, end: usize, reset: MemoryReset) -> Option<()> {
        #[cfg(not(test))]
        if FIRMWARE_PAGE_POOLS {
            return self.8.wait(|frames| frames.as_mut()?.reset(end.checked_sub(PAGE_POOL_BASE)?, reset));
        }
        self.clear_bytes(PAGE_POOL_BASE, match reset {
            MemoryReset::Exec => end,
            MemoryReset::Reclaim => LINUX_END,
        })
    }

    fn clear_bytes(&self, start: usize, end: usize) -> Option<()> {
        let range = start.checked_sub(PAGE_POOL_BASE)?..end.checked_sub(PAGE_POOL_BASE)?;
        #[cfg(not(test))]
        if FIRMWARE_PAGE_POOLS {
            return self.8.wait(|backing| backing.as_mut()?.clear(range));
        }
        for byte in self.0.get(range)? { byte.store(0, Relaxed); }
        Some(())
    }

    #[expect(clippy::large_stack_frames, reason = "const initializer for static guest RAM, never called on a monitor stack")]
    pub(crate) const fn new() -> Self {
        Self(
            #[cfg(not(test))]
            [const { AtomicU8::new(0) }; STATIC_PAGE_POOL_BYTES],
            #[cfg(test)]
            test_backing::TestBacking::new(),
            [const { AtomicU8::new(0) }; JIT_BYTES],
            AtomicUsize::new(0),
            FileViews {
                data: [const { EptLeafTable::empty() }; FILE_BANKS],
                exec: [const { EptLeafTable::empty() }; FILE_BANKS],
                active: AtomicBool::new(false),
            },
            [const { EptLeafTable::empty() }; if HAS_JIT_RESERVATION { 2 } else { 0 }],
            file_mappings::FileMappings::new(),
            [const { shared_mappings::SharedPageMappings::empty() }; shared_mappings::ENABLED as usize],
            AtomicBool::new(false),
            #[cfg(not(test))] super::monitor_lock::MonitorLock::new(None),
        )
    }
}

pub(crate) const PAGE_POOLS: usize = super::guest_memory_layout::ADDITIONAL_PROCESSES + super::guest_memory_layout::FORK_VM_COUNT + super::guest_memory_layout::PRIVATE_ETHERNET as usize + 1 + (LAUNCH.auxiliary.has_storage_pair() || super::guest_memory_layout::EXEC_CHILD) as usize
    + (LAUNCH.auxiliary.has_storage_pair() || LAUNCH.auxiliary.has_fork_group() || LAUNCH.auxiliary.has_stream_writer()) as usize;
static BANK_CLAIMED: [AtomicBool; PAGE_POOLS] = [const { AtomicBool::new(false) }; PAGE_POOLS];
static PAGE_POOL_STORAGE: [LinuxPages; PAGE_POOLS] = [const { LinuxPages::new() }; PAGE_POOLS];

pub(crate) type ImageFiles = &'static [(&'static str, &'static [u8])];
// A process and every fork using its grant share one boot allocation.
pub(crate) struct BootFilesystem {
    pub name: &'static str,
    pub index: &'static [(&'static str, u64)],
    pub bytes: usize,
    files: super::monitor_lock::MonitorLock<MountedImage>,
}
impl BootFilesystem {
    pub(crate) const fn new(name: &'static str, index: &'static [(&'static str, u64)], bytes: usize, files: ImageFiles) -> Self {
        Self { name, index, bytes, files: super::monitor_lock::MonitorLock::new(MountedImage::flat(files)) }
    }
    pub(crate) fn install(&self, files: ImageFiles) {
        self.files.wait(|target| *target = MountedImage::flat(files));
    }
    pub(crate) fn install_directory(&self, directory: toy_abi::image_directory::ImageDirectoryView<'static>,
        payload: &'static [u8], paths: &'static mut [u8], storage: &'static mut [(&'static str, &'static [u8])]) -> Option<()> {
        let files = file_payload::bind_directory(&directory, payload, paths, storage)?;
        self.files.wait(|target| *target = MountedImage { files, directory: Some(directory) });
        Some(())
    }
}

pub(crate) static APPLICATION_FILESYSTEM: BootFilesystem = BootFilesystem::new(
    "toy.bin", workload::PACKAGE_META, workload::PAYLOAD_BYTES, workload::FILES,
);

#[derive(Clone, Copy)]
struct MountedImage {
    files: ImageFiles,
    directory: Option<toy_abi::image_directory::ImageDirectoryView<'static>>,
}
impl MountedImage {
    const fn flat(files: ImageFiles) -> Self { Self { files, directory: None } }

    fn executable(self, path: &[u8]) -> Option<&'static [u8]> {
        let Some(directory) = self.directory else {
            return self.files.iter().find(|(name, _)| name.as_bytes() == path).map(|f| f.1);
        };
        let entry = directory.resolve_regular(path, &mut [0; 4096])?;
        let index = self.files.binary_search_by(|(name, _)| name.as_bytes()[1..].cmp(entry.path)).ok()?;
        Some(self.files[index].1)
    }
}

enum FileSource {
    Boot(&'static BootFilesystem),
    Embedded(ImageFiles),
}

#[derive(Clone, Copy)]
struct StorageGrant {
    backing: &'static [AtomicU8],
    metadata: &'static [AtomicU8],
    data: &'static [AtomicU8],
    // Hardware leaf tables are built before publication and never guest-mapped.
    leaves: &'static [AtomicU8],
}
impl StorageGrant {
    fn mapped_bytes(self) -> usize {
        self.data.len() + if self.metadata.is_empty() { 0 } else { PAGE + self.metadata.len().next_multiple_of(PAGE) }
    }

    fn filesystem(self) -> &'static [AtomicU8] {
        &self.data[SERVICE_PRIVATE_BYTES..]
    }
    fn table(self, table_index: usize) -> Option<&'static [AtomicU8]> {
        self.leaves.chunks_exact(PAGE).nth(table_index.checked_sub(HIGH_BASE / STACK_TOP)?)
    }
}

#[repr(C, align(4096))]
pub(crate) struct GuestRam(
    #[cfg(test)] [AtomicU8; STACK_TOP],
    #[cfg(not(test))] super::monitor_lock::MonitorLock<Option<&'static [AtomicU8]>>,
    [AtomicU8; LINUX_END / PAGE],
    AtomicUsize,
    AtomicUsize, // leased high-memory bank or usize::MAX
    AtomicUsize, // initial process break
    AtomicUsize, // current process break
    AtomicU64, // EPT generation for this VM, including native images
    AtomicUsize, // maximum heap bytes above the loaded image
    FileSource,
    &'static RpcEndpointTable, // IPC backing granted to this address space
    super::monitor_lock::MonitorLock<Option<StorageGrant>>, // private service filesystem grant
    super::monitor_lock::MonitorLock<SparsePages>,
    #[cfg(test)] Option<&'static LinuxPages>, // independent backing for parallel test fixtures
);
const LINUX_SP: usize = launch_packet_limits::INITIAL_SP;
pub(crate) const BOOT_INFO: usize = GUEST_KERNEL_STACK_TOP - PAGE;
#[cfg(test)]
pub fn socket_endpoint(endpoint_index: usize) -> Option<super::guest_memory_layout::RpcEndpoint<'static>> {
    APPLICATION_ENDPOINTS.socket_endpoint(endpoint_index)
}
impl GuestRam {
    #[cfg_attr(test, expect(clippy::large_stack_frames, reason = "static test RAM includes low frames"))]
    pub(crate) const fn new() -> Self {
        Self::with_filesystem(&APPLICATION_FILESYSTEM, &APPLICATION_ENDPOINTS)
    }
    #[cfg_attr(test, expect(clippy::large_stack_frames, reason = "static test RAM includes low frames"))]
    pub(crate) const fn with_filesystem(files: &'static BootFilesystem, endpoints: &'static RpcEndpointTable) -> Self {
        let mut ram = Self::with_rpc_endpoints(&[], endpoints);
        ram.8 = FileSource::Boot(files);
        ram
    }
    #[cfg_attr(test, expect(clippy::large_stack_frames, reason = "static test RAM includes low frames"))]
    pub(crate) const fn with_rpc_endpoints(files: ImageFiles, rpc_endpoints: &'static RpcEndpointTable) -> Self {
        Self(
            #[cfg(test)] [const { AtomicU8::new(0) }; STACK_TOP],
            #[cfg(not(test))] super::monitor_lock::MonitorLock::new(None),
            [const { AtomicU8::new(0) }; LINUX_END / PAGE],
            AtomicUsize::new(0),
            AtomicUsize::new(usize::MAX),
            AtomicUsize::new(0),
            AtomicUsize::new(0),
            AtomicU64::new(0),
            AtomicUsize::new(LINUX_END),
            FileSource::Embedded(files),
            rpc_endpoints,
            super::monitor_lock::MonitorLock::new(None),
            super::monitor_lock::MonitorLock::new(SparsePages::EMPTY),
            #[cfg(test)] None,
        )
    }
    // Called after the service and its clients have all detached. The
    // published tmpfs view excludes the private service stack.
    fn revoke_storage(&self) -> Option<FreeServicePages> {
        let grant = self.10.wait(|storage| storage.take())?;
        self.rpc_endpoints().file_data.wait(|data| {
            if data.is_some_and(|view| view.as_ptr() == grant.filesystem().as_ptr()) {
                *data = None;
            }
        });
        for byte in grant.backing { byte.store(0, Relaxed); }
        Some(FreeServicePages(grant.backing))
    }

    pub(super) fn publish_file_data(&self) -> Option<()> {
        let count = super::guest_memory_layout::FILE_PAGES;
        if count == 0 { return Some(()); }
        let grant = self.10.wait(|owner| *owner)?;
        if count >= grant.filesystem().len() / (PAGE + 16) { return Some(()); }
        self.rpc_endpoints().file_data.wait(|data| {
            if data.is_some() { return None; }
            *data = Some(grant.filesystem().get(..count * PAGE)?);
            Some(())
        })
    }
    pub(super) fn map_tmpfs(&self, first: usize, len: usize, prot: u8) -> Result<usize, i32> {
        self.shared().ok_or(19)?.map_file(self, first, len, prot)
    }
    fn storage_segment(&self, domain_kind: DomainKind, addr: usize, mem: usize, file_size: usize, flags: u32) -> Option<StorageGrant> {
        if domain_kind != DomainKind::Service || addr != HIGH_BASE || file_size != 0 || flags != 6 { return None; }
        self.10.wait(|storage| storage.filter(|grant| grant.data.len() == mem))
    }
    pub(crate) fn rpc_endpoints(&self) -> &'static RpcEndpointTable { self.9 }
    pub(crate) fn mount_runtime_files(&self, directory: &[u8], payload: &[u8], limits: toy_abi::image_handoff::ImageLimits) -> Option<()> {
        self.rpc_endpoints().runtime_files.wait(|files| files.install(directory, payload, limits))
    }

    pub(crate) fn has_image_files(&self) -> bool {
        self.rpc_endpoints().runtime_files.wait(|files| files.is_mounted()) || !self.image_files().is_empty()
    }

    // A borrow must end before reclamation. Never fall through to a boot file
    // when a mounted image lacks the requested index.
    pub(crate) fn with_image_file<R>(&self, index: usize, use_file: impl FnOnce(&str, &[u8]) -> R) -> Option<R> {
        let boot = self.image_files();
        self.rpc_endpoints().runtime_files.wait(|files| {
            let (path, data) = if files.is_mounted() {
                files.file(index)?
            } else {
                *boot.get(index)?
            };
            Some(use_file(path.trim_start_matches('/'), data))
        })
    }

    pub(crate) fn image_files(&self) -> ImageFiles { self.mounted_image().files }
    pub(crate) fn image_executable(&self, path: &[u8]) -> Option<&'static [u8]> {
        self.mounted_image().executable(path)
    }
    fn mounted_image(&self) -> MountedImage {
        match self.8 {
            FileSource::Boot(source) => source.files.wait(|files| *files),
            FileSource::Embedded(files) => MountedImage::flat(files),
        }
    }
    pub(crate) fn same_container_resources(&self, other: &Self) -> bool {
        core::ptr::eq(self.rpc_endpoints(), other.rpc_endpoints()) && core::ptr::eq(self.image_files(), other.image_files())
    }
    pub(crate) fn high(&self) -> Option<&'static LinuxPages> {
        #[cfg(test)]
        if self.12.is_some() { return self.12; }
        PAGE_POOL_STORAGE.get(self.3.load(core::sync::atomic::Ordering::Acquire))
    }
    // The manager consumes the bank's unique grant on successful assignment.
    pub(crate) fn assign_page_pool(&self, page_pool_index: usize) -> Option<()> {
        use core::sync::atomic::Ordering::{Acquire, Release};
        if self.high().is_some() { return None; }
        let claim = BANK_CLAIMED.get(page_pool_index)?;
        claim.compare_exchange(false, true, Acquire, Relaxed).ok()?;
        if self.3.compare_exchange(usize::MAX, page_pool_index, Release, Relaxed).is_err() {
            // Another grant won this VM. No mapping has exposed our bank.
            claim.store(false, Release);
            return None;
        }
        Some(())
    }
    #[cfg(test)]
    pub const fn with_linux_pages(high: &'static LinuxPages) -> Self {
        Self::with_test_image(high, workload::FILES)
    }
    #[cfg(test)]
    pub const fn with_test_image(high: &'static LinuxPages, files: ImageFiles) -> Self {
        Self::with_test_bank(high, files, &APPLICATION_ENDPOINTS)
    }
    #[cfg(test)]
    pub const fn with_test_bank(high: &'static LinuxPages, files: ImageFiles, rpc_endpoints: &'static RpcEndpointTable) -> Self {
        let mut ram = Self::with_rpc_endpoints(files, rpc_endpoints);
        ram.12 = Some(high);
        ram
    }
    pub(crate) fn reserve_code_range(&self, len: usize) -> Result<usize, i32> {
        let high = self.high().filter(|_| HAS_JIT_RESERVATION).ok_or(12)?;
        let size = len.checked_next_multiple_of(PAGE).ok_or(12)?;
        if !(jit_reservation::BACKED..=jit_reservation::MAX_RESERVATION).contains(&size) {
            return Err(12);
        }
        high.2
            .compare_exchange(0, size, Relaxed, Relaxed)
            .map_err(|_| 12)?;
        Ok(jit_reservation::BASE)
    }
    pub(crate) fn release_code_range(&self, address: usize, len: usize) -> Result<(), i32> {
        let high = self.high().filter(|_| HAS_JIT_RESERVATION).ok_or(22)?;
        let offset = address.checked_sub(jit_reservation::BASE).ok_or(22)?;
        let end = offset
            .checked_add(len.checked_next_multiple_of(PAGE).ok_or(22)?)
            .ok_or(22)?;
        if len == 0 || offset % PAGE != 0 || end != high.2.load(Relaxed) {
            return Err(22);
        }
        for i in (offset / PAGE)..(end.min(jit_reservation::BACKED) / PAGE) {
            self.set_code_pte(i, jit_reservation::PageState::Uncommitted);
        }
        high.2.store(offset, Relaxed);
        Ok(())
    }
    fn code_pte(&self, index: usize) -> u64 {
        let mut bytes = [0; 8];
        self.read(JIT_PT + index * 8, &mut bytes);
        u64::from_le_bytes(bytes)
    }
    pub(crate) fn prepare_code(&self, address: usize, len: usize, protection: u64) -> Result<(), i32> {
        let high = self.high().filter(|_| HAS_JIT_RESERVATION).ok_or(22)?;
        let pages = jit_reservation::backed_pages(address, len).ok_or(12)?;
        if pages.end * PAGE > high.2.load(Relaxed) {
            return Err(12);
        }
        let state = jit_reservation::PageState::prepare(protection).ok_or(13)?;
        for i in pages {
            if self.code_pte(i) == 0 && state != jit_reservation::PageState::Uncommitted {
                for b in &high.1[i * PAGE..(i + 1) * PAGE] {
                    b.store(0, Relaxed);
                }
            }
            self.set_code_pte(i, state);
        }
        Ok(())
    }
    fn set_code_pte(&self, i: usize, state: jit_reservation::PageState) {
        let addr = jit_reservation::BASE + i * PAGE;
        // The user mapping and the sole active EPT leaf select the same view.
        // The guest cannot write its own page tables. The VM-wide rendezvous
        // stops its vCPUs; VPID and global PTEs are disabled.
        let pte = match state {
            jit_reservation::PageState::Uncommitted => 0,
            jit_reservation::PageState::Data => addr as u64 | USER_PTE,
            jit_reservation::PageState::Staging => addr as u64 | STAGING_PTE,
            jit_reservation::PageState::Executable => (addr + jit_reservation::BACKED) as u64 | USER_PTE,
        };
        let Some(high) = self.high() else { return };
        if pte == self.code_pte(i) { return; }
        let [data, exec] = high.4.as_slice() else { return };
        let Some(backing) = HostFrame::jit(self, i) else { return };
        // All sibling vCPUs are stopped. Revoke both aliases before granting one.
        if LAUNCH.linux_diagnostic {
            if state == jit_reservation::PageState::Executable && data.0[i].get() != EptLeaf::EMPTY {
                JIT_PUBLISH.fetch_add(1, Relaxed);
            } else if matches!(state, jit_reservation::PageState::Staging | jit_reservation::PageState::Data)
                && exec.0[i].get() != EptLeaf::EMPTY {
                JIT_REOPEN.fetch_add(1, Relaxed);
            }
        }
        data.0[i].set(EptLeaf::EMPTY);
        exec.0[i].set(EptLeaf::EMPTY);
        match state {
            jit_reservation::PageState::Uncommitted => (),
            jit_reservation::PageState::Executable => exec.0[i].set(backing.leaf(EptPermissions::Execute)),
            jit_reservation::PageState::Data | jit_reservation::PageState::Staging => data.0[i].set(backing.leaf(EptPermissions::Write)),
        }
        self.word(JIT_PT + i * 8, pte);
        self.mapping_changed();
    }
    pub(crate) fn code_fault(&self, physical: usize, access: u64) -> bool {
        if !HAS_JIT_RESERVATION || self.high().is_none() {
            return false;
        }
        let page = physical & !(PAGE - 1);
        let Some(offset) = page.checked_sub(jit_reservation::BASE) else {
            return false;
        };
        if offset >= 2 * jit_reservation::BACKED {
            return false;
        }
        let i = (offset % jit_reservation::BACKED) / PAGE;
        let pte = self.code_pte(i);
        // A sibling may have handled the same fault while this CPU was
        // waiting for the VM-wide rendezvous. Retry its current mapping.
        let writable = (jit_reservation::BASE + i * PAGE) as u64;
        if (access & 7 == 4
            && offset < jit_reservation::BACKED
            && pte == (writable + jit_reservation::BACKED as u64 | USER_PTE))
            || (matches!(access & 7, 2 | 3)
                && offset >= jit_reservation::BACKED
                && pte == (writable | STAGING_PTE))
        {
            return true;
        }
        let next = match access & 7 {
            4 if offset < jit_reservation::BACKED && pte == (page as u64 | STAGING_PTE) => {
                jit_reservation::PageState::Staging.publish()
            }
            2 | 3 if offset >= jit_reservation::BACKED && pte == (page as u64 | USER_PTE) => {
                jit_reservation::PageState::Executable.reopen()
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
        let start = addr.checked_sub(PAGE_POOL_BASE)?;
        self.high()?.with_bytes(start..start.checked_add(len)?, f)
    }
    // Firmware supplies the low frames only for admitted VMs. Once
    // installed they stay private to this VM through scrub and reuse.
    #[cfg(not(test))]
    pub(crate) fn bind_low_memory(&self, bytes: &'static mut [AtomicU8]) -> Option<()> {
        if bytes.len() != STACK_TOP || bytes.as_ptr().align_offset(PAGE) != 0 { return None; }
        self.0.wait(|memory| {
            if memory.is_some() { return None; }
            *memory = Some(bytes);
            Some(())
        })
    }

    pub(super) fn low_bytes(&self, addr: usize, len: usize) -> Option<&[AtomicU8]> {
        #[cfg(test)]
        let memory = &self.0;
        #[cfg(not(test))]
        let memory = self.0.wait(|memory| *memory)?;
        memory.get(addr..addr.checked_add(len)?)
    }
    // Only unmapped pages or private mappings under the exclusive syscall
    // route. All sibling vCPUs must be stopped before replacing live data.
    fn clear_private_heap(&self, start: usize, end: usize) -> Option<()> {
        if start < HIGH_BASE || end > self.heap_end() || end > self.limit() { return None; }
        self.high()?.clear_bytes(start, end)
    }

    // The mapping stop covers the whole range. Pin the contiguous backing once
    // and publish one generation after all changed leaves are installed.
    fn set_heap_views(&self, start: usize, end: usize, execute: bool) -> Option<()> {
        let Some(views) = self.file_views() else { return Some(()); };
        let mut changed = false;
        HostFrame::visit_heap(self, start, end, |page, host_frame| {
            changed |= views.protect(page, host_frame, execute);
            Some(())
        })?;
        if changed { self.mapping_changed(); }
        Some(())
    }
    fn limit(&self) -> usize {
        if self.high().is_none() { return STACK_TOP; }
        if super::guest_memory_layout::PRIVATE_ETHERNET && !LAUNCH.auxiliary.has_fork_group()
            && !core::ptr::eq(self.rpc_endpoints(), &PEER_ENDPOINTS) {
            return LINUX_END.min(APPLICATION_END);
        }
        LINUX_END
    }
    /// Both tasks must be stopped, with the same ELF and independently initialized EPTs.
    /// On failure the caller must keep the destination inactive.
    pub(super) fn copy_process_image(&self, destination_ram: &Self) -> Option<()> {
        let floor = self.4.load(Relaxed);
        let end = self.heap_end();
        let source_bank = self.high()?;
        let child_bank = destination_ram.high()?;
        if !self.same_container_resources(destination_ram) || HAS_JIT_RESERVATION || self.low_elf() != destination_ram.low_elf() || floor < HIGH_BASE || floor != destination_ram.4.load(Relaxed)
            || end != destination_ram.heap_end() || core::ptr::eq(source_bank, child_bank) {
            return None;
        }
        let child_views = destination_ram.file_views();
        if self.file_views().is_some() != child_views.is_some() { return None; }
        if let Some(mappings) = self.shared() { mappings.inherit(self, destination_ram, destination_ram.shared()?); }
        // These are the only user address ranges granted to an ELF task. Keep
        // each VM's own supervisor structures, resource grants and EPT pointers.
        let pages = (LINUX_USER_START..super::guest_memory_layout::BASE).step_by(PAGE)
            .chain((STACK_TOP - LINUX_STACK_BYTES..STACK_TOP).step_by(PAGE))
            .chain(((if self.low_elf() { PAGE_POOL_BASE } else { HIGH_BASE })..self.private_end()).step_by(PAGE));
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
                // Both images are stopped. In the private heap, zero flags mean
                // no PTE or file tag. Hidden sparse frames and PROT_NONE have
                // nonzero flags. Never skip a mapping left by an earlier child.
                if flags == 0 && destination_ram.1[index].load(Relaxed) == 0 {
                    debug_assert!({
                        let mut entry = [0; 8];
                        destination_ram.read(guest_pte_address(GuestVirtAddr(addr)), &mut entry) && entry == [0; 8]
                            && child_bank.5.get(index) == 0 && source_bank.5.get(index) == 0
                    });
                    continue;
                }
                if let Some(views) = child_views {
                    views.protect(addr, HostFrame::ram(destination_ram, GuestPhysAddr(addr))?, file_exec);
                }
            }
            // PROT_NONE mappings still contain data visible after mprotect.
            if flags != 0 {
                self.copy_private_page(destination_ram, addr)?;
            }
            destination_ram.word(guest_pte_address(GuestVirtAddr(addr)), pte.encode(GuestPhysAddr(addr)));
            destination_ram.1[index].store(flags, Relaxed);
            child_bank.5.set(index, source_bank.5.get(index));
        }
        // Both private CR3s use the same guest-physical directory layout.
        for n in 0..guest_page_tables::DIRECTORY_PAGES {
            self.copy_private_page(destination_ram, guest_page_tables::PROCESS_ROOT + n * PAGE)?;
        }
        if self.limit() / STACK_TOP > 512 {
            self.copy_private_page(destination_ram, guest_page_tables::UPPER_PAGE_DIRECTORY)?;
        }
        self.inherit_signal_page(destination_ram)?;
        // Copy directly into the stopped destination. Never wait on a
        // second lock while holding the source address space.
        self.11.wait(|source| destination_ram.11.with(|dest| dest.inherit(source)))?;
        destination_ram.5.store(self.5.load(Relaxed), Relaxed);
        destination_ram.mapping_changed();
        Some(())
    }

    pub(super) fn inherit_signal_page(&self, destination: &Self) -> Option<()> {
        self.copy_private_page(destination, SIGNAL_ACTIONS)
    }

    fn copy_private_page(&self, destination_ram: &Self, addr: usize) -> Option<()> {
        // Never nest the source and destination bank locks.
        let mut page = [0; PAGE];
        #[cfg(not(test))]
        if FIRMWARE_PAGE_POOLS && addr >= HIGH_BASE && addr < self.private_end() && addr < destination_ram.private_end() {
            self.high()?.8.wait(|backing_pages| backing_pages.as_mut()?.transfer(addr, PageTransfer::Read(&mut page)))?;
            return destination_ram.high()?.8.wait(|backing_pages| backing_pages.as_mut()?.transfer(addr, PageTransfer::Write(&page)));
        }
        (self.read(addr, &mut page) && destination_ram.write(addr, &page)).then_some(())
    }
    pub(crate) fn set_heap_budget(&self, budget: HeapBudget) {
        self.7.store(budget.0, Relaxed);
    }
    fn user_memory_end(&self) -> usize {
        let limit = if HIGH_TRAP_STACKS && self.high().is_some() { self.extra_stacks().start } else { self.limit() };
        if guest_kernel_local_syscalls::PROCESS_MEMORY_MIB > 512 { limit.min(guest_page_tables::UPPER_LEAF_BASE) } else { limit }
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
    pub(crate) fn program_break(&self, requested: usize) -> usize {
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
        if after > before && self.clear_private_heap(before, after).and_then(|()| self.set_heap_views(before, after, false)).is_none() { return old; }
        for page in (before.min(after)..before.max(after)).step_by(PAGE) {
            if after > before {
                self.word(guest_pte_address(GuestVirtAddr(page)), GuestPage::Write.encode(GuestPhysAddr(page)));
                self.1[page / PAGE].store((READ | WRITE) as u8, Relaxed);
            } else {
                self.word(guest_pte_address(GuestVirtAddr(page)), 0);
                self.1[page / PAGE].store(0, Relaxed);
            }
        }
        self.5.store(requested, Relaxed);
        requested
    }
    fn file_views(&self) -> Option<&'static FileViews> {
        self.high().map(|high| &high.3).filter(|v| v.active.load(Relaxed))
    }

    pub(crate) fn ept_generation(&self) -> EptGeneration {
        EptGeneration::new(self.6.load(core::sync::atomic::Ordering::Acquire))
    }
    fn mapping_changed(&self) {
        // EPT writers are serialized by this VM's translation rendezvous.
        // Saturation permanently forces a local invalidation before re-entry.
        self.6.store(self.6.load(Relaxed).saturating_add(1), core::sync::atomic::Ordering::Release);
    }

    pub(crate) fn has_file_views(&self) -> bool { self.file_views().is_some() }

    fn revoke_file_exec(&self, page: usize) {
        if let (Some(views), Some(physical)) = (self.file_views(), HostFrame::ram(self, GuestPhysAddr(page))) {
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
        self.word(guest_pte_address(GuestVirtAddr(page)), pte.encode(GuestPhysAddr(page)));
        self.1[page / PAGE].store(ANONYMOUS | prot, Relaxed);
    }
    pub(crate) fn allocation_stats(&self) -> [usize; 4] {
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
        PAGE_POOL_BASE == STACK_TOP && self.high().is_some_and(|backing_pages| backing_pages.7.load(Relaxed))
    }
    fn shared(&self) -> Option<&'static shared_mappings::SharedPageMappings> {
        // Only the single-table window competes with a low ET_EXEC segment.
        // Larger windows sit above private_end(), outside the image and heap.
        if self.low_elf() && shared_mappings::TABLES == 1 { None } else { self.high()?.6.first() }
    }
    // Whole-process exit and image replacement both exclude all guest vCPUs.
    pub(super) fn release_shared(&self) {
        if let Some(mappings) = self.shared() { mappings.clear(self); }
    }
    pub(crate) fn map_shared(&self, len: usize, prot: u64) -> Result<usize, i32> {
        self.shared().ok_or(22)?.allocate(self, len, prot)
    }
    // A private foreign-function callback is initialized as data. Its first
    // instruction fetch seals that page through the same EPT views as ELF code.
    pub(crate) fn stage_callback(&self) -> Result<usize, i32> {
        if !self.low_elf() || !self.has_file_views() { return Err(22); }
        let page = self.map_anonymous(PAGE, 3)?;
        self.1[page / PAGE].fetch_or(CALLBACK_STAGING, Relaxed);
        Ok(page)
    }
    pub(super) fn seal_callback(&self, physical: usize, access: u64) -> bool {
        if access & 7 != 4 { return false; }
        let page = physical & !(PAGE - 1);
        if self.1.get(page / PAGE).map(|flags| flags.load(Relaxed)) != Some(ANONYMOUS | CALLBACK_STAGING | 3) { return false; }
        let (Some(views), Some(host_frame)) = (self.file_views(), HostFrame::ram(self, GuestPhysAddr(page))) else { return false };
        views.protect(page, host_frame, true);
        self.anon_protection(page, 5);
        self.mapping_changed();
        true
    }
    pub(crate) fn reserve_address_space(&self, hint: usize, len: usize) -> Result<usize, i32> {
        self.11.wait(|s| s.ranges.reserve(hint, len))
    }

    pub(crate) fn map_anonymous(&self, len: usize, prot: u8) -> Result<usize, i32> {
        if !matches!(prot, 0 | 1 | 3) { return Err(22); }
        let (first, end) = self.allocate_heap(len)?;
        self.set_heap_views(first, end, false).ok_or(12)?;
        for p in (first..end).step_by(PAGE) {
            self.anon_protection(p, prot);
        }
        Ok(first)
    }

    fn allocate_heap(&self, len: usize) -> Result<(usize, usize), i32> {
        let floor = self.5.load(Relaxed).next_multiple_of(PAGE);
        let size = len
            .checked_next_multiple_of(PAGE)
            .filter(|&n| n != 0)
            .ok_or(22)?;
        if floor == 0 { return Err(12); }
        let pages = floor / PAGE..self.heap_end() / PAGE;
        let first = free_pages::highest_run(pages, size / PAGE, |i| self.1[i].load(Relaxed) != 0)
            .ok_or(12)? * PAGE;
        self.clear_private_heap(first, first + size).ok_or(12)?;
        Ok((first, first + size))
    }
    pub(crate) fn map_file(&self, data: &[u8], offset: usize, addr: usize, len: usize, prot: u8, fixed: bool) -> Result<usize, i32> {
        if !self.has_file_views() || !matches!(prot, 1 | 3 | 5) || offset % PAGE != 0 || offset >= data.len() { return Err(22); }
        let dest = if fixed {
            // File mappings require a contiguous low view for anon_protection.
            self.update_anonymous(addr, len, Some(0), true)?;
            addr
        } else if prot == 5 {
            // Install only the final RX view, never an intermediate RW grant.
            self.allocate_heap(len)?.0
        } else { self.map_anonymous(len, 0)? };
        let size = len.checked_next_multiple_of(PAGE).ok_or(22)?;
        let source = &data[offset..];
        if !self.write(dest, &source[..source.len().min(size)]) { return Err(12); }
        if prot == 5 { self.set_heap_views(dest, dest + size, true).ok_or(12)?; }
        for page in (dest..dest + size).step_by(PAGE) {
            self.anon_protection(page, prot);
        }
        Ok(dest)
    }
    // Linux MADV_DONTNEED on private anonymous pages discards their contents.
    // Validate the whole range before zeroing even when it is currently PROT_NONE.
    pub(crate) fn discard(&self, addr: usize, len: usize) -> Result<(), i32> {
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
        if self.shared_range().contains(&addr) {
            // Shared pages have no private copy to discard. Subsequent reads
            // must still see the backing bytes, including writes by other VMs.
            return self.shared().ok_or(12)?.mapped_pages(self, addr, len).map(|_| ());
        }
        if addr >= sparse_pages::START {
            return self.11.wait(|s| s.discard(self, addr, end));
        }
        if let Some(high) = self.high().filter(|_| HAS_JIT_RESERVATION && addr >= jit_reservation::BASE) {
            let pages = jit_reservation::backed_pages(addr, len).ok_or(12)?;
            if pages.end * PAGE > high.2.load(Relaxed) {
                return Err(12);
            }
            // PublishedValue pages may only change through the staging transition.
            if pages
                .clone()
                .any(|i| self.code_pte(i) & !(PAGE as u64 - 1) >= (jit_reservation::BASE + jit_reservation::BACKED) as u64)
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
        self.clear_private_heap(addr, end).ok_or(12)?;
        Ok(())
    }
    pub(crate) fn change_anonymous(&self, addr: usize, len: usize, prot: Option<u8>) -> Result<(), i32> {
        if self.shared_range().contains(&addr) { return self.shared().ok_or(12)?.change(self, addr, len, prot); }
        if addr >= sparse_pages::START { return self.11.wait(|s| s.change(self, addr, len, prot)); }
        self.update_anonymous(addr, len, prot, false)
    }
    // MAP_FIXED can replace only data pages already reserved by this process.
    pub(crate) fn replace_anonymous(&self, addr: usize, len: usize, prot: u8) -> Result<usize, i32> {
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
                self.word(guest_pte_address(GuestVirtAddr(page)), GuestPage::Write.encode(GuestPhysAddr(page)));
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
        self.set_heap_views(addr, end, false).ok_or(12)?;
        if zero {
            self.clear_private_heap(addr, end).ok_or(12)?;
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
    pub(crate) fn read_only(&self, addr: usize, len: usize) -> Result<(), i32> {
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
            self.word(guest_pte_address(GuestVirtAddr(page)), GuestPage::Read.encode(GuestPhysAddr(page)));
            let flags = &self.1[page / PAGE];
            let old = flags.fetch_and(!(WRITE as u8), Relaxed);
            if page >= HIGH_BASE && old == (READ | WRITE) as u8 {
                flags.fetch_or(RESTORABLE, Relaxed);
            }
        }
        Ok(())
    }
    pub(crate) fn physical(&self, guest: usize) -> Option<u64> {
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
    pub(crate) fn write(&self, addr: usize, bytes: &[u8]) -> bool {
        self.copy_chunks(addr, bytes.len(), true, |offset, range| {
            for (cell, b) in range.iter().zip(&bytes[offset..]) { cell.store(*b, Relaxed); }
        })
    }
    pub(crate) fn start(&self, domain_kind: DomainKind) -> (u64, u64) {
        if domain_kind.uses_guest_kernel() {
            (self.2.load(Relaxed) as u64, LINUX_SP as u64)
        } else if domain_kind == DomainKind::Service && LARGE_SERVICE_STACK {
            (ENTRY as u64, (HIGH_BASE + SERVICE_PRIVATE_BYTES - 8) as u64)
        } else {
            (ENTRY as u64, (STACK_TOP - 8) as u64)
        }
    }
    // Called under the VM's mapping lock. The interrupt stack has a guard
    // page below it and private thread state above RSP0.
    pub(crate) fn copy_guest_kernel_output(&self, thread_index: usize, dst: usize, source: usize, len: usize) -> bool {
        let mut scratch = [0; guest_kernel_local_syscalls::UTS_BYTES];
        let Some(bytes) = scratch.get_mut(..len) else { return false };
        thread_index < super::guest_memory_layout::MAX_THREAD_CONTEXTS && source >= self.trap_stack_top(thread_index) - PAGE
            && source.checked_add(len).is_some_and(|end| end <= self.guest_kernel_context(thread_index))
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
    pub(crate) fn user_range(&self, addr: usize, size: usize, write: bool) -> bool {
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
            && !(self.high().is_some() && EXTRA_TSS_PAGES != 0 && addr < EXTRA_TSS.end && end >= EXTRA_TSS.start)
            && !(self.high().is_some() && EXTRA_STACK_BYTES != 0 && addr < self.extra_stacks().end && end >= self.extra_stacks().start)
            && (addr / PAGE..=end / PAGE).all(|p| self.1[p].load(Relaxed) & perm as u8 != 0)
    }
    pub(crate) fn executable_address(&self, addr: u64) -> bool { self.permitted(addr as usize, 1, EXEC) }
    pub(crate) fn is_syscall(&self, rip: usize) -> bool {
        if (VDSO..VDSO + PAGE - 1).contains(&rip) {
            return VDSO_CODE.0[rip - VDSO..][..2] == [0x0f, 0x05];
        }
        self.code_pair(rip, [0x0f, 0x05])
    }
    pub(crate) fn code_pair(&self, rip: usize, bytes: [u8; 2]) -> bool {
        self.permitted(rip, 2, EXEC)
            && self.with_backing(rip, 2, |v| {
                v[0].load(Relaxed) == bytes[0] && v[1].load(Relaxed) == bytes[1]
            }).unwrap_or(false)
    }
    pub(crate) fn read(&self, addr: usize, dst: &mut [u8]) -> bool {
        self.copy_chunks(addr, dst.len(), false, |offset, range| {
            for (b, cell) in dst[offset..].iter_mut().zip(range) { *b = cell.load(Relaxed); }
        })
    }
    fn word(&self, addr: usize, value: u64) {
        self.write(addr, &value.to_le_bytes());
    }
}

#[derive(Clone, Copy)]
enum MemoryReset { Exec, Reclaim }

#[repr(C)]
pub(crate) struct ExtendedPageTable {
    root: EptDirectory,
    pointers: EptDirectory,
    directories: [EptDirectory; EPT_DIRECTORIES],
    storage: Option<StorageGrant>,
    grant_base: usize,
    #[cfg(not(test))]
    ram: &'static [EptLeafTable],
    #[cfg(test)]
    ram: [EptLeafTable; LINUX_END / STACK_TOP],
    #[cfg(test)]
    views: Option<&'static FileViews>,
    #[cfg(test)]
    shared_bank: Option<(usize, &'static shared_mappings::SharedPageMappings)>,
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
    pub(crate) const fn new() -> Self {
        const { Self {
            root: EptDirectory::empty(),
            pointers: EptDirectory::empty(),
            directories: [const { EptDirectory::empty() }; EPT_DIRECTORIES],
            storage: None,
            grant_base: super::resource_manager_calls::PAGE_WINDOW,
            #[cfg(not(test))]
            ram: &[],
            #[cfg(test)]
            ram: [const { EptLeafTable::empty() }; LINUX_END / STACK_TOP],
            #[cfg(test)]
            views: None,
            #[cfg(test)]
            shared_bank: None,
        } }
    }
    // Service storage owns its own leaf tables. The service EPT only
    // needs low memory and the separate RPC and stream window.
    fn leaf_count(kind: DomainKind) -> usize {
        match kind {
            DomainKind::ResourceManager | DomainKind::NicDriver => 1,
            DomainKind::Service => 2,
            DomainKind::Process(_) => LINUX_END / STACK_TOP,
        }
    }

    #[cfg(not(test))]
    pub(crate) fn reserve_leaves(
        &mut self, kind: DomainKind,
        allocate: &mut impl FnMut(usize) -> Option<&'static mut [AtomicU8]>,
        into_tables: fn(&'static mut [AtomicU8]) -> Option<&'static mut [EptLeafTable]>,
    ) -> Option<()> {
        if !self.ram.is_empty() { return None; }
        let count = Self::leaf_count(kind);
        let tables = into_tables(allocate(count.checked_mul(PAGE)?)?)?;
        if tables.len() != count { return None; }
        self.ram = tables;
        Some(())
    }

    pub(crate) fn pointer(&self) -> u64 {
        self.root.addr() | (3 << 3) | 6
    }
    // The caller holds this VM's translation rendezvous. The reserved frame
    // remains owned by this RAM even while unmapped, and has no DMA grant.
    pub(crate) fn set_grant(&self, ram: &GuestRam, index: usize, writable: Option<bool>) -> Option<()> {
        use super::resource_manager_calls::GRANT_PAGE_COUNT;
        if index >= GRANT_PAGE_COUNT { return None; }
        let address = self.grant_base.checked_add(index.checked_mul(PAGE)?)?;
        let page = address / PAGE;
        let leaf = &self.ram.first()?.0[page];
        let next = match writable {
            Some(write) => HostFrame::ram(ram, GuestPhysAddr(address))?.leaf(if write { EptPermissions::Write } else { EptPermissions::Read }),
            None => EptLeaf::EMPTY,
        };
        if next == leaf.get() { return Some(()); }
        leaf.set(next);
        ram.1[page].store((next.bits() & 7) as u8, Relaxed);
        ram.mapping_changed();
        Some(())
    }
    fn map(&mut self, ram: &GuestRam, addr: usize, end: usize, perms: EptPermissions) -> Option<()> {
        use super::resource_manager_calls::GRANT_PAGE_COUNT;
        if (addr < self.grant_base.checked_add(GRANT_PAGE_COUNT * PAGE)? && end > self.grant_base)
            || addr % PAGE != 0
            || end > ram.limit()
            || addr >= end
            || (end > STACK_TOP && addr < HIGH_BASE && !ram.low_elf())
        {
            return None;
        }
        for page in (addr..end).step_by(PAGE) {
            let leaf = &self.ram.get(page / STACK_TOP)?.0[(page % STACK_TOP) / PAGE];
            if leaf.get() != EptLeaf::EMPTY {
                return None;
            }
            leaf.set(HostFrame::ram(ram, GuestPhysAddr(page))?.leaf(perms));
            ram.1[page / PAGE].store(perms as u8, Relaxed);
        }
        Some(())
    }
    // The native service uses one low page table at 0x6000. The following
    // two pages are available to the monitor for this service's storage view.
    fn storage_guest_pages(&mut self, ram: &GuestRam, len: usize) -> Option<()> {
        const UPPER_DIRECTORY: usize = 0x7000;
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
            self.map(ram, UPPER_DIRECTORY, UPPER_DIRECTORY + PAGE, EptPermissions::Read)?;
            ram.word(0x2000 + 8, UPPER_DIRECTORY as u64 | TABLE_FLAGS);
        }
        for base in (HIGH_BASE..end).step_by(STACK_TOP) {
            let directory = if base < DIRECTORY_BYTES { 0x3000 } else { UPPER_DIRECTORY };
            let entry_address = directory + ((base / STACK_TOP) % 512) * 8;
            if end - base >= STACK_TOP {
                ram.word(entry_address, GuestPage::Write.encode(GuestPhysAddr(base)) | LARGE_PAGE);
            } else {
                self.map(ram, TAIL_TABLE, TAIL_TABLE + PAGE, EptPermissions::Read)?;
                for page in (base..end).step_by(PAGE) {
                    ram.word(TAIL_TABLE + (page - base) / PAGE * 8, GuestPage::Write.encode(GuestPhysAddr(page)));
                }
                ram.word(entry_address, TAIL_TABLE as u64 | TABLE_FLAGS);
            }
        }
        Some(())
    }
    /// Replace a stopped prefork process image in its current bank.
    /// The caller must exclude guest entry through the complete reload. A failed
    /// reload leaves the process stopped. Device and service images are ineligible.
    pub(super) fn reload_process(&mut self, ram: &GuestRam, domain_kind: DomainKind, elf: &[u8]) -> Option<usize> {
        let reloadable = matches!(domain_kind, DomainKind::Process(grants) if grants.can_exec);
        if !reloadable {
            return None;
        }
        ram.high()?;
        self.scrub(ram, MemoryReset::Exec)?;
        self.init(ram, domain_kind, elf)
    }

    // The scheduler holds the translation gate after all vCPUs have detached.
    // Revoke every leaf before publishing the bank to another address space.
    pub(super) fn reclaim(&mut self, ram: &GuestRam, expected: Option<usize>) -> Option<Option<FreeServicePages>> {
        use core::sync::atomic::Ordering::{Acquire, Release};
        if ram.3.load(Acquire) != expected.unwrap_or(usize::MAX) { return None; }
        self.scrub(ram, MemoryReset::Reclaim)?;
        self.root = EptDirectory::empty();
        self.storage = None;
        self.grant_base = super::resource_manager_calls::PAGE_WINDOW;
        let storage = ram.revoke_storage();
        ram.11.wait(SparsePages::reset);
        if let Some(page_pool_index) = expected {
            let claimed = BANK_CLAIMED.get(page_pool_index)?;
            ram.3.store(usize::MAX, Release);
            claimed.store(false, Release);
        }
        Some(storage)
    }

    fn scrub(&mut self, ram: &GuestRam, reset: MemoryReset) -> Option<()> {
        use super::resource_manager_calls::GRANT_PAGE_COUNT;
        // Exec retains the same Ram and its immutable address limit. Only
        // reclaim can release a bank to a VM with a larger address space.
        let (grants, end) = match reset {
            MemoryReset::Exec => (self.grant_base / PAGE..(self.grant_base / PAGE).checked_add(GRANT_PAGE_COUNT)?, ram.limit()),
            MemoryReset::Reclaim => (0..0, LINUX_END),
        };
        ram.release_shared();
        // The right manager owns the optional grant window across exec.
        // RpcPage frames live outside Ram and keep their own lifetime.
        for (index, page) in ram.low_bytes(0, STACK_TOP)?.chunks_exact(PAGE).enumerate() {
            if !grants.contains(&index) {
                for byte in page { byte.store(0, Relaxed); }
            }
        }
        let backing_pages = ram.high();
        if let Some(backing_pages) = backing_pages {
            backing_pages.reset_bytes(end, reset)?;
            for byte in &backing_pages.1 { byte.store(0, Relaxed); }
            backing_pages.2.store(0, Relaxed);
            backing_pages.7.store(false, Relaxed);
        }
        for (index, leaf) in self.ram.iter().flat_map(|table| &table.0).enumerate() {
            if !grants.contains(&index) {
                leaf.set(EptLeaf::EMPTY);
                ram.1[index].store(0, Relaxed);
            }
            if let Some(backing_pages) = backing_pages { backing_pages.5.set(index, 0); }
        }
        if let Some(backing_pages) = backing_pages {
            for table in backing_pages.3.data.iter().chain(&backing_pages.3.exec).chain(&backing_pages.4) {
                for leaf in &table.0 { leaf.set(EptLeaf::EMPTY); }
            }
            backing_pages.3.active.store(false, Relaxed);
        }
        self.directories = [const { EptDirectory::empty() }; EPT_DIRECTORIES];
        self.pointers = EptDirectory::empty();
        ram.mapping_changed();
        Some(())
    }
}

mod initialize_guest;

// The linked service owns at most one high read-only segment. Its address
// is checked against the writable grant again when installing the image.
fn service_metadata(elf: &[u8]) -> Option<&[u8]> {
    let start = usize::try_from(u64_at(elf, 32)?).ok()?;
    let count = usize::from(u16_at(elf, 56)?);
    let mut metadata = None;
    for h in elf.get(start..)?.get(..count * 56)?.chunks_exact(56) {
        if u32_at(h, 0)? != 1 || u32_at(h, 4)? != 4 || u64_at(h, 16)? < HIGH_BASE as u64 { continue; }
        let size = usize::try_from(u64_at(h, 32)?).ok()?;
        if size == 0 { continue; }
        let offset = usize::try_from(u64_at(h, 8)?).ok()?;
        if metadata.is_some() || u64_at(h, 40)? != size as u64 { return None; }
        metadata = Some(elf.get(offset..)?.get(..size)?);
    }
    Some(metadata.unwrap_or_default())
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
        let index = gpa.checked_sub(jit_reservation::BASE)? / STACK_TOP;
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
            let table_index = gpa / STACK_TOP;
            let tables = if gpa < LINUX_END { &views.data } else { &views.exec };
            let bank_index = (gpa % LINUX_END) / STACK_TOP;
            if let Some(table) = tables.get(bank_index) {
                if self.directories.iter().flat_map(|d| d.entries()).nth(table_index) == Some(table.0.as_ptr() as u64 | 7) {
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
        use super::super::guest_memory_layout::local_stream::{StreamId, LocalStream};
        static FIRST: EthernetPair = EthernetPair::EMPTY;
        static SECOND: EthernetPair = EthernetPair::EMPTY;
        static CLIENT: RpcEndpointTable = RpcEndpointTable::with_streams(&FIRST, &SECOND);
        static A: RpcEndpointTable = RpcEndpointTable::with_ethernet(&FIRST, EthernetEnd::Second);
        static B: RpcEndpointTable = RpcEndpointTable::with_ethernet(&SECOND, EthernetEnd::Second);
        // No endpoint overlaps another connection, direction or upstream.
        let mut pages = std::collections::BTreeSet::new();
        for (grant, server) in [&A, &B].into_iter().enumerate() {
            for stream_id in StreamId::all() {
                for peer in [false, true] {
                    let page = &CLIENT.stream_endpoints(grant, peer).unwrap().data[stream_id.index()];
                    let addr = core::ptr::from_ref(page) as usize;
                    assert_eq!(addr % PAGE, 0);
                    assert!(pages.insert(addr));
                    assert!(core::ptr::eq(page, &server.stream_endpoints(0, !peer).unwrap().data[stream_id.index()]));
                }
            }
        }
        let link = |endpoints: &'static RpcEndpointTable, tx: RpcDirection| {
            let grant = matches!(tx, RpcDirection::AuxiliaryRequest) as usize;
            LocalStream::new(endpoints.stream_endpoints(grant, false).unwrap(),
                endpoints.stream_endpoints(grant, true).unwrap()).with_control(&endpoints.grant(grant).unwrap().0.1)
        };
        let a = link(&A, RpcDirection::Tx);
        let b = link(&B, RpcDirection::Tx);
        let first = link(&CLIENT, RpcDirection::Tx);
        let second = link(&CLIENT, RpcDirection::AuxiliaryRequest);
        for dir in [RpcDirection::AuxiliaryRequest, RpcDirection::AuxiliaryResponse] {
            let granted = CLIENT.guest_page(DomainKind::Service, dir, 0).unwrap();
            assert!(CLIENT.guest_page(DomainKind::Service, dir, 1).is_none());
            assert!(!core::ptr::eq(granted, CLIENT.guest_page(DomainKind::Process(LaunchGrants::AUXILIARY_RESPONSE), dir, 0).unwrap()));
            assert!(!core::ptr::eq(granted, A.guest_page(DomainKind::Service, dir, 0).unwrap()));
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
        for (dir, remote) in [(Tx, &PEER_ENDPOINTS), (AuxiliaryRequest, &UPSTREAM_ENDPOINTS), (Request, &COMPANION_ENDPOINTS)] {
            for (local, peer) in [(dir, Rx), (dir.reverse(), Tx)] {
                let page = APPLICATION_ENDPOINTS.guest_page(DomainKind::Service, local, 0).unwrap();
                assert!(core::ptr::eq(page, remote.guest_page(DomainKind::Service, peer, 0).unwrap()));
                assert!(!pages.contains(&core::ptr::from_ref(page)));
                pages.push(core::ptr::from_ref(page));
                assert!(APPLICATION_ENDPOINTS.guest_page(DomainKind::Service, local, 1).is_none());
                assert!(!core::ptr::eq(page, APPLICATION_ENDPOINTS.guest_page(DomainKind::Process(LaunchGrants::APPLICATION), local, 0).unwrap()));
            }
        }
    }

    #[test]
    fn replicated_services_only_share_pages_with_their_own_partner() {
        if !super::super::guest_memory_layout::PAIR_COPY { return; }
        let page = |endpoints: &'static RpcEndpointTable, dir| endpoints.guest_page(DomainKind::Service, dir, 0).unwrap();
        for dir in [RpcDirection::Tx, RpcDirection::Rx] {
            let a = page(&APPLICATION_ENDPOINTS, dir);
            let b = page(&COMPANION_ENDPOINTS, dir);
            assert!(core::ptr::eq(a, page(&PEER_ENDPOINTS, dir.reverse())));
            assert!(core::ptr::eq(b, page(&UPSTREAM_ENDPOINTS, dir.reverse())));
            for endpoints in [&COMPANION_ENDPOINTS, &UPSTREAM_ENDPOINTS] {
                for other in [RpcDirection::Tx, RpcDirection::Rx, RpcDirection::AuxiliaryRequest, RpcDirection::AuxiliaryResponse] {
                    assert!(!core::ptr::eq(a, page(endpoints, other)));
                    assert!(!core::ptr::eq(b, page(&APPLICATION_ENDPOINTS, other)));
                }
            }
        }
    }

    #[test]
    fn ethernet_grants_connect_only_the_selected_services() {
        static FIRST: EthernetPair = EthernetPair::EMPTY;
        static SECOND: EthernetPair = EthernetPair::EMPTY;
        static A: RpcEndpointTable = RpcEndpointTable::with_ethernet(&FIRST, EthernetEnd::First);
        static B: RpcEndpointTable = RpcEndpointTable::with_ethernet(&FIRST, EthernetEnd::Second);
        static C: RpcEndpointTable = RpcEndpointTable::with_ethernet(&SECOND, EthernetEnd::First);
        let port = |endpoints: &'static RpcEndpointTable| RpcEndpoint {
            outbound: RpcDirection::Tx,
            own: endpoints.guest_page(DomainKind::Service, RpcDirection::Tx, 0).unwrap(),
            peer: endpoints.guest_page(DomainKind::Service, RpcDirection::Rx, 0).unwrap(),
        };
        let (a, b, c) = (port(&A), port(&B), port(&C));
        assert!(core::ptr::eq(a.own, b.peer) && core::ptr::eq(a.peer, b.own));
        for dir in [RpcDirection::Tx, RpcDirection::Rx] {
            let nic = A.guest_page(DomainKind::NicDriver, dir, 0).unwrap();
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
fn fork_inherits_only_its_image_budget() {
    const INDEX: &[(&str, u64)] = &[("/same", 1)];
    static A: BootFilesystem = BootFilesystem::new("toy.bin", INDEX, 17, &[]);
    static B: BootFilesystem = BootFilesystem::new("peer.bin", INDEX, 17, &[]);
    static PARENT: GuestRam = GuestRam::with_filesystem(&A, &APPLICATION_ENDPOINTS);
    static FORK: GuestRam = GuestRam::with_filesystem(&A, &APPLICATION_ENDPOINTS);
    static OTHER: GuestRam = GuestRam::with_filesystem(&B, &PEER_ENDPOINTS);
    A.install(&[("/same", b"a")]);
    assert!(OTHER.image_files().is_empty());
    B.install(&[("/same", b"b")]);
    assert_eq!(FORK.image_files()[0].1, b"a");
    assert_eq!(OTHER.image_files()[0].1, b"b");
    assert!(PARENT.same_container_resources(&FORK));
    assert!(!PARENT.same_container_resources(&OTHER));
}

#[test]
fn storage_grant_requires_exact_service_segment_and_unique_owner() {
    static RPC_ENDPOINTS: RpcEndpointTable = RpcEndpointTable::new();
    static OWNER: GuestRam = GuestRam::with_rpc_endpoints(&[], &RPC_ENDPOINTS);
    static OTHER: GuestRam = GuestRam::new();
    assert!(OWNER.reserve_storage(Some("0"), |_| panic!()).is_none());
    let max = super::guest_memory_layout::MAX_TMPFS_MIB;
    assert!(OWNER.reserve_storage(Some(&(max + 1).to_string()), |_| panic!()).is_none());
    let mut requested = 0;
    assert!(OWNER.reserve_storage(Some(&max.to_string()), |size| { requested = size; None }).is_none());
    let largest = SERVICE_PRIVATE_BYTES + max * 256 * (PAGE + 16);
    assert_eq!(requested, largest + largest.div_ceil(STACK_TOP) * PAGE);
    let len = SERVICE_PRIVATE_BYTES + 256 * (PAGE + 16);
    OWNER.reserve_storage(Some("1"), |size| {
        assert_eq!(size, len + len.div_ceil(STACK_TOP) * PAGE);
        let bytes = Box::leak((0..size+PAGE).map(|_| AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice());
        let start = bytes.as_ptr().align_offset(PAGE);
        bytes.get_mut(start..start+size)
    }).unwrap();
    assert!(OWNER.reserve_storage(Some("1"), |_| panic!()).is_none());
    assert!(OWNER.storage_segment(DomainKind::Service, HIGH_BASE, len, 0, 6).is_some());
    assert!(OTHER.storage_segment(DomainKind::Service, HIGH_BASE, len, 0, 6).is_none());
    for (domain_kind, address, bytes, file, flags) in [
        (DomainKind::Process(LaunchGrants::APPLICATION), HIGH_BASE, len, 0, 6), (DomainKind::Service, HIGH_BASE+PAGE, len, 0, 6),
        (DomainKind::Service, HIGH_BASE, len-PAGE, 0, 6), (DomainKind::Service, HIGH_BASE, len, 1, 6),
        (DomainKind::Service, HIGH_BASE, len, 0, 7),
    ] {
        assert!(OWNER.storage_segment(domain_kind, address, bytes, file, flags).is_none());
    }
    let grant = OWNER.storage_segment(DomainKind::Service, HIGH_BASE, len, 0, 6).unwrap();
    grant.data[0].store(77, Relaxed);
    RPC_ENDPOINTS.file_data.wait(|data| *data = Some(&grant.filesystem()[..PAGE]));
    ExtendedPageTable::new().reclaim(&OWNER, None).unwrap();
    assert!(OWNER.storage_segment(DomainKind::Service, HIGH_BASE, len, 0, 6).is_none());
    assert!(RPC_ENDPOINTS.file_data.wait(|view| view.is_none()));
    assert!(grant.data.iter().chain(grant.leaves).all(|byte| byte.load(Relaxed) == 0));
}

#[test]
fn storage_guest_walk_fits_the_largest_grant() {
    static RAM: GuestRam = GuestRam::new();
    let mut ept = ExtendedPageTable::new();
    let mib = 256 * (PAGE + 16);
    let length = SERVICE_PRIVATE_BYTES + super::guest_memory_layout::MAX_TMPFS_MIB * mib;
    assert!(ept.storage_guest_pages(&RAM, length + mib).is_none());
    ept.storage_guest_pages(&RAM, length).unwrap();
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
        let call = HostFrame::rpc_page(&CLIENT, DomainKind::Service, RpcDirection::SocketCall, page_index).unwrap();
        let client = CLIENT.rpc_endpoints().socket_endpoint(page_index).unwrap();
        let control = core::ptr::from_ref(client.socket_control()) as u64;
        assert_eq!(call.bits() & !(PAGE as u64 - 1), control);
        assert_eq!(call.bits() & 7, READ);
    }
    let layouts = crate::guest_memory_layout::process_layout::<1>(0, &[(1, 0)]);
    let grant = crate::guest_memory_layout::ImageBudget::from_layout(0, &layouts).unwrap();
    for domain_kind in [DomainKind::ResourceManager, DomainKind::Process(LaunchGrants::RESPONSE), DomainKind::Process(LaunchGrants::AUXILIARY_RESPONSE), DomainKind::NicDriver, DomainKind::Process(LaunchGrants::APPLICATION), DomainKind::Process(LaunchGrants::SHARED_POOL), DomainKind::Process(LaunchGrants::from_image(grant)), DomainKind::Process(LaunchGrants::for_fork_vm(0)), DomainKind::Process(LaunchGrants::FORK_GROUP),
        DomainKind::Process(LaunchGrants::EXEC_GROUP), DomainKind::Process(LaunchGrants::single(crate::guest_memory_layout::AUXILIARY_ENDPOINT)), DomainKind::Process(LaunchGrants::RESERVED_EXEC), DomainKind::Process(LaunchGrants::stream_writer())] {
        for direction in [RpcDirection::SocketCall, RpcDirection::SocketReturn] {
            for page_index in 0..direction.pages() {
                assert!(HostFrame::rpc_page(&CLIENT, domain_kind, direction, page_index).is_none());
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
    let last = end - PAGE_POOL_BASE - 1;
    HIGH.0[last].store(1, Relaxed);
    HIGH.0[LINUX_END - PAGE_POOL_BASE - 1].store(2, Relaxed);
    ept.scrub(&RAM, MemoryReset::Exec).unwrap();
    assert_eq!(HIGH.0[last].load(Relaxed), 0);
    if end < LINUX_END {
        assert!(RAM.physical(end).is_none());
        assert_eq!(HIGH.0[LINUX_END - PAGE_POOL_BASE - 1].load(Relaxed), 2);
    }
    ept.reclaim(&RAM, None).unwrap();
    assert_eq!(HIGH.0[LINUX_END - PAGE_POOL_BASE - 1].load(Relaxed), 0);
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

#[test]
fn imported_interpreter_follows_links_only_inside_the_image() {
    use toy_abi::image_directory::{write_directory, ImageDirectoryView, ImageEntry, ImageKind};
    static IMAGE: BootFilesystem = BootFilesystem::new("", &[], 0, &[]);
    static RAM: GuestRam = GuestRam::with_filesystem(&IMAGE, &APPLICATION_ENDPOINTS);
    let link = |path: &'static [u8], target: &'static [u8]| ImageEntry {
        path, link: target, pax: &[], kind: ImageKind::Symlink, uid: 0, gid: 0,
        inode: 1, mode: 0o755, mtime: 0,
    };
    let entries = [
        link(b"cycle", b"/cycle"),
        link(b"lib64", b"usr/lib"),
        link(b"usr/lib/loader", b"../bin/loader"),
    ];
    let [cycle, dir, loader] = entries;
    let file = ImageEntry { kind: ImageKind::Regular { offset: 0, size: 3 },
        ..link(b"usr/bin/loader", b"") };
    let bytes = Box::leak(Box::new([0; 512]));
    let len = write_directory([cycle, dir, file, loader].into_iter(), bytes).unwrap();
    let view = ImageDirectoryView::parse(&bytes[..len], 3).unwrap();
    IMAGE.install_directory(view, b"elf", Box::leak(Box::new([0; 32])),
        Box::leak(Box::new([("", &[][..]); 1]))).unwrap();
    assert_eq!(RAM.image_executable(b"/lib64/loader"), Some(b"elf".as_slice()));
    for path in [b"/cycle".as_slice(), b"/missing/../lib64/loader",
                 b"/usr/bin/loader/..", b"lib64/loader", b"/lib64/loader/"] {
        assert!(RAM.image_executable(path).is_none());
    }
}
