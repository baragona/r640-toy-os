// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]
// Guest page-table layout the guest kernel relies on (root, leaf tables, upper
// banks) and checks that user ranges are present, writable identity maps.

// Guest physical address. Each workload EPT backs this page with its own RAM.
pub const PROCESS_ROOT: usize = PAGE;

// The first PML4 entry contains the low mappings and the reserved code view.
pub const SPARSE_START: usize = 1 << 39;

pub const FIRST_USER_TABLE: usize = 0x6000;
// The first 256 leaf tables fit below the guest kernel. A larger bank puts
// the remaining tables above the workload heap, below the trap stacks.
pub const LOW_LEAF_BANKS: usize = 256;
// Reserve a second directory and room for both trap-stack pages of
// every context, even when some stacks fit below the guest kernel.
const UPPER_TABLE_PAGES: usize = MAX_BANKS - LOW_LEAF_BANKS + 1;
const STACK_PAGES: usize = 2 * toy_abi::guest_layout::MAX_THREAD_CONTEXTS;
const RESERVED_BYTES: usize = ((UPPER_TABLE_PAGES + STACK_PAGES) * PAGE).next_multiple_of(BANK_MIB << 20);
const MEMORY_END: usize = super::guest_kernel_local_syscalls::PROCESS_MEMORY_MIB << 20;
pub const UPPER_LEAF_BASE: usize = MEMORY_END - RESERVED_BYTES;
pub const fn leaf_table(first: usize, table_index: usize) -> usize {
    if table_index < LOW_LEAF_BANKS { first + table_index * PAGE }
    else { UPPER_LEAF_BASE + (table_index - LOW_LEAF_BANKS) * PAGE }
}
// Reserve one supervisor page after the split leaf tables for the second GiB.
const BANKS_PER_DIRECTORY: usize = PAGE / size_of::<u64>();
const BANK_MIB: usize = BANKS_PER_DIRECTORY * PAGE >> 20;
const MAX_BANKS: usize = if super::guest_kernel_local_syscalls::PROCESS_MEMORY_MIB > 1024 {
    super::guest_kernel_local_syscalls::PROCESS_MEMORY_MIB / BANK_MIB
} else { BANKS_PER_DIRECTORY };
const _: () = assert!(MAX_BANKS <= 2 * BANKS_PER_DIRECTORY);
pub const UPPER_PAGE_DIRECTORY: usize = leaf_table(FIRST_USER_TABLE, MAX_BANKS);
pub type LeafTable = [u64; 512];

// At startup the low directory links this single identity-mapped bank.
// Require each user page to be present, writable, and backed by its own frame.
pub fn writable_identity_range(table: &LeafTable, addr: usize, len: usize) -> bool {
    let Some(last) = len.checked_sub(1).and_then(|n| addr.checked_add(n)) else {
        return len == 0;
    };
    let first = addr / PAGE;
    table.get(first..=last / PAGE).is_some_and(|entries|
        entries.iter().enumerate().all(|(i, &pte)| {
            const FRAME: u64 = 0x000f_ffff_ffff_f000;
            pte & 7 == 7 && pte & FRAME == ((first + i) * PAGE) as u64
        }))
}

pub const DIRECTORY_PAGES: usize = 3;
const PAGE: usize = 4096;
#[cfg(test)]
pub type PageDirectories = [[u64; 512]; DIRECTORY_PAGES];

// Initialize an inactive address space without placing three pages on the
// monitor stack. Validate every link before writing, then publish the root last.
pub fn install(root: usize, shape: &[usize; 4], mut store: impl FnMut(usize, u64) -> Option<()>) -> Option<usize> {
    const FLAGS: u64 = 0x27;
    let [first_leaf, banks, jit_leaf, jit_directory_index] = *shape;
    fn pages(base: usize, count: usize) -> Option<core::ops::Range<usize>> {
        let end = base.checked_add(count.checked_mul(PAGE)?)?;
        (base != 0 && base % PAGE == 0 && count != 0 && end <= (1usize << 52)).then_some(base..end)
    }
    let overlaps = |a: &core::ops::Range<usize>, b: &core::ops::Range<usize>| a.start < b.end && b.start < a.end;
    let directories = pages(root, DIRECTORY_PAGES)?;
    let leaves = pages(first_leaf, banks.min(LOW_LEAF_BANKS))?;
    let upper = if banks > LOW_LEAF_BANKS {
        let range = pages(UPPER_LEAF_BASE, banks - LOW_LEAF_BANKS)?;
        if overlaps(&directories, &range) || overlaps(&leaves, &range) { return None; }
        Some(range)
    } else { None };
    if banks > MAX_BANKS || overlaps(&directories, &leaves) { return None; }
    if banks > 512 {
        let pd = pages(UPPER_PAGE_DIRECTORY, 1)?;
        if overlaps(&pd, &directories) || overlaps(&pd, &leaves)
            || upper.as_ref().is_some_and(|r| overlaps(r, &pd)) { return None; }
    }
    if jit_directory_index != 0 {
        let jit = pages(jit_leaf, 1)?;
        if !(banks..512).contains(&jit_directory_index) || overlaps(&directories, &jit) || overlaps(&leaves, &jit) || upper.is_some_and(|r| overlaps(&r, &jit)) {
            return None;
        }
    } else if jit_leaf != 0 { return None; }

    for addr in directories.step_by(8) { store(addr, 0)?; }
    let directory = root + 2 * PAGE;
    if banks > 512 {
        for i in 0..512 { store(UPPER_PAGE_DIRECTORY + i * 8, 0)?; }
        store(root + PAGE + 8, UPPER_PAGE_DIRECTORY as u64 | FLAGS)?;
    }
    for i in 0..banks {
        let base = if i < 512 { directory } else { UPPER_PAGE_DIRECTORY };
        store(base + i % 512 * 8, leaf_table(first_leaf, i) as u64 | FLAGS)?;
    }
    if jit_directory_index != 0 { store(directory + jit_directory_index * 8, jit_leaf as u64 | FLAGS)?; }
    store(root + PAGE, directory as u64 | FLAGS)?;
    store(root, (root + PAGE) as u64 | FLAGS)?;
    Some(root)
}

#[cfg(test)]
fn initialize(process: &mut PageDirectories, root: usize, shape: &[usize; 4]) -> Option<usize> {
    install(root, shape, |addr, word| {
        let offset = addr.checked_sub(root)?;
        *process.get_mut(offset / PAGE)?.get_mut(offset % PAGE / 8)? = word;
        Some(())
    })
}

#[test]
fn invalid_layout_keeps_root_unpublished() {
    for shape in [[0x6000, 0, 0, 0], [0x6000, usize::MAX, 0, 0],
        [0x6000, 64, 0x50000, 63], [0x6000, 64, 0x50000, 512],
        [PROCESS_ROOT, 1, 0, 0], [0x6001, 1, 0, 0], [0x6000, 1, 0x6000, 2],
        [0x6000, 1, PROCESS_ROOT, 2]] {
        let mut dirs = [[0; 512]; DIRECTORY_PAGES];
        assert_eq!(initialize(&mut dirs, PROCESS_ROOT, &shape), None);
        assert!(dirs.iter().flatten().all(|&e| e == 0));
    }
}

#[test]
fn distinct_roots_link_private_leaves_and_reuse_clears_stale_links() {
    let mut dirs = [[u64::MAX; 512]; DIRECTORY_PAGES];
    for root in [0x10000, 0x20000] {
        let first = root + DIRECTORY_PAGES * PAGE;
        assert_eq!(initialize(&mut dirs, root, &[first, 2, 0, 0]), Some(root));
        assert_eq!(dirs[0][0] & !4095, (root + PAGE) as u64);
        assert_eq!(dirs[1][0] & !4095, (root + 2 * PAGE) as u64);
        assert_eq!(dirs[2][1] & !4095, (first + PAGE) as u64);
        assert!(dirs[0][1..].iter().chain(&dirs[1][1..]).chain(&dirs[2][2..]).all(|&e| e == 0));
    }
}

#[test]
fn startup_buffer_requires_every_page_to_be_writable_user_memory() {
    let mut pt = [0; 512];
    pt[510] = 510 * PAGE as u64 | 0x67;
    pt[511] = 511 * PAGE as u64 | 0x67;
    let addr = 511 * PAGE - 1;
    assert!(writable_identity_range(&pt, addr, 2));
    assert!(!writable_identity_range(&pt, usize::MAX, 2));
    assert!(!writable_identity_range(&pt, 512 * PAGE - 1, 2));
    for invalid in [0, 511 * PAGE as u64 | 0x65, 511 * PAGE as u64 | 0x63, pt[510]] {
        pt[511] = invalid;
        assert!(!writable_identity_range(&pt, addr, 2));
    }
}

#[test]
fn large_process_keeps_its_guest_kernel_outside_both_leaf_table_ranges() {
    let mut dirs = [[0; 512]; DIRECTORY_PAGES];
    let root = 0x10b000;
    assert_eq!(initialize(&mut dirs, root, &[FIRST_USER_TABLE, 384, 0, 0]), Some(root));
    assert_eq!(dirs[2][255], 0x105027);
    assert_eq!(dirs[2][256], UPPER_LEAF_BASE as u64 | 0x27);
    assert_eq!(dirs[2][383], (UPPER_LEAF_BASE + 127 * PAGE) as u64 | 0x27);
    assert_eq!(dirs[2][384], 0);
    assert_eq!(initialize(&mut dirs, UPPER_LEAF_BASE, &[FIRST_USER_TABLE, 384, 0, 0]), None);
}

#[test]
fn full_directory_fits_the_reserved_upper_leaf_area() {
    let mut dirs = [[0; 512]; DIRECTORY_PAGES];
    let shape = [FIRST_USER_TABLE, 512, 0, 0];
    assert_eq!(initialize(&mut dirs, PROCESS_ROOT, &shape), Some(PROCESS_ROOT));
    assert_eq!(dirs[2][511], (UPPER_LEAF_BASE + (511 - LOW_LEAF_BANKS) * PAGE) as u64 | 0x27);
    // A caller supplying only the low directory pages cannot publish a second one.
    assert_eq!(initialize(&mut dirs, PROCESS_ROOT, &[FIRST_USER_TABLE, 513, 0, 0]), None);
}

#[test]
fn additional_directory_stays_outside_the_gdt_and_leaf_tables() {
    let reject = |banks| {
        assert_eq!(install(PROCESS_ROOT, &[FIRST_USER_TABLE, banks, 0, 0],
            |_, _| panic!("invalid shape must not publish")), None);
    };
    reject(MAX_BANKS + 1);
    let banks = MAX_BANKS;
    assert!(UPPER_PAGE_DIRECTORY + PAGE + 2 * toy_abi::guest_layout::MAX_THREAD_CONTEXTS * PAGE <= MEMORY_END);
    if banks <= 512 { return; }

    assert_eq!(UPPER_PAGE_DIRECTORY, UPPER_LEAF_BASE + (banks - LOW_LEAF_BANKS) * PAGE);
    assert_eq!(UPPER_LEAF_BASE % (BANK_MIB << 20), 0);
    let mut low = [[0; 512]; DIRECTORY_PAGES];
    let mut high = [u64::MAX; 512];
    let shape = [FIRST_USER_TABLE, MAX_BANKS, 0, 0];
    let root = install(PROCESS_ROOT, &shape, |addr, word| {
        if (UPPER_PAGE_DIRECTORY..UPPER_PAGE_DIRECTORY + PAGE).contains(&addr) {
            high[(addr - UPPER_PAGE_DIRECTORY) / 8] = word;
        } else {
            // A fourth consecutive page would overwrite the GDT.
            low[(addr - PROCESS_ROOT) / PAGE][addr % PAGE / 8] = word;
        }
        Some(())
    });
    assert_eq!(root, Some(PROCESS_ROOT));
    assert_eq!(low[1][1], UPPER_PAGE_DIRECTORY as u64 | 0x27);
    assert_eq!(low[2][511], (UPPER_LEAF_BASE + 255 * PAGE) as u64 | 0x27);
    assert_eq!(high[0], (UPPER_LEAF_BASE + 256 * PAGE) as u64 | 0x27);
    assert_eq!(high[banks - 513], (UPPER_PAGE_DIRECTORY - PAGE) as u64 | 0x27);
    assert!(high[banks - 512..].iter().all(|&word| word == 0));
}
