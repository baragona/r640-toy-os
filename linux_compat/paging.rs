// SPDX-License-Identifier: GPL-2.0-only
#![forbid(unsafe_code)]

// Guest physical address. Each workload EPT backs this page with its own RAM.
pub const PROCESS_ROOT: usize = PAGE;

pub const FIRST_USER_TABLE: usize = 0x6000;
// The first 256 leaf tables fit below the shim. A larger bank puts
// the remaining tables in its last 2 MiB, outside the workload heap.
pub const LOW_LEAF_BANKS: usize = 256;
pub const UPPER_LEAF_BASE: usize = (super::shim_syscalls::PREFORK_MIB - 2) << 20;
pub const fn leaf_table(first: usize, bank: usize) -> usize {
    if bank < LOW_LEAF_BANKS { first + bank * PAGE }
    else { UPPER_LEAF_BASE + (bank - LOW_LEAF_BANKS) * PAGE }
}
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
pub type Directories = [[u64; 512]; DIRECTORY_PAGES];

// Initialize an inactive address space without placing three pages on the
// monitor stack. Validate every link before writing, then publish the root last.
pub fn install(root: usize, shape: &[usize; 4], mut store: impl FnMut(usize, u64) -> Option<()>) -> Option<usize> {
    const FLAGS: u64 = 0x27;
    let [first_leaf, banks, jit_leaf, jit_slot] = *shape;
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
    if banks > 512 || overlaps(&directories, &leaves) { return None; }
    if jit_slot != 0 {
        let jit = pages(jit_leaf, 1)?;
        if !(banks..512).contains(&jit_slot) || overlaps(&directories, &jit) || overlaps(&leaves, &jit) || upper.is_some_and(|r| overlaps(&r, &jit)) {
            return None;
        }
    } else if jit_leaf != 0 { return None; }

    for addr in directories.step_by(8) { store(addr, 0)?; }
    let directory = root + 2 * PAGE;
    for i in 0..banks {
        store(directory + i * 8, leaf_table(first_leaf, i) as u64 | FLAGS)?;
    }
    if jit_slot != 0 { store(directory + jit_slot * 8, jit_leaf as u64 | FLAGS)?; }
    store(root + PAGE, directory as u64 | FLAGS)?;
    store(root, (root + PAGE) as u64 | FLAGS)?;
    Some(root)
}

#[cfg(test)]
fn initialize(process: &mut Directories, root: usize, shape: &[usize; 4]) -> Option<usize> {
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
fn large_process_keeps_its_shim_outside_both_leaf_table_ranges() {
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
    assert_eq!(dirs[2][511], ((super::shim_syscalls::PREFORK_MIB - 1) * (1 << 20) - PAGE) as u64 | 0x27);
    assert_eq!(initialize(&mut dirs, PROCESS_ROOT, &[FIRST_USER_TABLE, 513, 0, 0]), None);
}
