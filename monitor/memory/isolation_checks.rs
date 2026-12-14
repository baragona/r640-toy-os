// SPDX-License-Identifier: GPL-2.0-only
// Walk only known table objects. Compare a hardware pointer before following
// it, so a corrupted pointer produces a test failure without a raw host load.
use super::*;

impl Ept {
    pub(crate) fn check_isolation(&self, ram: &Ram, role: Role) {
        let storage = self.storage;
        let end = storage.map_or(0, |grant| HIGH_BASE + grant.data.len());
        if let Some(grant) = storage {
            let owner = ram.storage_segment(role, HIGH_BASE, grant.data.len(), 0, 6).unwrap();
            assert!(core::ptr::eq(owner.data, grant.data) && core::ptr::eq(owner.leaves, grant.leaves));
        }
        let crosses_gib = end > 512 * STACK_TOP;
        let upper_aliases = ram.file_views().is_some() && ram.heap_end() > ram.4.load(Relaxed)
            && LINUX_END / STACK_TOP + ram.heap_end().div_ceil(STACK_TOP) > 512;
        let directory_word = |base: usize| {
            if base < HIGH_BASE || base >= end { 0 }
            else if end - base < STACK_TOP { 0x8027 }
            else { base as u64 | 0xe7 }
        };
        for slot in 0..512 {
            assert_eq!(self.root.entries().nth(slot), Some(if slot == 0 { self.pointers.addr() | 7 } else { 0 }));
            let pd = match slot { 0 => self.low_directory.addr() | 7, 1 if crosses_gib || upper_aliases => self.upper_directory.addr() | 7, _ => 0 };
            assert_eq!(self.pointers.entries().nth(slot), Some(pd));
            assert_eq!(ram.table_word(0x1000 + slot * 8), if slot == 0 { 0x2027 } else { 0 });
            assert_eq!(ram.table_word(0x2000 + slot * 8), match slot { 0 => 0x3027, 1 if crosses_gib => 0x7027, _ => 0 });
            if crosses_gib { assert_eq!(ram.table_word(0x7000 + slot * 8), directory_word((512 + slot) * STACK_TOP)); }
            if end % STACK_TOP != 0 {
                let page = end / STACK_TOP * STACK_TOP + slot * PAGE;
                assert_eq!(ram.table_word(0x8000 + slot * 8), if page < end { page as u64 | 0x67 } else { 0 });
            }
            let directory = if slot < ram.limit() / STACK_TOP {
                guest_leaf_table(slot) as u64 | 0x27
            } else if NODE && role.linux_abi() && slot == jit::BASE / STACK_TOP {
                JIT_PT as u64 | 0x27
            } else {
                0
            };
            let boot = if role.linux_abi() {
                if slot == 0 { BOOT_LEAF as u64 | 0x27 } else { 0 }
            } else if storage.is_some() && slot >= HIGH_BASE / STACK_TOP { directory_word(slot * STACK_TOP) } else { directory };
            assert_eq!(ram.table_word(0x3000 + slot * 8), boot);
            if role.linux_abi() {
                let addr = slot * PAGE;
                let pte = if (SHIM_ENTRY..BOOT_LEAF).contains(&addr) { addr as u64 | 0x63 } else { 0 };
                assert_eq!(ram.table_word(BOOT_LEAF + slot * 8), pte);
                let root = shim_paging::PROCESS_ROOT;
                if ram.table_word(root) != 0 {
                    assert_eq!(ram.table_word(root + 2 * PAGE + slot * 8), directory);
                }
            }
        }
        if role.linux_abi() {
            // The initial walk precedes shim entry. Later walks verify all
            // three installed directories and the inherited leaf-table links.
            let root = shim_paging::PROCESS_ROOT;
            ram.11.wait(|s| s.check_tables(ram));
            if ram.table_word(root) != 0 {
                for slot in 0..512 {
                    for level in 0..2 {
                        let child = root + (level + 1) * PAGE;
                        let expected = if slot == 0 { child as u64 | 0x27 }
                            else if level == 0 { ram.11.wait(|s| s.root_link(slot)) } else { 0 };
                        assert_eq!(ram.table_word(root + level * PAGE + slot * 8), expected);
                    }
                }
            }
        }
        let mut mailbox = [None; STACK_TOP / PAGE];
        for dir in Direction::ALL {
            let perms = if Some(role) == dir.guest_writer() {
                3
            } else if Some(role) == dir.reverse().guest_writer() {
                1
            } else {
                continue;
            };
            if role.linux_abi() {
                continue;
            }
            for i in 0..dir.pages() {
                mailbox[dir.address() / PAGE + i] =
                    ram.mailboxes().guest_page(role, dir, i).map(|p| core::ptr::from_ref(p) as u64 | WB | perms);
            }
        }
        if role == Role::Kernel {
            for slot in 0..super::super::channel::REGION_PAGES {
                if let Some((pair, _)) = ram.mailboxes().grant(slot) {
                    mailbox[super::super::channel::REGION_BASE / PAGE + slot] =
                        Some(core::ptr::from_ref(&pair.1) as u64 | WB | 1);
                }
            }
        }
        let views = ram.file_views();
        for (bank, parent) in self.low_directory.entries().chain(self.upper_directory.entries()).enumerate() {
            let base = bank * STACK_TOP;
            if let Some((grant, table)) = storage.and_then(|g| Some((g, g.table(bank)?))) {
                assert_eq!(parent, table.as_ptr() as u64 | 7);
                for (i, entry) in table.chunks_exact(8).enumerate() {
                    let offset = base - HIGH_BASE + i * PAGE;
                    let actual = u64::from_le_bytes(core::array::from_fn(|j| entry[j].load(Relaxed)));
                    assert_eq!(actual, if offset < grant.data.len() { grant.data[offset..].as_ptr() as u64 | WB | 3 } else { 0 });
                }
                continue;
            }
            let mut expected = 0;
            if base < ram.limit() {
                expected = self.ram[bank].0.as_ptr() as u64 | 7;
            }
            let window = ram.shared_range();
            let shared = ram.shared().filter(|_| window.contains(&base) && role.linux_abi());
            let shared_table = || (base - window.start) / STACK_TOP;
            if let Some(mappings) = shared { expected = mappings.tables[shared_table()].0.as_ptr() as u64 | 7; }
            let heap = ram.4.load(Relaxed);
            let file_bank = views.is_some()
                && base % LINUX_END >= heap / STACK_TOP * STACK_TOP
                && base % LINUX_END < ram.heap_end()
                && base < 2 * LINUX_END;
            if let Some(v) = views.filter(|_| file_bank) {
                let table = if base < LINUX_END { &v.data } else { &v.exec };
                expected = table[base % LINUX_END / STACK_TOP].0.as_ptr() as u64 | 7;
            }
            let jit_bank = NODE
                && role.linux_abi()
                && (jit::BASE..jit::BASE + 2 * jit::BACKED).contains(&base);
            if jit_bank {
                expected = ram.high().unwrap().4[(base - jit::BASE) / STACK_TOP].0.as_ptr() as u64 | 7;
            }
            assert_eq!(parent, expected, "EPT directory {bank}");
            if parent == 0 {
                continue;
            }
            for i in 0..512 {
                let gpa = base + i * PAGE;
                if jit_bank {
                    let high = ram.high().unwrap();
                    let [data, exec] = high.4.as_slice() else {
                        panic!("missing JIT tables")
                    };
                    let a = data.0[i].get().bits();
                    let b = exec.0[i].get().bits();
                    let physical = high.1[i * PAGE..].as_ptr() as u64;
                    assert!(a == 0 || a == physical | WB | 3);
                    assert!(b == 0 || b == physical | WB | 5);
                    let pte = ram.code_pte(i);
                    let data_gpa = (jit::BASE + i * PAGE) as u64;
                    match (a != 0, b != 0) {
                        (false, false) => assert_eq!(pte, 0),
                        (true, false) => {
                            assert!(pte == data_gpa | USER_PTE || pte == data_gpa | STAGING_PTE)
                        }
                        (false, true) => {
                            assert_eq!(pte, (data_gpa + jit::BACKED as u64) | USER_PTE)
                        }
                        (true, true) => panic!("writable and executable JIT aliases"),
                    }
                    continue;
                }
                let page = gpa % LINUX_END;
                if base < ram.limit() {
                    let pte = ram.table_word(guest_pte_address(page));
                    if role.linux_abi() && page < LINUX_USER_START {
                        assert_eq!(pte & 4, 0, "user permission inside supervisor prefix");
                    }
                    if role.linux_abi() && page >= LINUX_USER_START
                        && (page < super::super::channel::BASE || page >= STACK_TOP - LINUX_STACK_BYTES)
                    {
                        let user_present = pte & 5 == 5;
                        assert_eq!(user_present, ram.user_range(page, PAGE, false));
                        assert_eq!(user_present && pte & 2 != 0, ram.user_range(page, PAGE, true));
                    }
                    if pte != 0 && pte & !4095 != page as u64 {
                        assert_eq!(pte, (page + LINUX_END) as u64 | 0x65);
                        assert!(file_bank);
                        let grant = views.unwrap().exec[bank].0[i].get().bits();
                        assert_eq!(grant, ram.physical(page).unwrap() | WB | READ | EXEC);
                    }
                }
                if let Some(mappings) = shared {
                    let leaf = mappings.tables[shared_table()].0[i].get().bits();
                    let rights = ram.1[gpa / PAGE].load(Relaxed);
                    assert!(matches!(rights, 0 | 1 | 3));
                    let expected = if rights == 0 { 0 } else {
                        mappings.bytes(ram, gpa, PAGE).unwrap().as_ptr() as u64 | WB | u64::from(rights)
                    };
                    assert_eq!(leaf, expected);
                    continue;
                }
                let leaf = if let Some(v) = views.filter(|_| file_bank) {
                    let normal = v.data[page / STACK_TOP].0[i].get().bits();
                    let exec = v.exec[page / STACK_TOP].0[i].get().bits();
                    if exec != 0 {
                        assert_eq!(normal & 7, READ);
                        assert_eq!(exec, ram.physical(page).unwrap() | WB | READ | EXEC);
                    }
                    if base >= LINUX_END {
                        exec
                    } else {
                        normal
                    }
                } else {
                    self.ram[bank].0[i].get().bits()
                };
                use super::super::resource_manager_calls::{PAGE_SLOTS, PAGE_WINDOW};
                if (PAGE_WINDOW..PAGE_WINDOW + PAGE_SLOTS * PAGE).contains(&gpa) {
                    let rights = ram.1[gpa / PAGE].load(Relaxed);
                    assert!(matches!(rights, 0 | 1 | 3));
                    assert_eq!(leaf, if rights == 0 { 0 } else { ram.physical(gpa).unwrap() | WB | u64::from(rights) });
                    continue;
                }
                if base == 0 {
                    if let Some(expected) = mailbox[i] {
                        assert_eq!(leaf, expected);
                        continue;
                    }
                }
                let trap_slot = if (TRAP_STACK_BASE..SIGNAL_ACTIONS).contains(&gpa) {
                    Some((gpa - TRAP_STACK_BASE) / (2 * PAGE))
                } else if ram.extra_stacks().contains(&gpa) {
                    Some(PREFIX_STACKS + (gpa - ram.extra_stacks().start) / (2 * PAGE))
                } else { None };
                if let Some(slot) = trap_slot.filter(|&s| role.linux_abi() && s < context_count(role, ram)) {
                    let top = ram.trap_stack_top(slot);
                    let rsp0 = ram.table_word(tss_address(slot) + 4) as usize;
                    assert_eq!(rsp0 % 16, 0);
                    assert_eq!(rsp0.checked_add(size_of::<super::super::shim_syscalls::ThreadContext>()), Some(top));
                    assert_eq!(ram.table_word(guest_pte_address(gpa)), gpa as u64 | 0x63);
                    let expected = if gpa == top - PAGE { ram.physical(gpa).unwrap() | WB | 3 } else { 0 };
                    assert_eq!(leaf, expected);
                    continue;
                }
                if ram.limit() / STACK_TOP > shim_paging::LOW_LEAF_BANKS
                    && (shim_paging::UPPER_LEAF_BASE..guest_leaf_table(ram.limit() / STACK_TOP)).contains(&gpa) {
                    assert_eq!(leaf, ram.physical(gpa).unwrap() | WB | READ);
                    assert!(!ram.user_range(gpa, PAGE, false));
                    continue;
                }
                if role.linux_abi() && page >= ram.heap_end() {
                    assert_eq!(leaf, 0, "ordinary RAM beyond manager heap grant");
                }
                if role.linux_abi() && (gpa == SIGNAL_ACTIONS || gpa == SHIM_STACK_TOP - PAGE || (shim_paging::PROCESS_ROOT..shim_paging::PROCESS_ROOT + shim_paging::DIRECTORY_PAGES * PAGE).contains(&gpa)) {
                    assert_eq!(ram.table_word(guest_pte_address(gpa)), gpa as u64 | 0x63);
                    assert_eq!(leaf, ram.physical(gpa).unwrap() | WB | 3);
                    continue;
                }
                if role.linux_abi() && (SHIM_STACK_TOP..SHIM_STACK_TOP + 3 * PAGE).contains(&gpa) {
                    let offset = gpa - SHIM_ENTRY;
                    assert_eq!(leaf, SHIM.0[offset..].as_ptr() as u64 | WB | READ);
                    assert_eq!(ram.table_word(guest_pte_address(gpa)), gpa as u64 | 0x63);
                    continue;
                }
                if role.linux_abi() && gpa == SHIM_ENTRY {
                    assert_eq!(ram.table_word(guest_pte_address(gpa)), gpa as u64 | 0x63);
                    assert_eq!(leaf, SHIM.0.as_ptr() as u64 | WB | READ | EXEC);
                    continue;
                }
                if leaf == 0 {
                    continue;
                }
                assert!(matches!(leaf & 4095, 49 | 51 | 53));
                assert_eq!(leaf & !4095, ram.physical(page).unwrap());
                if page < low_leaf_end(ram.limit() / STACK_TOP) {
                    assert_eq!(leaf & 7, READ);
                }
            }
        }
    }
}
impl Ram {
    pub(super) fn table_word(&self, address: usize) -> u64 {
        let mut value = [0; 8];
        assert!(self.read(address, &mut value));
        u64::from_le_bytes(value)
    }
}

#[test]
fn walker_rejects_foreign_backing_and_ungranted_executable_view() {
    static RAM: Ram = Ram::new();
    static OTHER: Ram = Ram::new();
    let mut ept = Ept::new();
    let role = Role::App;
    ept.init(
        &RAM,
        role,
        include_bytes!(concat!(env!("GUEST_DIR"), "/app.elf")),
    )
    .unwrap();
    let leaf = &ept.ram[0].0[ENTRY / PAGE];
    let original = leaf.get();
    leaf.set(OwnedPage::ram(&OTHER, ENTRY).unwrap().leaf(Perms::Execute));
    assert!(std::panic::catch_unwind(|| ept.check_isolation(&RAM, role)).is_err());
    leaf.set(original);
    RAM.word(guest_pte_address(ENTRY), GuestPage::FileExec.encode(ENTRY));
    assert!(std::panic::catch_unwind(|| ept.check_isolation(&RAM, role)).is_err());
}
