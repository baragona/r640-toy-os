// SPDX-License-Identifier: GPL-2.0-only
// Test-only EPT and page-table walkers that assert each VM sees only its own RAM and its granted shared pages.
// Walk only known table objects. Compare a hardware pointer before following
// it, so a corrupted pointer produces a test failure without a raw host load.
use super::*;

impl ExtendedPageTable {
    pub(crate) fn check_isolation(&self, ram: &GuestRam, domain_kind: DomainKind) {
        self.check_directories(ram, domain_kind);
        let endpoint_index = self.expected_endpoint_pages(ram, domain_kind);
        self.check_leaf_tables(ram, domain_kind, &endpoint_index);
    }

    fn check_directories(&self, ram: &GuestRam, domain_kind: DomainKind) {
        if domain_kind == DomainKind::Service {
            // The service's socket page table lives in its private low RAM.
            let leaf = self.ram[SOCKET_TABLE / STACK_TOP].0[SOCKET_TABLE % STACK_TOP / PAGE].get();
            assert_eq!(leaf.bits(), ram.physical(SOCKET_TABLE).unwrap() | WB | READ);
            assert_eq!(ram.table_word(guest_pte_address(GuestVirtAddr(SOCKET_TABLE))), SOCKET_TABLE as u64 | 0x63);
        }
        let storage = self.storage;
        let end = storage.map_or(0, |grant| HIGH_BASE + grant.mapped_bytes());
        if let Some(grant) = storage {
            let owner = ram.storage_segment(domain_kind, HIGH_BASE, grant.data.len(), 0, 6).unwrap();
            assert!(core::ptr::eq(owner.data, grant.data) && core::ptr::eq(owner.leaves, grant.leaves));
        }
        let crosses_gib = end > 512 * STACK_TOP;
        let banks = ram.limit() / STACK_TOP;
        let aliases = LINUX_END / STACK_TOP + ram.4.load(Relaxed) / STACK_TOP
            ..LINUX_END / STACK_TOP + ram.heap_end().div_ceil(STACK_TOP);
        let file_views = ram.file_views().is_some() && ram.heap_end() > ram.4.load(Relaxed);
        let directory_word = |base: usize| {
            if base < HIGH_BASE || base >= end { 0 }
            else if end - base < STACK_TOP { 0x8027 }
            else { base as u64 | 0xe7 }
        };
        for entry_index in 0..512 {
            assert_eq!(self.root.entries().nth(entry_index), Some(if entry_index == 0 { self.pointers.addr() | 7 } else { 0 }));
            let first = entry_index * 512;
            let aliases_here = file_views && aliases.start < first + 512 && aliases.end > first;
            let pd = if first < banks || aliases_here || (entry_index == 1 && crosses_gib) {
                self.directories[entry_index].addr() | 7
            } else { 0 };
            assert_eq!(self.pointers.entries().nth(entry_index), Some(pd));
            assert_eq!(ram.table_word(0x1000 + entry_index * 8), if entry_index == 0 { 0x2027 } else if domain_kind.uses_guest_kernel() { ram.11.wait(|s| s.root_link(entry_index)) } else { 0 });
            assert_eq!(ram.table_word(0x2000 + entry_index * 8), match entry_index { 0 => 0x3027, 1 if crosses_gib => 0x7027, 1 if banks > 512 => guest_page_tables::UPPER_PAGE_DIRECTORY as u64 | 0x27, _ => 0 });
            if banks > 512 {
                let link = if 512 + entry_index < banks { guest_leaf_table(512 + entry_index) as u64 | 0x27 } else { 0 };
                assert_eq!(ram.table_word(guest_page_tables::UPPER_PAGE_DIRECTORY + entry_index * 8), link);
            }
            if crosses_gib { assert_eq!(ram.table_word(0x7000 + entry_index * 8), directory_word((512 + entry_index) * STACK_TOP)); }
            if end % STACK_TOP != 0 {
                let page = end / STACK_TOP * STACK_TOP + entry_index * PAGE;
                assert_eq!(ram.table_word(0x8000 + entry_index * 8), if page < end { page as u64 | 0x67 } else { 0 });
            }
            let directory = if domain_kind == DomainKind::Service && entry_index == 1 {
                SOCKET_TABLE as u64 | 0x27
            } else if entry_index < ram.limit() / STACK_TOP {
                guest_leaf_table(entry_index) as u64 | 0x27
            } else if HAS_JIT_RESERVATION && domain_kind.uses_guest_kernel() && entry_index == jit_reservation::BASE / STACK_TOP {
                JIT_PT as u64 | 0x27
            } else {
                0
            };
            let expected = if storage.is_some() && entry_index >= HIGH_BASE / STACK_TOP {
                directory_word(entry_index * STACK_TOP)
            } else { directory };
            assert_eq!(ram.table_word(0x3000 + entry_index * 8), expected);
        }
        if domain_kind.uses_guest_kernel() {
            ram.11.wait(|s| s.check_tables(ram));
        }
    }

    fn expected_endpoint_pages(&self, ram: &GuestRam, domain_kind: DomainKind) -> [Option<u64>; 2 * STACK_TOP / PAGE] {
        let mut endpoint_index = [None; 2 * STACK_TOP / PAGE];
        for dir in RpcDirection::ALL {
            let perms = if Some(domain_kind) == dir.guest_writer() {
                3
            } else if Some(domain_kind) == dir.reverse().guest_writer() {
                1
            } else {
                continue;
            };
            if domain_kind.uses_guest_kernel() {
                continue;
            }
            for i in 0..dir.pages() {
                endpoint_index[dir.address() / PAGE + i] =
                    ram.rpc_endpoints().guest_page(domain_kind, dir, i).map(|p| core::ptr::from_ref(p) as u64 | WB | perms);
            }
        }
        if domain_kind == DomainKind::Service {
            for (index, pins) in ram.rpc_endpoints().file_pins.iter().enumerate() {
                let i = super::super::guest_memory_layout::FILE_PIN_BASE / PAGE + index;
                let entry = endpoint_index.get_mut(i).expect("file pins within service window");
                assert!(entry.is_none());
                let address = u64::try_from(core::ptr::from_ref(pins).addr()).expect("host address");
                *entry = Some(address | WB | READ);
            }
            for region_index in 0..super::super::guest_memory_layout::REGION_PAGES {
                if let Some((pair, end)) = ram.rpc_endpoints().grant(region_index) {
                    let start = super::super::guest_memory_layout::STREAM_BASE / PAGE + region_index * 2 * StreamEndpoints::PAGES;
                    for (side, pages) in pair.2.iter().enumerate() {
                        let peer = side != end as usize;
                        let addresses = pages.data.iter().map(|p| core::ptr::from_ref(p) as u64)
                            .chain([core::ptr::from_ref(&pages.flags) as u64]);
                        for (index, page) in addresses.enumerate() {
                            let address = start + peer as usize * StreamEndpoints::PAGES + index;
                            assert!(endpoint_index[address].is_none());
                            endpoint_index[address] = Some(page | WB | if peer { 1 } else { 3 });
                        }
                    }
                    endpoint_index[super::super::guest_memory_layout::REGION_BASE / PAGE + region_index] =
                        Some(core::ptr::from_ref(&pair.1) as u64 | WB | 1);
                }
            }
        }
        endpoint_index
    }

    fn check_leaf_tables(&self, ram: &GuestRam, domain_kind: DomainKind, endpoint_index: &[Option<u64>]) {
        let storage = self.storage;
        let views = ram.file_views();
        for (table_index, parent) in self.directories.iter().flat_map(|d| d.entries()).enumerate() {
            let base = table_index * STACK_TOP;
            if let Some((grant, table)) = storage.and_then(|g| Some((g, g.table(table_index)?))) {
                assert_eq!(parent, table.as_ptr() as u64 | 7);
                for (i, entry) in table.chunks_exact(8).enumerate() {
                    let offset = base - HIGH_BASE + i * PAGE;
                    let actual = u64::from_le_bytes(core::array::from_fn(|j| entry[j].load(Relaxed)));
                    let expected = if offset < grant.data.len() {
                        grant.data[offset..].as_ptr() as u64 | WB | 3
                    } else if offset > grant.data.len() && offset < grant.mapped_bytes() {
                        grant.metadata[offset - grant.data.len() - PAGE..].as_ptr() as u64 | WB | READ
                    } else { 0 };
                    assert_eq!(actual, expected);
                }
                continue;
            }
            let mut expected = 0;
            if base < ram.limit() || domain_kind == DomainKind::Service && table_index == 1 {
                expected = self.ram[table_index].0.as_ptr() as u64 | 7;
            }
            let window = ram.shared_range();
            let shared = ram.shared().filter(|_| window.contains(&base) && domain_kind.uses_guest_kernel());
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
            let jit_bank = HAS_JIT_RESERVATION
                && domain_kind.uses_guest_kernel()
                && (jit_reservation::BASE..jit_reservation::BASE + 2 * jit_reservation::BACKED).contains(&base);
            if jit_bank {
                expected = ram.high().unwrap().4[(base - jit_reservation::BASE) / STACK_TOP].0.as_ptr() as u64 | 7;
            }
            assert_eq!(parent, expected, "EPT directory {table_index}");
            if parent == 0 {
                continue;
            }
            for i in 0..512 {
                let gpa = base + i * PAGE;
                if jit_bank {
                    self.check_jit_page(ram, i);
                    continue;
                }
                let page = gpa % LINUX_END;
                if base < ram.limit() {
                    if self.check_user_translation(ram, domain_kind, gpa, table_index, i, file_bank) { continue; }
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
                    self.ram[table_index].0[i].get().bits()
                };
                use super::super::resource_manager_calls::{GRANT_PAGE_COUNT, PAGE_WINDOW};
                let grant_base = if domain_kind.uses_guest_kernel() { PROCESS_GRANT_BASE } else { PAGE_WINDOW };
                if gpa.checked_sub(grant_base).is_some_and(|offset| offset < GRANT_PAGE_COUNT * PAGE) {
                    let rights = ram.1[gpa / PAGE].load(Relaxed);
                    assert!(matches!(rights, 0 | 1 | 3));
                    assert_eq!(leaf, if rights == 0 { 0 } else { ram.physical(gpa).unwrap() | WB | u64::from(rights) });
                    continue;
                }
                if domain_kind == DomainKind::Service && table_index == 1 {
                    let expected = endpoint_index[gpa / PAGE].unwrap_or(0);
                    assert_eq!(leaf, expected);
                    let flags = match expected & 7 { 0 => 0, 1 => 0x65, 3 => 0x67, _ => unreachable!() };
                    assert_eq!(ram.table_word(SOCKET_TABLE + i * 8), if flags == 0 { 0 } else { gpa as u64 | flags });
                    continue;
                }
                if base == 0 {
                    if let Some(expected) = endpoint_index[i] {
                        assert_eq!(leaf, expected);
                        continue;
                    }
                }
                self.check_private_page(ram, domain_kind, gpa, page, leaf);
            }
        }
    }

    fn check_jit_page(&self, ram: &GuestRam, i: usize) {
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
        let data_gpa = (jit_reservation::BASE + i * PAGE) as u64;
        match (a != 0, b != 0) {
            (false, false) => assert_eq!(pte, 0),
            (true, false) => {
                assert!(pte == data_gpa | USER_PTE || pte == data_gpa | STAGING_PTE)
            }
            (false, true) => {
                assert_eq!(pte, (data_gpa + jit_reservation::BACKED as u64) | USER_PTE)
            }
            (true, true) => panic!("writable and executable JIT aliases"),
        }
    }

    // True when a fixed mapping accounts for the entire leaf.
    fn check_user_translation(&self, ram: &GuestRam, domain_kind: DomainKind, gpa: usize, table_index: usize, i: usize, file_bank: bool) -> bool {
        let views = ram.file_views();
        let page = gpa % LINUX_END;
        let pte = ram.table_word(guest_pte_address(GuestVirtAddr(page)));
        // Direct guest kernel copies rely on these pages remaining private and RW.
        if domain_kind.uses_guest_kernel() && launch_packet_limits::stack_buffer(gpa as u64, PAGE) {
            assert_eq!(pte, GuestPage::Write.encode(GuestPhysAddr(gpa)));
            assert_eq!(self.ram[table_index].0[i].get().bits(), ram.physical(gpa).expect("missing supervisor backing") | WB | READ | WRITE);
        }
        if domain_kind.uses_guest_kernel() && matches!(gpa, CLOCK_PAGE | VDSO) {
            let expected = if gpa == CLOCK_PAGE {
                core::ptr::from_ref(&CLOCK) as u64 | WB | READ
            } else {
                VDSO_CODE.0.as_ptr() as u64 | WB | READ | EXEC
            };
            assert_eq!(self.ram[table_index].0[i].get().bits(), expected);
            assert_eq!(pte, gpa as u64 | 0x65);
            return true;
        }
        if domain_kind.uses_guest_kernel() && page < LINUX_USER_START {
            assert_eq!(pte & 4, 0, "user permission inside supervisor prefix");
        }
        if domain_kind.uses_guest_kernel() && page >= LINUX_USER_START
            && (page < super::super::guest_memory_layout::BASE || page >= STACK_TOP - LINUX_STACK_BYTES)
        {
            let user_present = pte & 5 == 5;
            assert_eq!(user_present, ram.user_range(page, PAGE, false));
            assert_eq!(user_present && pte & 2 != 0, ram.user_range(page, PAGE, true));
        }
        if pte != 0 && pte & !4095 != page as u64 {
            assert_eq!(pte, (page + LINUX_END) as u64 | 0x65);
            assert!(file_bank);
            let grant = views.unwrap().exec[table_index].0[i].get().bits();
            assert_eq!(grant, ram.physical(page).unwrap() | WB | READ | EXEC);
        }
        false
    }

    fn check_private_page(&self, ram: &GuestRam, domain_kind: DomainKind, gpa: usize, page: usize, leaf: u64) {
        let banks = ram.limit() / STACK_TOP;
        if domain_kind.uses_guest_kernel() && EXTRA_TSS.contains(&gpa) {
            assert_eq!(ram.table_word(guest_pte_address(GuestVirtAddr(gpa))), gpa as u64 | 0x63);
            assert_eq!(leaf, ram.physical(gpa).expect("missing supervisor backing") | WB | READ);
            assert!(!ram.user_range(gpa, PAGE, false));
            return;
        }
        let trap_thread_index = if (TRAP_STACK_BASE..SIGNAL_ACTIONS).contains(&gpa) {
            Some((gpa - TRAP_STACK_BASE) / (2 * PAGE))
        } else if ram.extra_stacks().contains(&gpa) {
            Some(PREFIX_STACKS + (gpa - ram.extra_stacks().start) / (2 * PAGE))
        } else { None };
        if let Some(thread_index) = trap_thread_index.filter(|&s| domain_kind.uses_guest_kernel() && s < context_count(domain_kind)) {
            let top = ram.trap_stack_top(thread_index);
            let rsp0 = ram.table_word(tss_address(thread_index) + 4) as usize;
            assert_eq!(rsp0 % 16, 0);
            assert_eq!(rsp0.checked_add(size_of::<super::super::guest_kernel_local_syscalls::ThreadContext>()), Some(top));
            assert_eq!(ram.table_word(guest_pte_address(GuestVirtAddr(gpa))), gpa as u64 | 0x63);
            let expected = if gpa == top - PAGE { ram.physical(gpa).expect("missing stack backing") | WB | 3 } else { 0 };
            assert_eq!(leaf, expected);
            return;
        }
        if ram.limit() / STACK_TOP > guest_page_tables::LOW_LEAF_BANKS
            && ((guest_page_tables::UPPER_LEAF_BASE..guest_leaf_table(ram.limit() / STACK_TOP)).contains(&gpa) || (banks > 512 && gpa == guest_page_tables::UPPER_PAGE_DIRECTORY)) {
            assert_eq!(leaf, ram.physical(gpa).expect("missing supervisor backing") | WB | READ);
            assert!(!ram.user_range(gpa, PAGE, false));
            return;
        }
        if domain_kind.uses_guest_kernel() && page >= ram.heap_end() {
            assert_eq!(leaf, 0, "ordinary RAM beyond manager heap grant");
        }
        if domain_kind.uses_guest_kernel() && (gpa == SIGNAL_ACTIONS || gpa == GUEST_KERNEL_STACK_TOP - PAGE) {
            assert_eq!(ram.table_word(guest_pte_address(GuestVirtAddr(gpa))), gpa as u64 | 0x63);
            assert_eq!(leaf, ram.physical(gpa).expect("missing stack backing") | WB | 3);
            return;
        }
        if domain_kind.uses_guest_kernel() && (GUEST_KERNEL_STACK_TOP..GUEST_KERNEL_STACK_TOP + 3 * PAGE).contains(&gpa) {
            let offset = gpa - GUEST_KERNEL_ENTRY;
            assert_eq!(leaf, GUEST_KERNEL.0[offset..].as_ptr() as u64 | WB | READ);
            assert_eq!(ram.table_word(guest_pte_address(GuestVirtAddr(gpa))), gpa as u64 | 0x63);
            return;
        }
        if domain_kind.uses_guest_kernel() && gpa == GUEST_KERNEL_ENTRY {
            assert_eq!(ram.table_word(guest_pte_address(GuestVirtAddr(gpa))), gpa as u64 | 0x63);
            assert_eq!(leaf, GUEST_KERNEL.0.as_ptr() as u64 | WB | READ | EXEC);
            return;
        }
        if leaf == 0 {
            return;
        }
        assert!(matches!(leaf & 4095, 49 | 51 | 53));
        assert_eq!(leaf & !4095, ram.physical(page).unwrap());
        if page < low_leaf_end(ram.limit() / STACK_TOP) {
            assert_eq!(leaf & 7, READ);
        }
    }
}
impl GuestRam {
    pub(super) fn table_word(&self, address: usize) -> u64 {
        let mut value = [0; 8];
        assert!(self.read(address, &mut value));
        u64::from_le_bytes(value)
    }
}

#[test]
fn walker_rejects_foreign_backing_and_ungranted_executable_view() {
    static RAM: GuestRam = GuestRam::new();
    static OTHER: GuestRam = GuestRam::new();
    let mut ept = ExtendedPageTable::new();
    let domain_kind = DomainKind::Process(LaunchGrants::RESPONSE);
    ept.init(
        &RAM,
        domain_kind,
        include_bytes!(concat!(env!("GUEST_DIR"), "/app.elf")),
    )
    .unwrap();
    let leaf = &ept.ram[0].0[ENTRY / PAGE];
    let original = leaf.get();
    leaf.set(HostFrame::ram(&OTHER, GuestPhysAddr(ENTRY)).unwrap().leaf(EptPermissions::Execute));
    assert!(std::panic::catch_unwind(|| ept.check_isolation(&RAM, domain_kind)).is_err());
    leaf.set(original);
    RAM.word(guest_pte_address(GuestVirtAddr(ENTRY)), GuestPage::FileExec.encode(GuestPhysAddr(ENTRY)));
    assert!(std::panic::catch_unwind(|| ept.check_isolation(&RAM, domain_kind)).is_err());
}
