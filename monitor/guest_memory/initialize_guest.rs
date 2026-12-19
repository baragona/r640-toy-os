// SPDX-License-Identifier: GPL-2.0-only
//! Construct a guest address space before publishing it to a vCPU.
use super::*;
use super::super::{guest_memory_layout, resource_manager_calls};

struct LoadedImage {
    entry: usize,
    dma_len: usize,
    image_end: usize,
    header_segment: Option<(usize, usize)>,
    program_bias: usize,
    interpreter: Option<&'static [u8]>,
    interpreter_base: usize,
}

// Resolve each table once while the image is stopped. Upper tables live in
// locked private memory, so resolving every entry would take 512 locks per page.
fn initialize_leaf_tables(ram: &GuestRam, shim: bool) -> Option<()> {
    let stacks = ram.extra_stacks();
    let user_start = if shim { LINUX_USER_START } else { ENTRY };
    for base in (0..ram.limit()).step_by(STACK_TOP) {
        ram.with_backing(guest_leaf_table(base / STACK_TOP), PAGE, |table| {
            for (i, entry) in table.chunks_exact(size_of::<u64>()).enumerate() {
                let addr = base + i * PAGE;
                let access = if addr < user_start || shim && stacks.contains(&addr) {
                    GuestPage::Supervisor
                } else if shim && (addr < guest_memory_layout::BASE || addr >= STACK_TOP - LINUX_STACK_BYTES) {
                    // ELF, stack and heap acquire user access only when backed.
                    GuestPage::Absent
                } else {
                    GuestPage::Write
                };
                let word = access.encode(GuestPhys(addr));
                for (byte, value) in entry.iter().zip(word.to_le_bytes()) {
                    byte.store(value, Relaxed);
                }
            }
        })?;
    }
    Some(())
}

impl ExtendedPageTable {
    pub fn init(&mut self, ram: &GuestRam, component: ComponentKind, elf: &[u8]) -> Option<usize> {
        self.prepare_backing(ram, component, elf)?;
        self.link_guest_memory(ram, component)?;
        self.install_guest_paging(ram, component)?;
        self.install_shim_pages(ram, component)?;
        self.install_task_segments(ram, component)?;
        let image = self.load_image(ram, component, elf)?;
        self.install_initial_stack(ram, component)?;
        if component.uses_linux_shim() {
            self.prepare_heap(ram, &image)?;
            image.publish_launch_info(ram, elf)?;
        }
        if !ram.permitted(image.entry, 1, EXEC) || (component == ComponentKind::NicDriver) != (image.dma_len > 0) {
            return None;
        }
        self.install_shared_grants(ram, component)?;
        #[cfg(test)]
        self.check_isolation(ram, component);
        Some(image.dma_len)
    }

    fn prepare_backing(&mut self, ram: &GuestRam, component: ComponentKind, elf: &[u8]) -> Option<()> {
        ram.11.wait(|ranges| *ranges = SparsePages::EMPTY);
        if let Some(backing_pages) = ram.high() {
            let mut low = false;
            let private_low_image = matches!(component, ComponentKind::Process(grants) if grants.private_low_image);
            if MEMORY_BANK_BASE == STACK_TOP && private_low_image && u16_at(elf, 16)? == 2 {
                let ph = usize::try_from(u64_at(elf, 32)?).ok()?;
                for i in 0..usize::from(u16_at(elf, 56)?) {
                    let h = elf.get(ph.checked_add(i * 56)?..)?.get(..56)?;
                    if u32_at(h, 0)? == 1 && u64_at(h, 16)? == launch_packet_limits::INITIAL_STACK_END as u64 { low = true; }
                }
            }
            backing_pages.7.store(low, Relaxed);
        }
        #[cfg(test)]
        { self.shared_bank = None; self.views = None; }
        Some(())
    }

    fn link_guest_memory(&mut self, ram: &GuestRam, component: ComponentKind) -> Option<()> {
        self.root.link(0, &self.pointers);
        for i in 0..ram.limit().div_ceil(512 * STACK_TOP) {
            self.pointers.link(i, self.directories.get(i)?);
        }
        for n in 0..ram.limit() / STACK_TOP {
            self.directories[n / 512].link_leaves(n % 512, &self.ram[n]);
        }
        if let Some(mappings) = ram.shared().filter(|_| component.uses_linux_shim()) {
            let window = ram.shared_range();
            if window.start < STACK_TOP || window.len() != mappings.tables.len() * STACK_TOP { return None; }
            for (i, table) in mappings.tables.iter().enumerate() {
                let n = window.start / STACK_TOP + i;
                self.directories[n / 512].link_leaves(n % 512, table);
            }
            #[cfg(test)]
            { self.shared_bank = Some((window.start, mappings)); }
        }
        Some(())
    }

    fn install_guest_paging(&mut self, ram: &GuestRam, component: ComponentKind) -> Option<()> {
        // Guest CR3, PDPT and PD. Pre-set accessed/dirty bits so the processor
        // need not write the read-only stage-one tables. EPT sets final rights.
        let banks = ram.limit() / STACK_TOP;
        let jit = HAS_JIT_RESERVATION && component.uses_linux_shim();
        let shape = [guest_page_tables::FIRST_USER_TABLE, banks,
            if jit { JIT_PT } else { 0 }, if jit { jit_reservation::BASE / STACK_TOP } else { 0 }];
        guest_page_tables::install(BOOT_ROOT, &shape, |addr, word| {
            ram.write(addr, &word.to_le_bytes()).then_some(())
        })?;
        initialize_leaf_tables(ram, component.uses_linux_shim())?;
        self.map(ram, BOOT_ROOT, low_leaf_end(banks), EptPermissions::Read)?;
        if banks > guest_page_tables::LOW_LEAF_BANKS {
            self.map(ram, guest_page_tables::UPPER_LEAF_BASE, guest_leaf_table(banks), EptPermissions::Read)?;
            if banks > 512 {
                self.map(ram, guest_page_tables::UPPER_PAGE_DIRECTORY, guest_page_tables::UPPER_PAGE_DIRECTORY + PAGE, EptPermissions::Read)?;
            }
        }
        if HAS_JIT_RESERVATION && component.uses_linux_shim() {
            let high = ram.high()?;
            self.map(ram, JIT_PT, JIT_PT + PAGE, EptPermissions::Read)?;
            for (alias, table) in high.4.iter().enumerate() {
                self.directories[0].link_leaves(jit_reservation::BASE / STACK_TOP + alias, table);
            }
        }
        Some(())
    }

    fn install_shim_pages(&mut self, ram: &GuestRam, component: ComponentKind) -> Option<()> {
        if component.uses_linux_shim() {
            self.ram[0].0[CLOCK_PAGE / PAGE].set(OwnedPage::clock());
            self.ram[0].0[VDSO / PAGE].set(OwnedPage::vdso());
            for addr in [CLOCK_PAGE, VDSO] {
                ram.word(guest_pte_address(GuestVirt(addr)), GuestPage::Read.encode(GuestPhys(addr)));
            }
            self.ram[0].0[SHIM_ENTRY / PAGE].set(OwnedPage::shim_code());
            for index in 2..5 {
                self.ram[0].0[SHIM_ENTRY / PAGE + index].set(OwnedPage::shim_data(index)?);
            }
            self.map(ram, SHIM_ENTRY + PAGE, SHIM_STACK_TOP, EptPermissions::Write)?;
            self.map(ram, SIGNAL_ACTIONS, SIGNAL_ACTIONS + PAGE, EptPermissions::Write)?;
            ram.word(SESSION_LEADER, 1);
        }
        Some(())
    }

    fn install_task_segments(&mut self, ram: &GuestRam, component: ComponentKind) -> Option<()> {
        for (i, desc) in [
            0,
            if component.uses_linux_shim() { 0x00af9b000000ffff } else { 0 },
            if component.uses_linux_shim() { 0x00cf93000000ffff } else { 0 },
            0x00cff3000000ffff,
            0x00affb000000ffff,
        ]
        .into_iter()
        .enumerate()
        {
            ram.word(GDT + i * 8, desc);
        }
        for thread_index in 0..context_count(component) {
            let base = tss_address(thread_index);
            let descriptor = ((base as u64) << 16) | (0x8b << 40) | (TSS_BYTES - 1) as u64;
            ram.word(GDT + tss_selector(thread_index), descriptor);
            ram.word(GDT + tss_selector(thread_index) + 8, 0);
            ram.write(base + 102, &(TSS_BYTES as u16).to_le_bytes()).then_some(())?;
            if component.uses_linux_shim() {
                let top = ram.trap_stack_top(thread_index);
                self.map(ram, top - PAGE, top, EptPermissions::Write)?;
                // RSP0 follows the reserved first four bytes of a 64-bit TSS.
                let context = ram.shim_context(thread_index);
                ram.write(base + 4, &(context as u64).to_le_bytes()).then_some(())?;
            }
        }
        Some(())
    }

    fn load_image(&mut self, ram: &GuestRam, component: ComponentKind, elf: &[u8]) -> Option<LoadedImage> {
        let banks = ram.limit() / STACK_TOP;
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
            let pie = component.uses_linux_shim() && u16_at(elf, 16)? == 3;
            let bias = if is_interpreter { interpreter_base } else if pie { HIGH_BASE } else { 0 };
            if is_interpreter && !pie { return None; }
            if elf.get(..7)? != b"\x7fELF\x02\x01\x01"
                || u16_at(elf, 18)? != 62
                || (!pie && u16_at(elf, 16)? != 2)
                || (!component.uses_linux_shim() && u64_at(elf, 24)? != ENTRY as u64)
            {
                return None;
            }
            let ph = usize::try_from(u64_at(elf, 32)?).ok()?;
            if u16_at(elf, 54)? != 56 {
                return None;
            }
            let image_entry = usize::try_from(u64_at(elf, 24)?).ok()?.checked_add(bias)?;
            let mut executable_entry = false;
            let mut writable = false;
            let mut metadata = false;
            for i in 0..usize::from(u16_at(elf, 56)?) {
                let h = elf.get(ph.checked_add(i * 56)?..)?.get(..56)?;
                if u32_at(h, 0)? == 3 {
                    if !component.uses_linux_shim() || interpreter.is_some() || is_interpreter { return None; }
                    let pos = usize::try_from(u64_at(h, 8)?).ok()?;
                    let len = usize::try_from(u64_at(h, 32)?).ok()?;
                    let path = elf.get(pos..pos.checked_add(len)?)?.strip_suffix(&[0])?;
                    interpreter = Some(ram.image_files().iter().find(|(name, _)| name.as_bytes() == path)?.1);
                }
                if !component.uses_linux_shim() && !pie && u32_at(h, 0)? == 2 {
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
                if component == ComponentKind::Service && addr >= HIGH_BASE {
                    let grant = ram.10.wait(|owner| *owner)?;
                    if flags == 6 && !writable {
                        ram.storage_segment(component, addr, mem, size, flags)?;
                        writable = true;
                    } else if flags == 4 && !metadata {
                        if addr != HIGH_BASE + grant.data.len() + PAGE || size != mem
                            || mem != grant.metadata.len() { return None; }
                        let bytes = elf.get(file..)?.get(..mem)?;
                        if !grant.metadata.iter().map(|b| b.load(Relaxed)).eq(bytes.iter().copied()) { return None; }
                        metadata = true;
                    } else { return None; }
                    continue;
                }
                let perms = match flags {
                    4 => EptPermissions::Read,
                    5 => EptPermissions::Execute,
                    6 => EptPermissions::Write,
                    _ => return None,
                };
                // Only the service guest may populate these two zero-filled private storage regions.
                let temp_blocks = component == ComponentKind::Service && addr == guest_memory_layout::TEMP_BLOCK_BASE && size == 0
                    && end <= guest_memory_layout::TEMP_BLOCK_BASE + 0x20000 && matches!(perms, EptPermissions::Write);
                let service_files = component == ComponentKind::Service && addr == SERVICE_FILE_STORAGE && size == 0
                    && end <= resource_manager_calls::PAGE_WINDOW && matches!(perms, EptPermissions::Write);
                if addr == DMA && component == ComponentKind::NicDriver && end <= DMA + guest_memory_layout::DMA_BYTES && size == 0 && perms as u64 == 3 {
                    dma_len = mem;
                } else if component == ComponentKind::Service && LARGE_SERVICE_STACK
                    && addr == guest_memory_layout::SERVICE_INDEX_BASE && end <= STACK_TOP
                    && perms as u64 == READ && size == mem
                {
                    // map() also excludes grant slots and previously occupied pages.
                    for p in (addr..end).step_by(PAGE) {
                        ram.word(guest_pte_address(GuestVirt(p)), GuestPage::Read.encode(GuestPhys(p)));
                    }
                } else if component == ComponentKind::Service
                    && addr == guest_memory_layout::SERVICE_LIBRARY_BASE
                    && addr >= low_leaf_end(banks)
                    && end <= library_limit
                    && perms as u64 == READ
                    && size == mem
                {
                    // Read-only library segment inside the service sibling's own low memory.
                    for p in (addr..end).step_by(PAGE) {
                        ram.word(guest_pte_address(GuestVirt(p)), GuestPage::Read.encode(GuestPhys(p)));
                    }
                } else if addr < (if component.uses_linux_shim() { LINUX_USER_START } else { ENTRY })
                    || (end > guest_memory_layout::BASE
                        && !service_files && !temp_blocks && !(component.uses_linux_shim() && end <= ram.private_end()
                            && (addr >= HIGH_BASE || ram.low_elf() && addr >= launch_packet_limits::INITIAL_STACK_END)))
                {
                    return None;
                }
                executable_entry |= perms as u64 & EXEC != 0 && (addr..end).contains(&image_entry);
                image_end = image_end.max(end);
                let page = addr & !(PAGE - 1);
                if component.uses_linux_shim() {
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
                if component.uses_linux_shim() {
                    for addr in (page..end).step_by(PAGE) {
                        let access = if matches!(perms, EptPermissions::Write) { GuestPage::Write } else { GuestPage::Read };
                        ram.word(guest_pte_address(GuestVirt(addr)), access.encode(GuestPhys(addr)));
                    }
                }
                if size != 0 { ram.write(addr, elf.get(file..file.checked_add(size)?)?).then_some(())?; }
            }
            if component == ComponentKind::Service {
                if let Some(grant) = ram.10.wait(|owner| *owner) {
                    if writable != !grant.data.is_empty() || metadata != !grant.metadata.is_empty() { return None; }
                    self.install_service_pages(ram, grant)?;
                }
            }
            if !executable_entry { return None; }
            entry = image_entry;
            if !is_interpreter { program_bias = bias; }
        }
        Some(LoadedImage { entry, dma_len, image_end, header_segment, program_bias, interpreter, interpreter_base })
    }

    fn install_service_pages(&mut self, ram: &GuestRam, grant: StorageGrant) -> Option<()> {
        if self.storage.is_some() { return None; }
        self.storage_guest_pages(ram, grant.mapped_bytes())?;
        for (i, table) in grant.leaves.chunks_exact(PAGE).enumerate() {
            let table_index = HIGH_BASE / STACK_TOP + i;
            let directory = self.directories.get_mut(table_index / 512)?;
            directory.link_storage(table_index % 512, table)?;
        }
        if HIGH_BASE + grant.mapped_bytes() > 512 * STACK_TOP {
            self.pointers.link(1, &self.directories[1]);
        }
        self.storage = Some(grant);
        Some(())
    }

    fn install_initial_stack(&mut self, ram: &GuestRam, component: ComponentKind) -> Option<()> {
        // Do not start a service with its stack in an absent ELF segment.
        if component == ComponentKind::Service && LARGE_SERVICE_STACK && self.storage.is_none() { return None; }
        let (mount_path, _) = ram.rpc_endpoints().storage_budget();
        let stack_size = match component {
            component if component.uses_linux_shim() => LINUX_STACK_BYTES,
            // The storage segment already maps the stack and its guard gap.
            ComponentKind::Service if LARGE_SERVICE_STACK => 0,
            // The mounted inode table and its constructor coexist during service startup.
            ComponentKind::Service if mount_path.is_some_and(|path| !path.is_empty()) => {
                if guest_memory_layout::LAUNCH.has_fork_pool() { STACK_TOP - (resource_manager_calls::PAGE_WINDOW + resource_manager_calls::GRANT_PAGE_COUNT * PAGE) } else { 224 * 1024 }
            }
            ComponentKind::Service if guest_memory_layout::LAUNCH.auxiliary.has_fork_group() || guest_memory_layout::LAUNCH.container => 160 * 1024,
            ComponentKind::Service => 96 * 1024, // network queues and per-thread pending I/O
            _ => 32 * 1024,
        };
        let top = STACK_TOP;
        let stack_end = if ram.low_elf() { launch_packet_limits::INITIAL_STACK_END } else { top };
        if stack_size != 0 {
            self.map(ram, top - stack_size, stack_end, EptPermissions::Write)?;
        }
        if component.uses_linux_shim() {
            for page in (top - stack_size..stack_end).step_by(PAGE) {
                ram.word(guest_pte_address(GuestVirt(page)), GuestPage::Write.encode(GuestPhys(page)));
            }
        }
        Some(())
    }

    fn prepare_heap(&mut self, ram: &GuestRam, image: &LoadedImage) -> Option<()> {
        if ram.high().is_some() {
            let heap = image.image_end.max(HIGH_BASE).next_multiple_of(PAGE);
            if heap > ram.private_end() { return None; }
            ram.4.store(heap, Relaxed);
            ram.5.store(heap, Relaxed);
            let end = ram.heap_end();
            if heap < end {
                if image.interpreter.is_some() || (FILE_BANKS != 0 && !ram.image_files().is_empty()) {
                    // Heap leaves in the live views stay absent until allocation.
                    // Copy only the image prefix sharing the first heap table.
                    let views = &ram.high()?.3;
                    for table_index in heap / STACK_TOP..end.div_ceil(STACK_TOP) {
                        let data = views.data.get(table_index)?;
                        let exec = views.exec.get(table_index)?;
                        let prefix = heap.saturating_sub(table_index * STACK_TOP) / PAGE;
                        for (leaf, initial) in data.0.iter().zip(&self.ram[table_index].0).take(prefix) {
                            leaf.set(initial.get());
                        }
                        self.directories[table_index / 512].link_leaves(table_index % 512, data);
                        let alias = LINUX_END / STACK_TOP + table_index;
                        let directory = self.directories.get_mut(alias / 512)?;
                        directory.link_leaves(alias % 512, exec);
                        self.pointers.link(alias / 512, directory);
                    }
                    views.active.store(true, Relaxed);
                    #[cfg(test)]
                    { self.views = Some(views); }
                } else {
                    // Fixed tables cannot be edited by the running process.
                    OwnedPage::visit_heap(ram, heap, end, |page, frame| {
                        let leaf = &self.ram[page / STACK_TOP].0[(page % STACK_TOP) / PAGE];
                        if leaf.get() != EptLeaf::EMPTY { return None; }
                        leaf.set(frame.leaf(EptPermissions::Write));
                        ram.1[page / PAGE].store(0, Relaxed);
                        Some(())
                    })?;
                }
            }
        }
        Some(())
    }

    fn install_shared_grants(&mut self, ram: &GuestRam, component: ComponentKind) -> Option<()> {
        for region_index in 0..guest_memory_layout::REGION_PAGES {
            if let Some(leaf) = OwnedPage::control(ram, component, region_index) {
                let entry = &self.ram[0].0[guest_memory_layout::REGION_BASE / PAGE + region_index];
                entry.set(leaf);
                debug_assert_eq!(entry.get().bits() & 7, EptPermissions::Read as u64);
            }
        }
        if component == ComponentKind::Service {
            if ram.limit() != STACK_TOP { return None; }
            self.map(ram, SOCKET_TABLE, SOCKET_TABLE + PAGE, EptPermissions::Read)?;
            self.directories[0].link_leaves(1, &self.ram[1]);
            ram.word(0x3000 + 8, SOCKET_TABLE as u64 | 0x27);
            for i in 0..512 {
                let access = if i < guest_memory_layout::SOCKET_ENDPOINTS { GuestPage::Read }
                    else if i < 2 * guest_memory_layout::SOCKET_ENDPOINTS { GuestPage::Write }
                    else { GuestPage::Absent };
                ram.word(SOCKET_TABLE + i * 8, access.encode(GuestPhys(STACK_TOP + i * PAGE)));
            }
            for grant in 0..guest_memory_layout::REGION_PAGES {
                for peer in [false, true] {
                    for index in 0..StreamEndpoints::PAGES {
                        let Some(leaf) = OwnedPage::stream(ram, component, grant, index, peer) else { continue };
                        let page = (grant * 2 + peer as usize) * StreamEndpoints::PAGES + index;
                        let address = guest_memory_layout::STREAM_BASE + page * PAGE;
                        let page_index = (address - STACK_TOP) / PAGE;
                        let access = if peer { GuestPage::Read } else { GuestPage::Write };
                        self.ram[1].0[page_index].set(leaf);
                        ram.word(SOCKET_TABLE + page_index * 8, access.encode(GuestPhys(address)));
                    }
                }
            }
        }
        for direction in RpcDirection::ALL {
            for page_index in 0..direction.pages() {
                if let Some(leaf) = OwnedPage::rpc_page(ram, component, direction, page_index) {
                    let address = direction.address() + page_index * PAGE;
                    let entry = &self.ram[address / STACK_TOP].0[address % STACK_TOP / PAGE];
                    entry.set(leaf);
                    let writer = direction.guest_writer() == Some(component);
                    debug_assert_eq!(entry.get().bits() & 7,
                        if writer { EptPermissions::Write } else { EptPermissions::Read } as u64);
                }
            }
        }
        if component == ComponentKind::Service
            && guest_memory_layout::DIAGNOSTIC
        {
            let address = guest_memory_layout::TEST_REPORT;
            self.map(ram, address, address + PAGE, EptPermissions::Read)?;
        }
        Some(())
    }
}

impl LoadedImage {
    fn publish_launch_info(&self, ram: &GuestRam, elf: &[u8]) -> Option<()> {
        let Self { header_segment, program_bias, interpreter_base, interpreter, entry, .. } = *self;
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
        Some(())
    }
}

#[test]
fn rebuilding_leaf_tables_removes_old_user_permissions() {
    static HIGH: LinuxPages = LinuxPages::new();
    static RAM: GuestRam = GuestRam::with_linux_pages(&HIGH);
    let stacks = RAM.extra_stacks();
    for base in (0..RAM.limit()).step_by(STACK_TOP) {
        assert!(RAM.write(guest_leaf_table(base / STACK_TOP), &[0xff; PAGE]));
    }
    initialize_leaf_tables(&RAM, true).unwrap();
    for addr in (0..RAM.limit()).step_by(PAGE) {
        let entry = RAM.table_word(guest_pte_address(GuestVirt(addr)));
        let expected = if addr < LINUX_USER_START || stacks.contains(&addr) {
            GuestPage::Supervisor
        } else if (guest_memory_layout::BASE..STACK_TOP - LINUX_STACK_BYTES).contains(&addr) {
            GuestPage::Write
        } else {
            GuestPage::Absent
        };
        assert_eq!(entry, expected.encode(GuestPhys(addr)), "guest page {addr:#x}");
    }
}
