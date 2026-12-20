// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: Firmware reserves the trampoline pages before AP startup.
#![allow(unsafe_code)]
// Brings up application processors after ExitBootServices: reserves the SIPI page, fills the trampoline, and sends INIT/SIPI.
// Start the monitor and application CPUs after firmware exit; the UDP app may use the other socket.
use core::arch::{global_asm, x86_64::__cpuid_count};
use core::sync::atomic::{
    AtomicU32, AtomicU64, AtomicU8,
    Ordering::{Acquire, Relaxed, Release},
};
use uefi_raw::table::boot::{AllocateType, BootServices, MemoryType};
// Offsets within the SIPI page, used by both its Rust writer and assembly reader.
const LONG_MODE: usize = 0x80;
const GDTR: usize = 0x100;
const FAR_JUMP: usize = GDTR + 8;
const HOST_CR3: usize = FAR_JUMP + 8;
const STACK_TOP: usize = HOST_CR3 + 8;
const CPU_INDEX: usize = STACK_TOP + 8;
const RUST_ENTRY: usize = CPU_INDEX + 8;
const GDT: usize = RUST_ENTRY + 8;
const GDT_ENTRIES: usize = 3; // null, code, data
const TRAMPOLINE_BYTES: usize = GDT + GDT_ENTRIES * size_of::<u64>();
const PAGE: usize = 4096;
const _: () = assert!(TRAMPOLINE_BYTES <= PAGE);
// SIPI page followed by a PML4, a PDPT, and a directory with one 2 MiB leaf.
const STARTUP_PAGES: usize = 4;
global_asm!(include_str!("ap_trampoline.S"),
    long_mode=const LONG_MODE, gdtr=const GDTR, far_jump=const FAR_JUMP,
    host_cr3=const HOST_CR3, stack_top=const STACK_TOP, cpu_index=const CPU_INDEX,
    rust_entry=const RUST_ENTRY, gdt=const GDT, page=const PAGE, blob_bytes=const TRAMPOLINE_BYTES,
    options(att_syntax));
unsafe extern "C" {
    // The assembly emits an immutable byte array and enforces its extent with .org.
    safe static ap_blob: [u8; TRAMPOLINE_BYTES];
}
pub(crate) fn enabled() -> bool {
    CPU_COUNT > 1
}
static LAUNCH_STACK: AtomicU64 = AtomicU64::new(0);
static LAUNCH_INDEX: AtomicU64 = AtomicU64::new(0);
static LOW: AtomicU64 = AtomicU64::new(0);
use toy_abi::topology::CPU_COUNT;
static IDS: [AtomicU32; CPU_COUNT] = [const { AtomicU32::new(u32::MAX) }; CPU_COUNT];
static ARRIVED: AtomicU32 = AtomicU32::new(0);
pub(crate) fn current_index() -> Option<usize> {
    if !enabled() { return Some(0); }
    let apic = __cpuid_count(0xb, 0).edx;
    IDS.iter().position(|id| id.load(Relaxed) == apic)
}
pub(crate) fn choose(madt: &[u8]) -> Option<()> {
    let smt = __cpuid_count(0xb, 0);
    let package = __cpuid_count(0xb, 1);
    if smt.ebx == 0 || package.ebx == 0 || smt.eax >= 32 || package.eax >= 32 {
        return None;
    }
    let bsp = smt.edx;
    let mut ids = [bsp; CPU_COUNT];
    for n in 1..ids.len() {
        let mut entries = madt.get(44..)?;
        while !entries.is_empty() {
            let len = *entries.get(1)? as usize;
            if len < 2 {
                return None;
            }
            let (e, rest) = entries.split_at_checked(len)?;
            entries = rest;
            let u32at = |i| Some(u32::from_le_bytes(e.get(i..i + 4)?.try_into().ok()?));
            let (id, flags) = match e[0] {
                0 => (*e.get(3)? as u32, u32at(4)?),
                9 => (u32at(4)?, u32at(8)?),
                _ => continue,
            };
            if flags & 1 != 0
                && !ids[..n]
                    .iter()
                    .any(|other| other >> smt.eax == id >> smt.eax)
            {
                ids[n] = id;
                break;
            }
        }
        if ids[n] == bsp {
            return None;
        }
    }
    for (dst, id) in IDS.iter().zip(ids) {
        dst.store(id, Relaxed);
    }
    Some(())
}
pub(crate) fn reserve(boot: &BootServices, ap_entry: extern "win64" fn(usize) -> !) -> Option<()> {
    let mut addr = 0xfffff;
    // SAFETY: the live boot service receives a writable address and a bounded page count.
    if unsafe {
        (boot.allocate_pages)(
            AllocateType::MAX_ADDRESS,
            MemoryType::LOADER_DATA,
            STARTUP_PAGES,
            &mut addr,
        )
    } != uefi_raw::Status::SUCCESS
    {
        return None;
    }
    let base = usize::try_from(addr).ok()?;
    if base == 0 || base % PAGE != 0 || base.checked_add(STARTUP_PAGES * PAGE)? > 1 << 20 {
        return None;
    }
    // SAFETY: EFI just allocated these four writable pages exclusively for the BSP.
    // Their initialization finishes before any secondary processor can use them.
    let pages = unsafe { &mut *(base as *mut [core::mem::MaybeUninit<u8>; STARTUP_PAGES * PAGE]) };
    pages.fill(core::mem::MaybeUninit::new(0));
    pages[..TRAMPOLINE_BYTES].write_copy_of_slice(&ap_blob);
    let mut put = |offset: usize, value: u64| {
        pages[offset..offset + 8].write_copy_of_slice(&value.to_le_bytes());
    };
    let gdt_limit = (GDT_ENTRIES * size_of::<u64>() - 1) as u64;
    put(GDTR, gdt_limit | (((base + GDT) as u64) << 16));
    put(FAR_JUMP, (base + LONG_MODE) as u64 | (8u64 << 32));
    put(HOST_CR3, crate::TABLES.root.as_ptr() as u64);
    put(STACK_TOP, &LAUNCH_STACK as *const _ as u64);
    put(CPU_INDEX, &LAUNCH_INDEX as *const _ as u64);
    put(RUST_ENTRY, ap_entry as *const () as u64);
    put(PAGE, (base + 2 * PAGE) as u64 | 3);
    put(2 * PAGE, (base + 3 * PAGE) as u64 | 3);
    put(3 * PAGE, 0x83); // present, writable, large page at physical zero
    LOW.store(addr, Release);
    Some(())
}
enum LocalApic {
    X2,
    Local(crate::mmio::MmioWindow),
}
fn apic() -> Option<LocalApic> {
    let config = crate::cpu_tables_and_registers::msr(crate::cpu_tables_and_registers::MsrRead::ApicBase);
    if config & (1 << 11) == 0 {
        return None;
    }
    if config & (1 << 10) != 0 {
        return Some(LocalApic::X2);
    }
    let base = config & 0x000f_ffff_ffff_f000;
    if base != 0xfee00000 {
        return None;
    }
    // SAFETY: the enabled CPU-local APIC reports the architectural MMIO
    // base, and the host identity maps this page uncached.
    Some(LocalApic::Local(unsafe { crate::mmio::MmioWindow::new(base, PAGE) }?))
}
// Request a VM exit from the selected online CPUs. The VMX preemption
// timer also guarantees an exit if an IPI arrives just before guest entry.
pub(crate) fn kick(mask: usize) {
    for (cpu_index, id) in IDS.iter().enumerate() {
        if mask & (1 << cpu_index) != 0 {
            let _ = ipi(id.load(Relaxed), crate::cpu_tables_and_registers::InterprocessorInterrupt::Nmi);
        }
    }
}
fn ipi(id: u32, signal: crate::cpu_tables_and_registers::InterprocessorInterrupt) -> Option<()> {
    match apic()? {
        LocalApic::X2 => crate::cpu_tables_and_registers::write_msr(crate::cpu_tables_and_registers::MsrWrite::Icr(id, signal)),
        LocalApic::Local(regs) => {
            if id > 255 {
                return None;
            }
            while regs.r32(0x300)? & (1 << 12) != 0 {
                core::hint::spin_loop();
            }
            regs.w32(0x310, id << 24)?;
            regs.w32(0x300, signal.bits())?;
            while regs.r32(0x300)? & (1 << 12) != 0 {
                core::hint::spin_loop();
            }
        }
    }
    Some(())
}
fn delay(ticks: u64) {
    let start = crate::tsc_ticks::read();
    while crate::tsc_ticks::read().wrapping_sub(start) < ticks {
        core::hint::spin_loop();
    }
}
#[repr(align(4096))]
struct ProcessorStack<const N: usize>([AtomicU8; N]);

// Boot owns the permanent stacks. The scheduler supplies their size.
pub(crate) struct ProcessorStacks<const N: usize>([ProcessorStack<N>; CPU_COUNT - 1]);
impl<const N: usize> ProcessorStacks<N> {
    pub(crate) const fn new() -> Self {
        assert!(N >= 128 * 1024 && N % PAGE == 0);
        Self([const { ProcessorStack([const { AtomicU8::new(0) }; N]) }; CPU_COUNT - 1])
    }

    pub(crate) fn launch_all(&'static self) -> Option<()> {
        static STARTED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
        if STARTED.swap(true, Relaxed) { return None; }
        for (entry, stack) in self.0.iter().enumerate() {
            launch(entry + 1, &stack.0)?;
        }
        Some(())
    }
}

fn launch(index: usize, stack: &'static [AtomicU8]) -> Option<()> {
    let base = LOW.load(Acquire);
    let id = IDS.get(index)?.load(Relaxed);
    if base == 0 {
        return None;
    }
    // launch waits for each AP to acknowledge its permanent stack before reuse.
    LAUNCH_STACK.store(stack.as_ptr().wrapping_add(stack.len()) as u64, Relaxed);
    LAUNCH_INDEX.store(index as u64, Relaxed);
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    ipi(id, crate::cpu_tables_and_registers::InterprocessorInterrupt::InitAssert)?;
    delay(30_000_000);
    ipi(id, crate::cpu_tables_and_registers::InterprocessorInterrupt::InitDeassert)?;
    delay(1_000_000);
    let sipi = crate::cpu_tables_and_registers::InterprocessorInterrupt::Startup(u8::try_from(base >> 12).ok()?);
    ipi(id, sipi)?;
    delay(1_000_000);
    if ARRIVED.load(Acquire) < index as u32 {
        ipi(id, sipi)?;
    }
    for _ in 0..100_000_000 {
        if ARRIVED.load(Acquire) == index as u32 {
            return Some(());
        }
        core::hint::spin_loop();
    }
    None
}
pub(crate) fn initialize_ap(index: usize) {
    if index >= IDS.len() || index == 0 || __cpuid_count(0xb, 0).edx != IDS[index].load(Relaxed) {
        crate::cpu_tables_and_registers::halt(&());
    }
    crate::cpu_tables_and_registers::load_idt();
}

pub(crate) fn ready(index: usize) {
    ARRIVED.store(index as u32, Release);
}

// VM exit has acknowledged this vector. An APIC spurious vector has no
// in-service bit and takes no EOI. Only dismiss the highest in-service vector.
pub(crate) fn finish_interrupt(vector: u8) -> Option<()> {
    let apic = apic()?;
    use crate::cpu_tables_and_registers::MsrRead::*;
    const ISR: [crate::cpu_tables_and_registers::MsrRead; 8] = [
        X2Isr0, X2Isr1, X2Isr2, X2Isr3, X2Isr4, X2Isr5, X2Isr6, X2Isr7,
    ];
    let read = |offset: usize, register| match &apic {
        LocalApic::X2 => Some(crate::cpu_tables_and_registers::msr(register) as u32),
        LocalApic::Local(regs) => regs.r32(offset),
    };
    for (group, register) in ISR.into_iter().enumerate().rev() {
        let bits = read(0x100 + group * 16, register)?;
        if bits == 0 {
            continue;
        }
        if 32 * group + 31 - bits.leading_zeros() as usize != usize::from(vector) {
            return (vector == read(0xf0, X2SpuriousVector)? as u8).then_some(());
        }
        match apic {
            LocalApic::X2 => crate::cpu_tables_and_registers::write_msr(crate::cpu_tables_and_registers::MsrWrite::Eoi),
            LocalApic::Local(regs) => regs.w32(0xb0, 0)?,
        }
        return Some(());
    }
    (vector == read(0xf0, X2SpuriousVector)? as u8).then_some(())
}
