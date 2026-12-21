// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: Privileged register operations and descriptor loads run on the current monitor CPU.
#![allow(unsafe_code)]
// Boot-time CPU setup: GDT/IDT, control-register and MSR accessors, IPIs, RDRAND, MONITOR/MWAIT, and the switch onto the monitor's page tables.
use core::arch::{asm, global_asm};
use core::mem::{size_of, size_of_val};
use core::sync::atomic::{AtomicU64, Ordering::Relaxed};

global_asm!(include_str!("monitor_entry.S"), options(att_syntax));
unsafe extern "win64" {
    fn enter_monitor(
        root: *const u64,
        stack_top: *mut u8,
        gdtr: *const TableRegister,
        new_cr4: u64,
    ) -> !;
    // The assembly disables interrupts and halts forever. It never dereferences its argument.
    safe fn fault_halt(keep_live: *const ()) -> !;
    fn ignore_nmi();
}

pub(crate) fn halt<T>(keep_live: &T) -> ! {
    fault_halt(core::ptr::from_ref(keep_live).cast())
}

#[repr(C, packed)]
struct TableRegister {
    limit: u16,
    base: u64,
}
const _: () = assert!(size_of::<TableRegister>() == 10);

// Null, readable monitor code, writable monitor data.
const fn initial_gdt() -> [AtomicU64; 5] {
    [
        AtomicU64::new(0),
        AtomicU64::new(0x00af9b000000ffff),
        AtomicU64::new(0x00cf93000000ffff),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ]
}
pub(crate) static GDT: [AtomicU64; 5] = initial_gdt();
// GDTR retains a pointer after LGDT returns. Each AP owns a permanent table.
pub(crate) static AP_GDTS: [[AtomicU64; 5]; toy_abi::topology::CPU_CAPACITY - 1] =
    [const { initial_gdt() }; toy_abi::topology::CPU_CAPACITY - 1];
/// # Safety
/// Boot services must have exited, TABLES must be initialized, and the
/// firmware memory map must be retired so the BSP can reuse it as its stack.
pub(crate) unsafe fn enter() -> ! {
    let root = crate::TABLES.root.as_ptr().cast();
    let top = crate::MAP.words.as_ptr_range().end.cast_mut().cast();
    // LGDT copies this operand before changing CR3; only GDT itself must persist.
    let gdtr = TableRegister {
        limit: (size_of_val(&GDT) - 1) as u16,
        base: GDT.as_ptr() as u64,
    };
    // SAFETY: top is one past the aligned static stack, and src/monitor_entry.S uses the Win64 ABI.
    unsafe { enter_monitor(root, top, &gdtr, cr4() & !(1 << 7)) }
}

// A long-mode interrupt gate is two 64-bit words. The CPU only reads them
// after LIDT, and this single boot CPU never modifies them thereafter.
static IDT: [[AtomicU64; 2]; 256] = [const { [const { AtomicU64::new(0) }; 2] }; 256];

pub(crate) fn initialize_idt() {
    for (vector, gate) in IDT.iter().enumerate() {
        let handler = if vector == 2 {
            ignore_nmi as *const ()
        } else {
            fault_halt as *const ()
        } as u64;
        // Offset bits 0..15 and 16..31 surround CS=8 and interrupt-gate attributes.
        gate[0].store(
            (handler & 0xffff) | (8 << 16) | (0x8e << 40) | ((handler & 0xffff0000) << 32),
            Relaxed,
        );
        gate[1].store(handler >> 32, Relaxed);
    }
    load_idt();
}
pub(crate) fn load_idt() {
    let register = TableRegister {
        limit: (size_of_val(&IDT) - 1) as u16,
        base: IDT.as_ptr() as u64,
    };
    // SAFETY: ring zero, fully initialized gates, permanent backing storage.
    unsafe {
        asm!("lidt [{}]", in(reg) &register, options(readonly,nostack,preserves_flags));
    }
}

macro_rules! control_reader {
    ($name:ident) => {
        pub(crate) fn $name() -> u64 {
            let value;
            // SAFETY: the monitor runs at CPL0 and reads a fixed x86-64 control register.
            unsafe { asm!(concat!("mov {}, ", stringify!($name)), out(reg) value, options(nomem, nostack)) }
            value
        }
    }
}
control_reader!(cr0);
control_reader!(cr3);
control_reader!(cr4);

pub(crate) fn fixed(value: u64, required: MsrRead, allowed: MsrRead) -> u64 {
    (value | msr(required)) & msr(allowed)
}
pub(crate) fn prepare_vmx_controls() {
    let a = fixed(cr0(), MsrRead::Cr0Fixed0, MsrRead::Cr0Fixed1);
    let b = fixed(cr4() | 1 << 13, MsrRead::Cr4Fixed0, MsrRead::Cr4Fixed1);
    // SAFETY: VMX capabilities were checked; preserve host paging, satisfy fixed
    // bits, enable VMXE and mask ordinary APIC vectors before entering VMX.
    unsafe {
        asm!("mov cr8, {}", "mov cr0, {}", "mov cr4, {}", in(reg) 15u64, in(reg) a, in(reg) b, options(nostack))
    }
}

pub(crate) fn load_gdt(gdt: &'static [AtomicU64; 5]) {
    let register = TableRegister {
        limit: (size_of_val(gdt) - 1) as u16,
        base: gdt.as_ptr() as u64,
    };
    // SAFETY: the permanent per-CPU GDT is initialized and the descriptor spans it exactly.
    unsafe {
        asm!("lgdt [{}]",in(reg)&register, options(readonly,nostack,preserves_flags));
    }
}

#[repr(u32)]
#[derive(Clone, Copy)]
pub(crate) enum MsrRead {
    ApicBase = 0x1b,
    FeatureControl = 0x3a,
    SpecCtrl = 0x48,
    Pat = 0x277,
    VmxBasic = 0x480,
    Cr0Fixed0 = 0x486,
    Cr0Fixed1 = 0x487,
    Cr4Fixed0 = 0x488,
    Cr4Fixed1 = 0x489,
    SecondaryControls = 0x48b,
    EptVpidCap = 0x48c,
    TruePinControls = 0x48d,
    TruePrimaryControls = 0x48e,
    TrueExitControls = 0x48f,
    TrueEntryControls = 0x490,
    X2SpuriousVector = 0x80f,
    X2Isr0 = 0x810,
    X2Isr1,
    X2Isr2,
    X2Isr3,
    X2Isr4,
    X2Isr5,
    X2Isr6,
    X2Isr7,
    Efer = 0xc0000080,
    Star = 0xc0000081,
    Lstar = 0xc0000082,
    Fmask = 0xc0000084,
}
pub(crate) fn msr(register: MsrRead) -> u64 {
    let index = register as u32;
    let (lo, hi): (u32, u32);
    // SAFETY: all callers use documented MSRs after checking the CPU feature.
    unsafe {
        asm!("rdmsr",in("ecx")index,out("eax")lo,out("edx")hi,options(nomem,nostack));
    }
    (u64::from(hi) << 32) | u64::from(lo)
}
#[derive(Clone, Copy)]
pub(crate) enum InterprocessorInterrupt {
    Nmi,
    InitAssert,
    InitDeassert,
    Startup(u8),
}
impl InterprocessorInterrupt {
    pub(crate) fn bits(self) -> u32 {
        match self {
            Self::Nmi => 0x4400, // physical destination, assert, NMI delivery
            Self::InitAssert => 0xc500,
            Self::InitDeassert => 0x8500,
            Self::Startup(vector) => 0x600 | u32::from(vector),
        }
    }
}
pub(crate) enum MsrWrite {
    ClearFs,
    ClearGs,
    ClearSwapGsBase,
    RestrictSpeculation,
    PredictorBarrier,
    FlushL1d,
    Icr(u32, InterprocessorInterrupt),
    Eoi,
}
pub(crate) fn write_msr(operation: MsrWrite) {
    use MsrWrite::*;
    let (index, value): (u32, u64) = match operation {
        ClearFs => (0xc0000100, 0),
        ClearGs => (0xc0000101, 0),
        ClearSwapGsBase => (0xc0000102, 0),
        RestrictSpeculation => (0x48, msr(MsrRead::SpecCtrl) | 3),
        PredictorBarrier => (0x49, 1),
        FlushL1d => (0x10b, 1),
        Icr(id, signal) => (0x830, u64::from(id) << 32 | u64::from(signal.bits())),
        Eoi => (0x80b, 0),
    };
    // SAFETY: CPL0; operations encode their supported value and callers check feature availability.
    unsafe {
        asm!("wrmsr",in("ecx")index,in("eax")value as u32,in("edx")(value>>32)as u32,options(nostack));
    }
}

pub(crate) fn random_word() -> Option<u64> {
    use core::arch::x86_64::{__cpuid, _rdrand64_step};
    if __cpuid(1).ecx & (1 << 30) == 0 {
        return None;
    }
    let mut value = 0;
    for _ in 0..10 {
        // SAFETY: CPUID advertises RDRAND and value is writable.
        if unsafe { _rdrand64_step(&mut value) } == 1 {
            return Some(value);
        }
    }
    None
}

// MONITOR arms a store-triggered wakeup with interrupts still masked. Rechecking
// after MONITOR covers a notification between the queue scan and going idle.
pub(crate) struct MonitorSupported(core::marker::PhantomData<*mut ()>);
impl MonitorSupported {
    pub(crate) fn detect() -> Option<Self> {
        (core::arch::x86_64::__cpuid(1).ecx & (1 << 3) != 0)
            .then_some(Self(core::marker::PhantomData))
    }
    pub(crate) fn wait_for_store(&self, signal: &'static AtomicU64, before: u64) -> bool {
        // SAFETY: the scheduler obtained this token on this CPU by checking CPUID.MONITOR. The monitored address is permanent
        // write-back host memory. Zero hints request the lightest idle state.
        unsafe {
            asm!("monitor", in("rax") signal.as_ptr(), in("rcx") 0usize, in("rdx") 0usize, options(nostack));
        }
        if signal.load(core::sync::atomic::Ordering::Acquire) == before {
            // SAFETY: same CPU and token; MONITOR was armed before the acquire recheck.
            unsafe {
                asm!("mwait", in("rax") 0usize, in("rcx") 0usize, options(nostack));
            }
            return true;
        }
        false
    }
}
