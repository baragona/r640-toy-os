// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: VMX instructions require the owning CPU and the pinned VMCS and exit frame.
#![allow(unsafe_code)]
// VMX setup and control: enables VMX, builds VMCS host/guest state, reads VMCS fields, invalidates EPT, and runs a vCPU via vcpu_switch.S.
use super::vmcs_fields::*;
use crate::cpu_tables_and_registers::{cr0, cr3, cr4, fixed, msr, write_msr, MsrRead, MsrWrite};
// Intel SDM vol. 3, VMCS field encodings and VM-entry checks. Single physical CPU.
use super::guest_memory::{tss_address, tss_selector, PageTable, GDT};
use core::arch::{asm, global_asm};
type GeneralRegisters = [u64; 15];
type FloatingPointState = [u8; 512];
// The assembly pushes exactly fifteen GPRs; FXSAVE64 always transfers 512 bytes.
const _: () = assert!(
    size_of::<GeneralRegisters>() == 15 * size_of::<u64>()
        && size_of::<FloatingPointState>() == 512
        && core::mem::offset_of!(GuestRegisters, fx) % 16 == 0
);
global_asm!(include_str!("vcpu_switch.S"),
    gpr=const core::mem::offset_of!(GuestRegisters,gpr), cr2=const core::mem::offset_of!(GuestRegisters,cr2),
    fx=const core::mem::offset_of!(GuestRegisters,fx), word=const size_of::<u64>(),
    gpr_bytes=const size_of::<GeneralRegisters>(), gpr_count=const size_of::<GeneralRegisters>()/size_of::<u64>(),
    fx_bytes=const size_of::<FloatingPointState>(), host_stack_bytes=const size_of::<FloatingPointState>() + size_of::<u64>(),
    options(att_syntax));
extern "win64" {
    fn vm_exit();
    fn run_vcpu(context: *mut GuestRegisters, launched: u32) -> u32;
}

#[repr(C, align(16))]
#[derive(Clone)]
pub(crate) struct GuestRegisters {
    pub gpr: GeneralRegisters,
    cr2: u64,
    fx: FloatingPointState,
}
impl GuestRegisters {
    pub(crate) const fn new() -> Self {
        Self {
            gpr: [0; 15],
            cr2: 0,
            fx: [0; 512],
        }
    }
}

// VMX reports VMfailInvalid/Valid in CF/ZF. Keep the status capture adjacent
// to each instruction; INVEPT takes a 128-bit descriptor, unlike VMXON.
macro_rules! checked_vmx {
    ($instruction:literal, $($operands:tt)*) => {{
        let failed: u8;
        // SAFETY: private call sites below establish the instruction-specific
        // VMX mode, operand lifetime, ownership, and descriptor width.
        unsafe { asm!($instruction, "setna {bad}", $($operands)* bad = lateout(reg_byte) failed, options(nostack)) }
        (failed == 0).then_some(())
    }};
}
pub(crate) fn read(field: u64) -> Option<u64> {
    let val: u64;
    // Current VMCS belongs to this CPU. VMfail discards the output.
    checked_vmx!("vmread {v}, {f}", v = out(reg) val, f = in(reg) field,)?;
    Some(val)
}
// Called on the entering logical CPU with the translation rendezvous held.
// A CPU returning after a permission change may still cache the old leaves.
pub(crate) fn invalidate_current_ept() -> Option<()> {
    let descriptor = [read(EPT_POINTER)?, 0u64];
    // Checked single-context support, current EPTP and a live 128-bit descriptor.
    checked_vmx!("invept {kind}, [{desc}]", kind = in(reg) 1usize, desc = in(reg) descriptor.as_ptr(),)
}
fn control(cap: MsrRead, want: u32) -> Option<u64> {
    let limits = msr(cap);
    let actual = (want | limits as u32) & (limits >> 32) as u32;
    (actual & want == want).then_some(u64::from(actual))
}
#[repr(C, packed)]
#[derive(Default)]
struct DescriptorReg {
    limit: u16,
    base: u64,
}
#[repr(C, align(16))]
pub(crate) struct HostTss([u8; 104]);
impl HostTss {
    pub(crate) const fn new() -> Self {
        Self([0; 104])
    }
}


// VMX MSR load lists use identity-mapped, 16-byte aligned physical records.
// Host values belong to the current physical CPU, never to a migrating vCPU.
#[repr(C, align(16))]
struct MsrEntry { index: u32, reserved: u32, value: u64 }
const fn entry(index: MsrRead, value: u64) -> MsrEntry {
    MsrEntry { index: index as u32, reserved: 0, value }
}
static GUEST_KERNEL_MSRS: [MsrEntry; 3] = [
    entry(MsrRead::Star, (8 << 32) | (19 << 48)),
    entry(MsrRead::Lstar, super::guest_memory::GUEST_KERNEL_ENTRY as u64 + 160),
    entry(MsrRead::Fmask, u32::MAX as u64),
];

pub(crate) struct VmxHardware {
    host_msrs: [MsrEntry; 3],
    revision: u32,
    efer: u64,
    gdt: u64,
    idt: u64,
    tr: u64,
}
impl VmxHardware {
    pub(crate) fn enable(
        region: &mut PageTable,
        tss: &mut HostTss,
        gdt: &[core::sync::atomic::AtomicU64; 5],
    ) -> Option<Self> {
        use core::sync::atomic::Ordering::Relaxed;
        if core::arch::x86_64::__cpuid(1).ecx & (1 << 5) == 0 {
            return None;
        }
        let feature = msr(MsrRead::FeatureControl);
        // Respect firmware policy; leave IA32_FEATURE_CONTROL unchanged.
        if feature & 5 != 5 {
            return None;
        }
        let basic = msr(MsrRead::VmxBasic);
        if basic & (1 << 55) == 0 || (basic >> 50) & 15 != 6 || ((basic >> 32) & 0x1fff) > 4096 {
            return None;
        }
        // Check the allowed-one bits in order before reading optional VMX MSRs.
        control(MsrRead::TruePrimaryControls, 1 << 31)?;
        control(MsrRead::SecondaryControls, 1 << 1)?;
        let ept = msr(MsrRead::EptVpidCap);
        if ept & ((1 << 6) | (1 << 14)) != (1 << 6) | (1 << 14) {
            return None;
        }
        const SINGLE_CONTEXT_INVEPT: u64 = (1 << 20) | (1 << 25);
        if (super::guest_memory::HAS_JIT_RESERVATION || !super::guest_memory::workload::PACKAGE_META.is_empty()) && ept & SINGLE_CONTEXT_INVEPT != SINGLE_CONTEXT_INVEPT {
            return None;
        }
        let features = core::arch::x86_64::__cpuid_count(7, 0).edx;
        const IBRS_IBPB: u32 = 1 << 26;
        const STIBP: u32 = 1 << 27;
        const FLUSH_L1D: u32 = 1 << 28;
        const MD_CLEAR: u32 = 1 << 10;
        let required = IBRS_IBPB | STIBP | FLUSH_L1D | MD_CLEAR;
        if features & required != required || msr(MsrRead::ApicBase) & (1 << 11) == 0 {
            return None;
        }
        // All domains use the same restrictive speculation policy. The guests
        // cannot write MSRs. Preserve additional restrictions set by firmware.
        static ENABLED: [core::sync::atomic::AtomicBool; super::CPU_CAPACITY] =
            [const { core::sync::atomic::AtomicBool::new(false) }; super::CPU_CAPACITY];
        // Claim before the first hardware mutation. A partial setup cannot be retried.
        if ENABLED[crate::start_application_processors::current_index()?].swap(true, Relaxed) { return None; }
        write_msr(MsrWrite::RestrictSpeculation);
        // This polling monitor has no maskable interrupt consumers. CR8 masks
        // ordinary local-APIC fixed vectors before they can cause VM exits.
        crate::cpu_tables_and_registers::prepare_vmx_controls();
        let revision = basic as u32 & 0x7fffffff;
        region.0[0] = revision.into();
        let addr = region.addr();
        if basic & (1 << 48) != 0 && addr >> 32 != 0 {
            return None;
        }
        // Fresh, private aligned VMXON region initialized with this CPU's revision.
        checked_vmx!("vmxon [{p}]", p = in(reg) &addr,)?;
        let tr = tss.0.as_ptr() as u64;
        tss.0[102] = 104;
        gdt[3].store(
            103 | ((tr & 0xffffff) << 16) | (0x89 << 40) | ((tr & 0xff000000) << 32),
            Relaxed,
        );
        gdt[4].store(tr >> 32, Relaxed);
        let mut idt = DescriptorReg::default();
        // SAFETY: GDT slot 3 describes this CPU’s live TSS; SIDT writes the packed 10-byte operand.
        unsafe {
            asm!("ltr ax","sidt [{p}]",p=in(reg)&mut idt,in("ax")24u16,options(nostack));
        }
        // VM exits specify CS, SS and TR bases explicitly. Clear old firmware
        // FS/GS bases so guest context never inherits firmware-private pointers.
        write_msr(MsrWrite::ClearFs);
        write_msr(MsrWrite::ClearGs);
        Some(Self {
            revision,
            host_msrs: [MsrRead::Star, MsrRead::Lstar, MsrRead::Fmask]
                .map(|reg| entry(reg, msr(reg))),
            efer: msr(MsrRead::Efer),
            gdt: gdt.as_ptr() as u64,
            idt: idt.base,
            tr,
        })
    }
}
pub(crate) enum VmEntry {
    User((u64, u64)),
    Supervisor((u64, u64)),
}

pub(crate) struct VirtualCpu {
    pub regs: GuestRegisters,
    pub generation: u32,
    pub spin_reply: Option<usize>,
    quantum: u32,
    vmcs: PageTable,
    launched: bool,
    pub alive: bool,
}
impl VirtualCpu {
    pub(crate) const fn new() -> Self {
        Self {
            regs: GuestRegisters::new(),
            generation: 0,
            spin_reply: None,
            quantum: 0,
            vmcs: PageTable::empty(),
            launched: false,
            alive: false,
        }
    }
    // VMCLEAR writes cached guest state back and leaves the VMCS inactive.
    // The current owner must complete this operation before another loads it.
    pub(crate) fn detach(&mut self) -> Option<()> {
        let addr = self.vmcs.addr();
        // Exclusive vCPU ownership pins its VMCS until VMCLEAR completes.
        checked_vmx!("vmclear [{p}]", p = in(reg) &addr,)?;
        self.launched = false;
        Some(())
    }
    // The scheduler can inspect waits using software state alone. Keep the
    // selection operation borrowed from the same CPU as the saved registers.
    pub(crate) fn preparation(&mut self) -> (&mut u32, &mut GuestRegisters, impl Fn() -> Option<()> + '_) {
        let table = &self.vmcs;
        (&mut self.generation, &mut self.regs, move || Self::select_table(table))
    }
    pub(crate) fn select(&self) -> Option<()> { Self::select_table(&self.vmcs) }
    fn select_table(table: &PageTable) -> Option<()> {
        let addr = table.addr();
        // The queue claim excludes another CPU loading this VMCS.
        checked_vmx!("vmptrld [{p}]", p = in(reg) &addr,)

    }
    pub(crate) fn set_quantum(&mut self, ticks: u32) { self.quantum = ticks; }
    pub(crate) fn run(&mut self, hw: &VmxHardware, changed_vm: bool) -> Option<(u64, bool)> {
        self.select()?;
        // VMCLEAR is mandatory before migration and resets launched. Only a
        // VMLAUNCH needs CPU-local host fields. A blocked turn never gets here.
        if !self.launched { self.load_host_state(hw)?; }
        vmcs::reload_timer(self.quantum)?;
        // SWAPGS accesses an MSR outside the VMCS. No guest inherits another
        // domain's alternate GS base. The monitor itself never uses SWAPGS.
        write_msr(MsrWrite::ClearSwapGsBase);
        if changed_vm {
            write_msr(MsrWrite::PredictorBarrier); // IA32_PRED_CMD.IBPB
            write_msr(MsrWrite::FlushL1d); // IA32_FLUSH_CMD.L1D_FLUSH also clears MDS buffers
        }
        // SAFETY: select installed this exclusively held VMCS, load_host_state wrote its host
        // state on this CPU, and switch.S uses the offsets of this aligned Registers.
        if unsafe { run_vcpu(&mut self.regs, u32::from(self.launched)) } != 0 {
            return None;
        }
        // Verify the hardware-saved privilege before accepting work from any guest.
        let ring3 = read(GUEST_CS_SELECTOR)? & 3 == 3;
        self.launched = true;
        Some((read(EXIT_REASON)?, ring3))
    }
}

pub(crate) use vmcs::{forward_syscall, advance, linux_fs, resume_syscall, user_state, UserState};
mod vmcs {
    use super::*;
    fn write(field: u64, val: u64) -> Option<()> {
        // Field and value come from the private VMCS setup or typed runtime updates.
        checked_vmx!("vmwrite {f}, {v}", f = in(reg) field, v = in(reg) val,)

    }
    impl VirtualCpu {
        pub(super) fn load_host_state(&self, hw: &VmxHardware) -> Option<()> {
            for (field, value) in [
                (HOST_CR0, cr0()),
                (HOST_CR3, cr3()),
                (HOST_CR4, cr4()),
                (HOST_TR_BASE, hw.tr),
                (HOST_GDTR_BASE, hw.gdt),
                (HOST_IDTR_BASE, hw.idt),
                (HOST_PAT, msr(MsrRead::Pat)),
                (HOST_EFER, hw.efer),
                (EXIT_MSR_LOAD_ADDR, hw.host_msrs.as_ptr() as u64),
            ] {
                write(field, value)?;
            }
            Some(())
        }
        pub(crate) fn init(
            &mut self,
            hw: &VmxHardware,
            ept: u64,
            guest_kernel_thread_index: Option<usize>,
            entry: VmEntry,
            quantum: u32,
        ) -> Option<()> {
            let thread_index = guest_kernel_thread_index.unwrap_or(0);
            let local = guest_kernel_thread_index.is_some();
            let count = if local { GUEST_KERNEL_MSRS.len() as u64 } else { 0 };
            let supervisor = matches!(entry, VmEntry::Supervisor(_));
            let start = match entry {
                VmEntry::User(pc_sp) | VmEntry::Supervisor(pc_sp) => pc_sp,
            };
            self.quantum = quantum;
            self.alive = true;
            self.regs = GuestRegisters::new();
            self.spin_reply = None;
            self.regs.fx[0..2].copy_from_slice(&0x037fu16.to_le_bytes());
            self.regs.fx[24..28].copy_from_slice(&0x1f80u32.to_le_bytes());
            self.vmcs.0[0] = hw.revision.into();
            self.detach()?;
            self.select()?;
            write(HOST_RIP, vm_exit as *const () as u64)?;
            // External interrupts, NMIs, preemption timer. All port I/O, MSRs,
            // debug-register accesses and exceptions trap to the monitor.
            write(
                PIN_CONTROLS,
                control(MsrRead::TruePinControls, 1 | 8 | (1 << 6))?,
            )?;
            const HLT: u32 = 1 << 7;
            const RDPMC: u32 = 1 << 11;
            const RDTSC: u32 = 1 << 12;
            const CR3_EXITS: u32 = (1 << 15) | (1 << 16);
            const CR8: u32 = (1 << 19) | (1 << 20);
            const MOV_DR: u32 = 1 << 23;
            const IO: u32 = 1 << 24;
            // Intel SDM vol. 3C: secondary PLE is ignored above CPL0.
            // Service guests signal idle polls with PAUSE at CPL3.
            const PAUSE_EXITING: u32 = 1 << 30;
            const SECONDARY: u32 = 1 << 31;

            let primary = control(
                MsrRead::TruePrimaryControls,
                HLT | RDPMC | RDTSC | CR3_EXITS | CR8 | MOV_DR | IO | PAUSE_EXITING | SECONDARY,
            )?;
            // Only the monitor selects a process root. Guest CR3 accesses exit.
            write(CR3_TARGET_COUNT, 0)?;
            write(CPU_CONTROLS, primary)?;
            let secondary = control(MsrRead::SecondaryControls, (1 << 1) | (1 << 6))?;
            const ENABLE_VPID: u64 = 1 << 5;
            // The Linux VM changes guest PTEs between entries and relies on the
            // architectural VM-entry invalidation provided when VPID is off.
            if secondary & ENABLE_VPID != 0 {
                return None;
            }
            write(SECONDARY_CONTROLS, secondary)?; // EPT and WBINVD exiting
            write(
                EXIT_CONTROLS,
                control(
                    MsrRead::TrueExitControls,
                    (1 << 9) | (1 << 12) | (1 << 15) | (1 << 19) | (1 << 20) | (1 << 21),
                )?,
            )?;
            write(
                ENTRY_CONTROLS,
                control(
                    MsrRead::TrueEntryControls,
                    (1 << 2) | (1 << 9) | (1 << 13) | (1 << 14) | (1 << 15),
                )?,
            )?;
            for (field, val) in [
                (EXCEPTION_BITMAP, u32::MAX as u64),
                (EPT_POINTER, ept),
                (GUEST_VMCS_LINK, u64::MAX),
                (GUEST_DEBUGCTL, 0),
                (GUEST_PERF_GLOBAL_CTRL, 0),
                (GUEST_PAT, 0x0007_0406_0007_0406), // architectural reset PAT
                (HOST_PERF_GLOBAL_CTRL, 0), // monitor uses no performance counters
                (GUEST_EFER, (hw.efer & !1) | u64::from(local)),
                (ENTRY_MSR_LOAD_ADDR, GUEST_KERNEL_MSRS.as_ptr() as u64),
                (ENTRY_MSR_LOAD_COUNT, count),
                (EXIT_MSR_LOAD_COUNT, count),
                (CR0_MASK, u64::MAX),
                (CR4_MASK, u64::MAX),
                (HOST_FS_BASE, 0),
                (HOST_GS_BASE, 0),
                (HOST_ES, 16),
                (HOST_CS, 8),
                (HOST_SS, 16),
                (HOST_DS, 16),
                (HOST_FS, 0),
                (HOST_GS, 0),
                (HOST_TR, 24),
            ] {
                write(field, val)?;
            }
            let guest_cr0 = fixed(0x80010033, MsrRead::Cr0Fixed0, MsrRead::Cr0Fixed1);
            const SMEP_SMAP: u64 = (1 << 20) | (1 << 21);
            if local && core::arch::x86_64::__cpuid_count(7, 0).ebx & 0x100080 != 0x100080 {
                return None;
            }
            let guest_cr4 = fixed(
                (1 << 5) | (1 << 9) | (1 << 10) | if local { SMEP_SMAP } else { 0 },
                MsrRead::Cr4Fixed0,
                MsrRead::Cr4Fixed1,
            );
            for (f, v) in [
                (GUEST_CR0, guest_cr0),
                (GUEST_CR3, super::super::guest_memory::BOOT_ROOT as u64),
                (GUEST_CR4, guest_cr4),
                (CR0_SHADOW, guest_cr0),
                (CR4_SHADOW, guest_cr4 & !(1 << 13)),
                (GUEST_DR7, 0x400),
                (GUEST_RSP, start.1),
                (GUEST_RIP, start.0),
                (GUEST_RFLAGS, 2),
                (GUEST_GDTR_BASE, GDT as u64),
                (GUEST_GDTR_LIMIT, (tss_selector(thread_index) + 15) as u64),
                (GUEST_IDTR_BASE, 0),
                (GUEST_IDTR_LIMIT, 0),
                (ENTRY_INTERRUPTION_INFO, 0),
                (GUEST_INTERRUPTIBILITY, 0),
                (GUEST_ACTIVITY, 0),
                (GUEST_SYSENTER_CS, 0),
                (PREEMPTION_TIMER, u64::from(quantum)),
            ] {
                write(f, v)?;
            }
            load_segments(supervisor, Some(thread_index))
        }
    }

    // A reused thread keeps its own TSS and LDT. Reset all other segment
    // caches before installing a user context, including CS and SS privilege.
    fn load_segments(supervisor: bool, tss_index: Option<usize>) -> Option<()> {
        for idx in 0..if tss_index.is_some() { 8 } else { 6 } {
            let (sel, attr, base, limit) = match idx {
                1 if supervisor => (8, 0xa09b, 0, 0xffffffff),
                1 => (35, 0xa0fb, 0, 0xffffffff),
                6 => (0, 1 << 16, 0, 0),
                7 => (tss_selector(tss_index?) as u64, 0x8b, tss_address(tss_index?) as u64, 103),
                _ if supervisor => (16, 0xc093, 0, 0xffffffff),
                _ => (27, 0xc0f3, 0, 0xffffffff),
            };
            write(GUEST_ES_SELECTOR + 2 * idx, sel)?;
            write(GUEST_ES_LIMIT + 2 * idx, limit)?;
            write(GUEST_ES_ACCESS + 2 * idx, attr)?;
            write(GUEST_ES_BASE + 2 * idx, base)?;
        }
        Some(())
    }
    // The forward stub has touched neither RSP nor the syscall arguments.
    // Restore the same user state as a trapped SYSCALL before dispatch.
    pub(crate) fn forward_syscall(next: u64, flags: u64) -> Option<()> {
        let mut state = user_state()?;
        state.rip = next.checked_sub(2)?;
        state.flags = (flags & 0x24_0fd5) | 2;
        state.interruptibility = 0;
        state.restore()
    }
    pub(super) fn reload_timer(quantum: u32) -> Option<()> {
        write(PREEMPTION_TIMER, u64::from(quantum))
    }
    #[derive(Clone, Copy)]
    pub(crate) struct UserState {
        cr3: u64,
        rip: u64,
        pub rsp: u64,
        flags: u64,
        pub fs: u64,
        gs: u64,
        interruptibility: u64,
    }
    impl UserState {
        pub(crate) const fn new() -> Self {
            Self {
                cr3: 0,
                rip: 0,
                rsp: 0,
                flags: 0,
                fs: 0,
                gs: 0,
                interruptibility: 0,
            }
        }
        // Never redirect a thread inside the guest kernel or with an event pending.
        pub(crate) fn can_deliver_signal() -> Option<bool> {
            const VALID: u64 = 1 << 31;
            Some(read(GUEST_CS_SELECTOR)? & 3 == 3 && read(ENTRY_INTERRUPTION_INFO)? & VALID == 0)
        }
        pub(crate) fn enter_signal(mut self, handler: u64, stack: u64) -> Option<()> {
            if !Self::can_deliver_signal()? { return None; }
            self.rip = handler;
            self.rsp = stack;
            self.flags &= !((1 << 8) | (1 << 10) | (1 << 16));
            self.restore()
        }
        pub(crate) fn restore(&self) -> Option<()> {
            // A killed worker can leave its VMCS inside the syscall guest kernel or
            // queued to enter it. Neither state belongs to the new user RIP.
            load_segments(false, None)?;
            write(ENTRY_INTERRUPTION_INFO, 0)?;
            for (field, value) in [
                (GUEST_CR3, self.cr3),
                (GUEST_RIP, self.rip),
                (GUEST_RSP, self.rsp),
                (GUEST_RFLAGS, self.flags),
                (GUEST_ES_BASE + 8, self.fs),
                (GUEST_ES_BASE + 10, self.gs),
                (GUEST_INTERRUPTIBILITY, self.interruptibility),
            ] {
                write(field, value)?;
            }
            Some(())
        }
    }
    pub(crate) fn user_state() -> Option<UserState> {
        Some(UserState {
            cr3: read(GUEST_CR3)?,
            rip: read(GUEST_RIP)?,
            rsp: read(GUEST_RSP)?,
            flags: read(GUEST_RFLAGS)?,
            fs: read(GUEST_ES_BASE + 8)?,
            gs: read(GUEST_ES_BASE + 10)?,
            interruptibility: read(GUEST_INTERRUPTIBILITY)?,
        })
    }
    pub(crate) fn linux_fs(base: u64) -> Option<()> {
        write(GUEST_ES_BASE + 2 * 4, base)
    }
    pub(crate) fn resume_syscall(next: u64) -> Option<()> {
        write(GUEST_RIP, next)
    }
    pub(crate) fn advance() -> Option<()> {
        write(
            GUEST_RIP,
            read(GUEST_RIP)?.checked_add(read(EXIT_INSTRUCTION_LENGTH)?)?,
        )
    }
}
