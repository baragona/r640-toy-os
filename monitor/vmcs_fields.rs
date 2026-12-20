#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// VMCS field encodings used by the monitor.
// Intel SDM VMCS component encodings. The segment fields begin with ES and
// advance by two in ES, CS, SS, DS, FS, GS, LDTR, TR order.
pub(crate) const PIN_CONTROLS: u64 = 0x4000;
pub(crate) const CPU_CONTROLS: u64 = 0x4002;
pub(crate) const CR3_TARGET_COUNT: u64 = 0x400a;
pub(crate) const SECONDARY_CONTROLS: u64 = 0x401e;
pub(crate) const EXIT_CONTROLS: u64 = 0x400c;
pub(crate) const ENTRY_CONTROLS: u64 = 0x4012;
pub(crate) const ENTRY_INTERRUPTION_INFO: u64 = 0x4016;
pub(crate) const EXCEPTION_BITMAP: u64 = 0x4004;
pub(crate) const EPT_POINTER: u64 = 0x201a;
pub(crate) const GUEST_VMCS_LINK: u64 = 0x2800;
pub(crate) const GUEST_EFER: u64 = 0x2806;
pub(crate) const HOST_EFER: u64 = 0x2c02;
pub(crate) const CR0_MASK: u64 = 0x6000;
pub(crate) const CR4_MASK: u64 = 0x6002;
pub(crate) const CR0_SHADOW: u64 = 0x6004;
pub(crate) const CR4_SHADOW: u64 = 0x6006;
pub(crate) const HOST_CR0: u64 = 0x6c00;
pub(crate) const HOST_CR3: u64 = 0x6c02;
pub(crate) const HOST_CR4: u64 = 0x6c04;
pub(crate) const HOST_FS_BASE: u64 = 0x6c06;
pub(crate) const HOST_GS_BASE: u64 = 0x6c08;
pub(crate) const HOST_TR_BASE: u64 = 0x6c0a;
pub(crate) const HOST_GDTR_BASE: u64 = 0x6c0c;
pub(crate) const HOST_IDTR_BASE: u64 = 0x6c0e;
pub(crate) const HOST_ES: u64 = 0x0c00;
pub(crate) const HOST_CS: u64 = 0x0c02;
pub(crate) const HOST_SS: u64 = 0x0c04;
pub(crate) const HOST_DS: u64 = 0x0c06;
pub(crate) const HOST_FS: u64 = 0x0c08;
pub(crate) const HOST_GS: u64 = 0x0c0a;
pub(crate) const HOST_TR: u64 = 0x0c0c;
pub(crate) const GUEST_CR0: u64 = 0x6800;
pub(crate) const GUEST_CR3: u64 = 0x6802;
pub(crate) const GUEST_CR4: u64 = 0x6804;
pub(crate) const GUEST_DR7: u64 = 0x681a;
pub(crate) const GUEST_RSP: u64 = 0x681c;
pub(crate) const GUEST_RIP: u64 = 0x681e;
pub(crate) const GUEST_RFLAGS: u64 = 0x6820;
pub(crate) const GUEST_GDTR_BASE: u64 = 0x6816;
pub(crate) const GUEST_IDTR_BASE: u64 = 0x6818;
pub(crate) const GUEST_GDTR_LIMIT: u64 = 0x4810;
pub(crate) const GUEST_IDTR_LIMIT: u64 = 0x4812;
pub(crate) const GUEST_INTERRUPTIBILITY: u64 = 0x4824;
pub(crate) const GUEST_ACTIVITY: u64 = 0x4826;
pub(crate) const GUEST_SYSENTER_CS: u64 = 0x482a;
pub(crate) const PREEMPTION_TIMER: u64 = 0x482e;
pub(crate) const GUEST_ES_SELECTOR: u64 = 0x800;
pub(crate) const GUEST_ES_LIMIT: u64 = 0x4800;
pub(crate) const GUEST_ES_ACCESS: u64 = 0x4814;
pub(crate) const GUEST_ES_BASE: u64 = 0x6806;
pub(crate) const EXIT_REASON: u64 = 0x4402;
pub(crate) const HOST_RIP: u64 = 0x6c16;
pub(crate) const GUEST_CS_SELECTOR: u64 = 0x802;

pub(crate) const EXIT_QUALIFICATION: u64 = 0x6400;
pub(crate) const GUEST_PHYSICAL_ADDRESS: u64 = 0x2400;

pub(crate) const GUEST_DEBUGCTL: u64 = 0x2802;
pub(crate) const GUEST_PAT: u64 = 0x2804;
pub(crate) const GUEST_PERF_GLOBAL_CTRL: u64 = 0x2808;
pub(crate) const HOST_PAT: u64 = 0x2c00;
pub(crate) const HOST_PERF_GLOBAL_CTRL: u64 = 0x2c04;
pub(crate) const EXIT_INTERRUPTION_INFO: u64 = 0x4404;
pub(crate) const EXIT_INTERRUPTION_ERROR: u64 = 0x4406;
pub(crate) const EXIT_INSTRUCTION_LENGTH: u64 = 0x440c;
pub(crate) const EXIT_MSR_LOAD_ADDR: u64 = 0x2008;
pub(crate) const ENTRY_MSR_LOAD_ADDR: u64 = 0x200a;
pub(crate) const EXIT_MSR_LOAD_COUNT: u64 = 0x4010;
pub(crate) const ENTRY_MSR_LOAD_COUNT: u64 = 0x4014;
