#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// VMCS field encodings used by the monitor.
// Intel SDM VMCS component encodings. The segment fields begin with ES and
// advance by two in ES, CS, SS, DS, FS, GS, LDTR, TR order.
pub const PIN_CONTROLS: u64 = 0x4000;
pub const CPU_CONTROLS: u64 = 0x4002;
pub const CR3_TARGET_COUNT: u64 = 0x400a;
pub const SECONDARY_CONTROLS: u64 = 0x401e;
pub const EXIT_CONTROLS: u64 = 0x400c;
pub const ENTRY_CONTROLS: u64 = 0x4012;
pub const ENTRY_INTERRUPTION_INFO: u64 = 0x4016;
pub const EXCEPTION_BITMAP: u64 = 0x4004;
pub const EPT_POINTER: u64 = 0x201a;
pub const GUEST_VMCS_LINK: u64 = 0x2800;
pub const GUEST_EFER: u64 = 0x2806;
pub const HOST_EFER: u64 = 0x2c02;
pub const CR0_MASK: u64 = 0x6000;
pub const CR4_MASK: u64 = 0x6002;
pub const CR0_SHADOW: u64 = 0x6004;
pub const CR4_SHADOW: u64 = 0x6006;
pub const HOST_CR0: u64 = 0x6c00;
pub const HOST_CR3: u64 = 0x6c02;
pub const HOST_CR4: u64 = 0x6c04;
pub const HOST_FS_BASE: u64 = 0x6c06;
pub const HOST_GS_BASE: u64 = 0x6c08;
pub const HOST_TR_BASE: u64 = 0x6c0a;
pub const HOST_GDTR_BASE: u64 = 0x6c0c;
pub const HOST_IDTR_BASE: u64 = 0x6c0e;
pub const HOST_ES: u64 = 0x0c00;
pub const HOST_CS: u64 = 0x0c02;
pub const HOST_SS: u64 = 0x0c04;
pub const HOST_DS: u64 = 0x0c06;
pub const HOST_FS: u64 = 0x0c08;
pub const HOST_GS: u64 = 0x0c0a;
pub const HOST_TR: u64 = 0x0c0c;
pub const GUEST_CR0: u64 = 0x6800;
pub const GUEST_CR3: u64 = 0x6802;
pub const GUEST_CR4: u64 = 0x6804;
pub const GUEST_DR7: u64 = 0x681a;
pub const GUEST_RSP: u64 = 0x681c;
pub const GUEST_RIP: u64 = 0x681e;
pub const GUEST_RFLAGS: u64 = 0x6820;
pub const GUEST_GDTR_BASE: u64 = 0x6816;
pub const GUEST_IDTR_BASE: u64 = 0x6818;
pub const GUEST_GDTR_LIMIT: u64 = 0x4810;
pub const GUEST_IDTR_LIMIT: u64 = 0x4812;
pub const GUEST_INTERRUPTIBILITY: u64 = 0x4824;
pub const GUEST_ACTIVITY: u64 = 0x4826;
pub const GUEST_SYSENTER_CS: u64 = 0x482a;
pub const PREEMPTION_TIMER: u64 = 0x482e;
pub const GUEST_ES_SELECTOR: u64 = 0x800;
pub const GUEST_ES_LIMIT: u64 = 0x4800;
pub const GUEST_ES_ACCESS: u64 = 0x4814;
pub const GUEST_ES_BASE: u64 = 0x6806;
pub const EXIT_REASON: u64 = 0x4402;
pub const HOST_RIP: u64 = 0x6c16;
pub const GUEST_CS_SELECTOR: u64 = 0x802;

pub const EXIT_QUALIFICATION: u64 = 0x6400;
pub const GUEST_PHYSICAL_ADDRESS: u64 = 0x2400;

pub const GUEST_DEBUGCTL: u64 = 0x2802;
pub const GUEST_PAT: u64 = 0x2804;
pub const GUEST_PERF_GLOBAL_CTRL: u64 = 0x2808;
pub const HOST_PAT: u64 = 0x2c00;
pub const HOST_PERF_GLOBAL_CTRL: u64 = 0x2c04;
pub const EXIT_INTERRUPTION_INFO: u64 = 0x4404;
pub const EXIT_INTERRUPTION_ERROR: u64 = 0x4406;
pub const EXIT_INSTRUCTION_LENGTH: u64 = 0x440c;
pub const EXIT_MSR_LOAD_ADDR: u64 = 0x2008;
pub const ENTRY_MSR_LOAD_ADDR: u64 = 0x200a;
pub const EXIT_MSR_LOAD_COUNT: u64 = 0x4010;
pub const ENTRY_MSR_LOAD_COUNT: u64 = 0x4014;
