// SPDX-License-Identifier: GPL-2.0-only
//! Stateless VM-exit handlers. The scheduler checks authority and supplies per-VM state.
#![forbid(unsafe_code)]

use super::{
    cpu_tables_and_registers,
    exit_interruption_info::{self, ExitInterrupt, EXCEPTION_OR_NMI, EXTERNAL},
    forwarded_linux_syscalls, start_application_processors, tsc_ticks, virtual_tsc, vmcs_fields,
    vmx,
};
use core::sync::atomic::AtomicU64;

pub(super) const CPUID_EXIT: u64 = 10;
pub(super) const RDTSC_EXIT: u64 = 16;
pub(super) const PAUSE_EXIT: u64 = 40;
pub(super) const TIMER_EXIT: u64 = 52;

/// None means a VMCS read failed. A false result leaves the exit to the
/// caller's fault policy, which differs for the manager and application VMs.
pub(super) fn interrupt(reason: u64) -> Option<bool> {
    if !matches!(reason, EXCEPTION_OR_NMI | EXTERNAL) {
        return Some(false);
    }
    let info = vmx::read(vmcs_fields::EXIT_INTERRUPTION_INFO)?;
    Some(match exit_interruption_info::decode(reason, info) {
        Some(ExitInterrupt::Nmi) => true,
        Some(ExitInterrupt::External(vector)) => {
            start_application_processors::finish_interrupt(vector).is_some()
        }
        _ => false,
    })
}

pub(super) fn rdtsc(regs: &mut vmx::GuestRegisters, last: &AtomicU64) -> Option<()> {
    let (seconds, nanos) = tsc_ticks::clock(1)?;
    let coarse_ns = seconds.saturating_mul(1_000_000_000).saturating_add(nanos);
    let ticks = virtual_tsc::sample(last, coarse_ns);
    regs.gpr[0] = ticks & u64::from(u32::MAX);
    regs.gpr[3] = ticks >> 32;
    vmx::advance()
}

pub(super) fn random_word(regs: &mut vmx::GuestRegisters) -> Option<()> {
    let sample = cpu_tables_and_registers::random_word();
    let bits = sample.unwrap_or(0);
    regs.gpr[..4].copy_from_slice(&[
        u64::from(sample.is_some()),
        bits & u64::from(u32::MAX),
        bits >> 32,
        0,
    ]);
    vmx::advance()
}

pub(super) fn linux_cpuid(regs: &mut vmx::GuestRegisters) -> Option<()> {
    let leaf = regs.gpr[0] as u32;
    let host_ecx = match leaf {
        1 | 0x8000_0001 => core::arch::x86_64::__cpuid(leaf).ecx,
        _ => 0,
    };
    let [eax, ebx, ecx, edx] = forwarded_linux_syscalls::cpuid(leaf, host_ecx);
    regs.gpr[..4].copy_from_slice(&[eax, ebx, ecx, edx].map(u64::from));
    vmx::advance()
}
