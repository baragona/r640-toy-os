// SPDX-License-Identifier: GPL-2.0-only
// Linux signal delivery for worker threads: sigaction dispositions, alternate stacks, siginfo and signal frame setup and return.
#![forbid(unsafe_code)]
use super::*;

// x86-64 stack_t: sp, flags plus padding, size. The guest owns the storage.
#[derive(Clone, Copy)]
pub(super) struct SignalStack([u8; 24]);
impl SignalStack {
    pub(super) const DISABLED: Self = {
        let mut bytes = [0; 24];
        bytes[8] = 2; // SS_DISABLE
        Self(bytes)
    };

    // A disabled altstack falls back to the interrupted stack. Never
    // restart at the top if execution is already on the alternate stack.
    pub(super) fn frame(&self, rsp: u64, alternate: bool, bytes: u64) -> Option<u64> {
        let mut floor = 0;
        let mut top = rsp.checked_sub(128);
        if alternate && self.0[8] == 0 {
            let base = u64::from_le_bytes(self.0[..8].try_into().ok()?);
            let size = u64::from_le_bytes(self.0[16..].try_into().ok()?);
            let end = base.checked_add(size)?;
            floor = base;
            if !(base..=end).contains(&rsp) { top = Some(end); }
        }
        (top? & !15).checked_sub(bytes).filter(|&sp| sp >= floor)
    }

    pub(super) fn configure(&mut self, ram: &GuestRam, input: usize, output: usize) -> u64 {
        let mut next = *self;
        if input != 0 {
            if !ram.user_range(input, 24, false) || !ram.read(input, &mut next.0) { return EFAULT; }
            let flags = u32::from_le_bytes(next.0[8..12].try_into().unwrap());
            if flags == 2 { next = Self::DISABLED; }
            else if flags != 0 { return EINVAL; }
            else if u64::from_le_bytes(next.0[16..24].try_into().unwrap()) < 2048 {
                return (-12i64) as u64;
            }
            next.0[12..16].fill(0);
        }
        if output != 0 && (!ram.user_range(output, 24, true) || !ram.write(output, &self.0)) { return EFAULT; }
        *self = next;
        0
    }
}
#[derive(Clone, Copy)]
pub(super) enum SignalInfo {
    User(u32),
    Thread(u32),
    ChildExit { pid: i32, status: i32 },
}
impl SignalInfo {
    pub(super) fn record(self, number: u64) -> [u8; SIGINFO_BYTES] {
        match self {
            Self::User(pid) => sender_info(number, SI_USER, pid),
            Self::Thread(pid) => sender_info(number, SI_TKILL, pid),
            Self::ChildExit { pid, status } => {
                let signal = status & 127;
                // CLD_EXITED carries an exit code, CLD_KILLED a signal number.
                let (code, value) = if signal == 0 { (1, status >> 8) } else { (2, signal) };
                let mut info = sender_info(SIGCHLD, code, pid as u32);
                info[24..28].copy_from_slice(&value.to_le_bytes());
                info
            }
        }
    }
}
pub(super) struct SignalDelivery {
    pub(super) alternate: bool,
    pub(super) info: Option<SignalInfo>,
    pub(super) number: u64,
    pub(super) handler: u64,
    pub(super) restorer: u64,
    pub(super) mask: u64,
}
// Keep the disposition layout shared with the guest kernel. Snapshot the record
// under the thread-group lock before checking either instruction pointer.
pub(super) struct SignalDisposition {
    pub(super) signal: SignalDelivery,
    flags: u64,
}
impl SignalDisposition {
    pub(super) fn read(ram: &GuestRam, number: u64) -> Option<Self> {
        let base = super::super::guest_memory::SIGNAL_ACTIONS + super::super::guest_kernel_local_syscalls::action_offset(number, false)?;
        let mut record = super::super::guest_kernel_local_syscalls::SignalAction::default();
        ram.read(base, &mut record).then_some(())?;
        let [handler, flags, restorer, mask] = record.as_chunks::<8>().0 else { return None };
        let signal = SignalDelivery { alternate: false, info: None, number, handler: u64::from_le_bytes(*handler),
            restorer: u64::from_le_bytes(*restorer), mask: u64::from_le_bytes(*mask) };
        Some(Self { signal, flags: u64::from_le_bytes(*flags) })
    }

    pub(super) fn delivery(mut self, ram: &GuestRam, allow_restart: bool, info: Option<SignalInfo>) -> Option<SignalDelivery> {
        const SIGINFO: u64 = 4;
        if self.flags & SIGINFO != 0 {
            self.signal.info = Some(info?);
            self.flags &= !SIGINFO;
        }
        const ONSTACK: u64 = 0x08000000;
        self.signal.alternate = self.flags & ONSTACK != 0;
        self.flags &= !ONSTACK;
        const RESTORER: u64 = 0x04000000;
        const RESTART: u64 = 0x10000000;
        let flags = if allow_restart { self.flags & !RESTART } else { self.flags };
        (flags == RESTORER && ram.executable_address(self.signal.handler)
            && ram.executable_address(self.signal.restorer)).then_some(self.signal)
    }
}
