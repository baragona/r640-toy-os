// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: Only the monitor accesses the firmware-configured COM1 ports.
#![allow(unsafe_code)]
// StreamProgress records for a diagnostic boot with a firmware-initialized COM1.
use crate::guest_memory_layout::LAUNCH;
use core::arch::asm;

pub(crate) fn record(event: &[u8], vm: usize, value: u32) {
    if !LAUNCH.monitor_serial { return; }
    // COM1 is shared across CPUs. Only hold the port for one bounded
    // record. Drop the diagnostic if the writer stops making progress.
    static PORT: super::monitor_lock::MonitorLock<()> = super::monitor_lock::MonitorLock::new(());
    for _ in 0..65_536 {
        if PORT.with(|_| write_record(event, vm, value)).is_some() { return; }
        core::hint::spin_loop();
    }
}

fn write_record(event: &[u8], vm: usize, value: u32) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digits = (0..8).rev().map(|shift| HEX[((value >> (4 * shift)) & 15) as usize]);
    let width = (usize::BITS - vm.leading_zeros()).div_ceil(4).max(1);
    let id = (0..width).rev().map(|shift| HEX[(vm >> (4 * shift)) & 15]);
    for byte in b"toy ".iter().chain(event).copied().chain([b' ']).chain(id).chain([b' ']).chain(digits).chain(*b"\r\n") {
        let mut ready = false;
        for _ in 0..4096 {
            let status: u8;
            // SAFETY: the monitor reads the line status of the selected legacy UART at CPL0.
            unsafe { asm!("in al,dx", in("dx") 0x3fdu16, out("al") status, options(nostack, nomem)) };
            if status == 0xff { return; }
            if status & 0x20 != 0 { ready = true; break; }
            core::hint::spin_loop();
        }
        if !ready { return; }
        // SAFETY: firmware configured COM1 for serial redirection. CPL0 writes one transmit byte.
        unsafe { asm!("out dx,al", in("dx") 0x3f8u16, in("al") byte, options(nostack, nomem)) };
    }
}
