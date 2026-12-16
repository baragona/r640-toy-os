// SPDX-License-Identifier: GPL-2.0-only
#[link_section = ".entry"]
#[no_mangle]
extern "C" fn guest_start() -> ! { run() }

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    die(false)
}

fn die(test_halt: bool) -> ! {
    #[cfg(all(role = "app", app_fault_test))]
    if test_halt {
        // SAFETY: CPL3 HLT triggers the test exit. UD2 prevents a fallthrough.
        unsafe { core::arch::asm!("hlt", "ud2", options(noreturn, nostack)) }
    }
    let _ = test_halt;
    // SAFETY: UD2 touches no memory. A guest panic raises #UD; the exception exit retires only this vCPU.
    unsafe { core::arch::asm!("ud2", options(noreturn, nostack)) }
}
