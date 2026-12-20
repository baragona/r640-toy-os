// SPDX-License-Identifier: GPL-2.0-only
// SAFETY: The linker places the unique guest_start symbol at the guest entry address.
#[allow(unsafe_code)]
#[link_section = ".entry"]
#[no_mangle]
extern "C" fn guest_start() -> ! { run() }

// SAFETY: The panic path deliberately terminates this guest with UD2.
#[allow(unsafe_code)]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: UD2 touches no memory. A guest panic raises #UD; the exception exit retires only this vCPU.
    unsafe { core::arch::asm!("ud2", options(noreturn, nostack)) }
}
