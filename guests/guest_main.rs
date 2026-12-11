#![no_std]
// SPDX-License-Identifier: GPL-2.0-only
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(role = "app")]
mod udp_ping;
#[cfg(role = "kernel")]
mod descriptors;
#[cfg(role = "kernel")]
mod files;
#[cfg(role = "kernel")]
mod events;
#[cfg(role = "kernel")]
mod sockets;
#[cfg(role = "kernel")]
mod shell_io;
#[cfg(role = "kernel")]
mod tcp;
#[cfg(role = "web")]
mod http_service;

#[cfg(role = "driver")]
mod dma;
#[cfg(role = "kernel")]
mod kernel_service;
mod link;
#[cfg(role = "manager")]
mod resource_manager;
#[cfg(role = "kernel")]
mod net;
#[cfg(role = "kernel")]
mod route;
#[cfg(role = "driver")]
mod i350_driver;

#[link_section = ".entry"]
#[no_mangle]
extern "C" fn guest_start() -> ! {
    #[cfg(role = "manager")]
    { resource_manager::run() }
    #[cfg(role = "web")]
    {
        http_service::run()
    }
    #[cfg(role = "kernel")]
    {
        kernel_service::run()
    }
    #[cfg(role = "driver")]
    {
        i350_driver::run()
    }
    #[cfg(role = "app")]
    {
        udp_ping::run()
    }
}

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
