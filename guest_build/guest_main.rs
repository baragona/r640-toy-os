#![no_std]
// SPDX-License-Identifier: GPL-2.0-only
// Guest entry point: a no_std crate root that pulls in one role's modules via #[path] (selected by --cfg role)
// and jumps to that role's run(). A panic raises #UD so the monitor retires the vCPU.
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

#[cfg(role = "app")]
#[path = "../demo_guests/udp_ping.rs"]
mod udp_ping;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/open_descriptions.rs"]
mod open_descriptions;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/open_files.rs"]
mod open_files;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/event_loop_descriptors.rs"]
mod event_loop_descriptors;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/sockets.rs"]
mod sockets;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/ssh_shell_channel.rs"]
mod ssh_shell_channel;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/tcp.rs"]
mod tcp;
#[cfg(role = "web")]
#[path = "../demo_guests/http_service.rs"]
mod http_service;

#[cfg(role = "driver")]
#[path = "../drivers/i350_nic/dma_descriptors.rs"]
mod dma_descriptors;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/network_and_file_service.rs"]
mod network_and_file_service;
#[path = "../ipc/shared_memory_mappings.rs"]
mod shared_memory_mappings;
#[cfg(role = "manager")]
#[path = "../resource_manager/resource_manager.rs"]
mod resource_manager;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/ethernet_ipv4_udp.rs"]
mod ethernet_ipv4_udp;
#[cfg(role = "kernel")]
#[path = "../services/network_and_file_service/ipv4_route_config.rs"]
mod ipv4_route_config;
#[cfg(role = "driver")]
#[path = "../drivers/i350_nic/driver.rs"]
mod driver;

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
        network_and_file_service::run()
    }
    #[cfg(role = "driver")]
    {
        driver::run()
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
