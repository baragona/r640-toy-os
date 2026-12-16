#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-2.0-only
// Demo UDP ping guest: a CPL3 app that replies "pong" to "ping" requests relayed by the network and file service.
// Diagnostic builds also exercise resource manager page mapping and EPT fault checks.
use crate::shared_memory_mappings::{
    guest_memory_layout::{PREFIX_BYTES, PREFIX_START, REQUEST_BYTES, RESPONSE_BYTES, TOKEN_BYTES},
    Link,
};

// The monitor starts this entire guest at CPL3. Its only endpoint is the
// network and file service, and its protocol exposes only length and prefix.
#[cfg(linux_diagnostic)]
#[path = "../monitor/resource_manager_calls.rs"]
#[allow(dead_code)]
mod resource_manager_calls;
#[cfg(linux_diagnostic)]
use crate::shared_memory_mappings::PROBE;

pub fn run() -> ! {
    #[cfg(linux_diagnostic)]
    {
        use core::arch::x86_64::__cpuid_count;
        use core::sync::atomic::Ordering::Relaxed;
        assert_eq!(core::ptr::addr_of!(PROBE) as usize, resource_manager_calls::PAGE_WINDOW);
        let map = |op| assert_eq!(__cpuid_count(op + 1, 0).eax, 0);
        map(resource_manager_calls::MAP_WRITE);
        PROBE.store(0xb017, Relaxed);
        map(resource_manager_calls::MAP_READ);
        assert_eq!(PROBE.load(Relaxed), 0xb017);
        map(resource_manager_calls::UNMAP);
        map(resource_manager_calls::MAP_READ);
        assert_eq!(PROBE.load(Relaxed), 0xb017);
        map(resource_manager_calls::UNMAP);
    }

    let mut kernel = Link::first();
    let mut reply = [0; RESPONSE_BYTES];
    loop {
        if let Some(message) = kernel.receive() {
            let Ok(message) = <&[u8; REQUEST_BYTES]>::try_from(message) else {
                continue;
            };
            #[cfg(app_fault_test)]
            if &message[PREFIX_START..] == b"ept!" {
                crate::shared_memory_mappings::check_readonly_page();
            }
            #[cfg(app_fault_test)]
            if &message[PREFIX_START..] == b"test" {
                crate::shared_memory_mappings::exercise_app_fault();
            }
            if &message[PREFIX_START..] != b"ping" {
                continue;
            }
            reply[..TOKEN_BYTES].copy_from_slice(&message[..TOKEN_BYTES]);
            let length = u16::from_le_bytes([message[TOKEN_BYTES], message[TOKEN_BYTES + 1]]);
            reply[TOKEN_BYTES..].copy_from_slice(if usize::from(length) == PREFIX_BYTES {
                b"pong"
            } else {
                b"bare"
            });
            kernel.send(&reply);
        } else {
            crate::shared_memory_mappings::park_until_request();
        }
    }
}
