// SPDX-License-Identifier: GPL-2.0-only
//! Resolve launch grants to VM identities and their boot images before scheduling.
use crate::guest_memory_layout::{self, BASE_VMS, DomainKind, LaunchGrants, LAUNCH};

pub(super) const ORIGINAL_VMS: usize = BASE_VMS.len();
pub(super) const UPSTREAM_PROCESS: usize = ORIGINAL_VMS + guest_memory_layout::FORK_VM_COUNT;
pub(super) const COMPANION_PROCESS: usize = UPSTREAM_PROCESS + 2;
pub(super) const EXTRA_VMS: usize = 2 * guest_memory_layout::ADDITIONAL_PROCESSES;
pub(super) const VM_COUNT: usize = UPSTREAM_PROCESS + EXTRA_VMS;
pub(super) const DOMAIN_KINDS: [DomainKind; VM_COUNT] = {
    let mut domain_kinds = [DomainKind::Process(LaunchGrants::APPLICATION); VM_COUNT];
    let mut i = 0;
    while i < VM_COUNT {
        domain_kinds[i] = match i {
            _ if i >= UPSTREAM_PROCESS && (i - UPSTREAM_PROCESS) % 2 == 0 => DomainKind::Process(LaunchGrants::from_image(
                guest_memory_layout::ImageBudget::from_layout(process_index(i), &guest_memory_layout::PROCESS_LAYOUTS).unwrap(),
            )),
            _ if i >= UPSTREAM_PROCESS => DomainKind::Service,
            _ if i < ORIGINAL_VMS => BASE_VMS[i].domain_kind(),
            _ => DomainKind::Process(LaunchGrants::for_fork_vm(i - ORIGINAL_VMS)),
        };
        i += 1;
    }
    domain_kinds
};
pub(super) const IMAGES: [&[u8]; 5] = [
    if LAUNCH.auxiliary.has_storage_pair() {
        include_bytes!(env!("LINUX_HTTPD"))
    } else {
        include_bytes!(concat!(env!("GUEST_DIR"), "/app.elf"))
    },
    include_bytes!(concat!(env!("GUEST_DIR"), "/service.elf")),
    include_bytes!(concat!(env!("GUEST_DIR"), "/driver.elf")),
    if LAUNCH.auxiliary.has_stream_writer() {
        include_bytes!(env!("SHELL_ELF"))
    } else if LAUNCH.auxiliary.has_storage_pair() || LAUNCH.auxiliary.has_fork_group() {
        include_bytes!(env!("LINUX_HTTPD"))
    } else {
        include_bytes!(concat!(env!("GUEST_DIR"), "/auxiliary.elf"))
    },
    include_bytes!(env!("LINUX_HTTPD")),
];
pub(super) const fn process_index(vm: usize) -> usize {
    (vm - UPSTREAM_PROCESS) / 2
}
