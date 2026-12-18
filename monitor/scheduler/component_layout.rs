// SPDX-License-Identifier: GPL-2.0-only
//! Resolve launch grants to VM identities and their boot images before scheduling.
use crate::guest_memory_layout::{self, launch_config::AuxiliaryGrant, ComponentKind, ProcessGrants, LAUNCH};

const BASE_COMPONENTS: [ComponentKind; 5] = [
    if guest_memory_layout::EXEC_CHILD {
        ComponentKind::Process(ProcessGrants::EXEC_GROUP)
    } else if LAUNCH.auxiliary.has_storage_pair() {
        ComponentKind::Process(ProcessGrants::RESERVED_EXEC)
    } else {
        ComponentKind::Process(ProcessGrants::RESPONSE)
    },
    ComponentKind::Service,
    if guest_memory_layout::PRIVATE_ETHERNET {
        ComponentKind::Process(ProcessGrants::SHARED_POOL)
    } else {
        ComponentKind::NicDriver
    },
    if guest_memory_layout::PRIVATE_ETHERNET {
        ComponentKind::Service
    } else {
        ComponentKind::Process(match LAUNCH.auxiliary {
            AuxiliaryGrant::None => ProcessGrants::AUXILIARY_RESPONSE,
            AuxiliaryGrant::StoragePair { .. } => ProcessGrants::single(guest_memory_layout::AUXILIARY_ENDPOINT),
            AuxiliaryGrant::StreamWriter { .. } => ProcessGrants::stream_writer(),
            AuxiliaryGrant::ForkGroup { .. } => ProcessGrants::FORK_GROUP,
        })
    },
    ComponentKind::Process(ProcessGrants::APPLICATION),
];
pub(super) const ORIGINAL_VMS: usize = BASE_COMPONENTS.len();
pub(super) const UPSTREAM_PROCESS: usize = ORIGINAL_VMS + guest_memory_layout::FORK_VM_COUNT;
pub(super) const COMPANION_PROCESS: usize = UPSTREAM_PROCESS + 2;
pub(super) const EXTRA_VMS: usize = 2 * guest_memory_layout::ADDITIONAL_PROCESSES;
pub(super) const VM_COUNT: usize = UPSTREAM_PROCESS + EXTRA_VMS;
pub(super) const COMPONENTS: [ComponentKind; VM_COUNT] = {
    let mut components = [ComponentKind::Process(ProcessGrants::APPLICATION); VM_COUNT];
    let mut i = 0;
    while i < VM_COUNT {
        components[i] = match i {
            _ if i >= UPSTREAM_PROCESS && (i - UPSTREAM_PROCESS) % 2 == 0 => ComponentKind::Process(ProcessGrants::from_image(
                guest_memory_layout::ImageGrant::from_layout(process_index(i), &guest_memory_layout::PROCESS_LAYOUTS).unwrap(),
            )),
            _ if i >= UPSTREAM_PROCESS => ComponentKind::Service,
            _ if i < ORIGINAL_VMS => BASE_COMPONENTS[i],
            _ => ComponentKind::Process(ProcessGrants::for_fork_vm(i - ORIGINAL_VMS)),
        };
        i += 1;
    }
    components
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
