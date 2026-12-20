// SPDX-License-Identifier: GPL-2.0-only
//! Restore private execution contexts after every queue has detached.
#![forbid(unsafe_code)]
use super::{
    APPLICATION_PTHREADS, DOMAIN_KINDS, DomainKind, FORK_VMS, LaunchGrants, MonitorLock,
    PEER_PTHREADS, POOLED_PTHREADS, PROCESS_HELPERS, RESERVED_GROUPS, RESERVED_HELPERS,
    RESTART_REQUESTED, ReservedGroup, guest_memory_layout as layout, process_image,
    thread_group, vmx,
};
use core::sync::atomic::Ordering::Relaxed;

fn clear_helpers(helpers: &[MonitorLock<vmx::VirtualCpu>]) {
    for helper in helpers {
        helper.wait(|cpu| *cpu = vmx::VirtualCpu::new());
    }
}

// Shared helpers belong to the root process, never to an individual fork.
pub(super) fn discard(vm: usize) {
    thread_group(vm).wait(|group| group.discard_process());
    clear_helpers(&RESERVED_HELPERS[RESERVED_GROUPS.ranges[vm].clone()]);
    match DOMAIN_KINDS[vm] {
        DomainKind::Process(LaunchGrants { image: Some(grant), .. }) => {
            let image = process_image(grant.layout_index);
            image.executable.store(usize::MAX, Relaxed);
            image.exec_pid.store(0, Relaxed);
            if let Some(index) = grant.layout_index {
                let spec = layout::PROCESS_LAYOUTS[index];
                clear_helpers(&PROCESS_HELPERS[spec.helpers..spec.helpers + spec.threads - 1]);
            } else if layout::LAUNCH.has_fork_pool() {
                clear_helpers(&POOLED_PTHREADS);
            } else {
                clear_helpers(&PEER_PTHREADS);
            }
        }
        DomainKind::Process(LaunchGrants { fork_vm: Some(index), .. }) => {
            let fork = &FORK_VMS[index];
            fork.signal.store(0, Relaxed);
            fork.trace_sequence.store(0, Relaxed);
            fork.tree.store(0, Relaxed);
            fork.image.store(0, Relaxed);
            fork.executable.store(usize::MAX, Relaxed);
            fork.exec_pid.store(0, Relaxed);
            fork.parent.release();
        }
        DomainKind::Process(LaunchGrants::APPLICATION) => {
            RESTART_REQUESTED.store(false, Relaxed);
            clear_helpers(&APPLICATION_PTHREADS);
            if !layout::LAUNCH.has_fork_pool() { clear_helpers(&POOLED_PTHREADS); }
        }
        DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
            | DomainKind::Process(_) => {}
    }
}

pub(super) fn prepare(vm: usize) {
    let (endpoint, capacity, awaits_fork) = match RESERVED_GROUPS.index[vm] {
        Some(ReservedGroup::Fork(_)) => (
            DomainKind::Process(LaunchGrants::FORK_GROUP).application_endpoint_index().unwrap(), 1, true),
        Some(ReservedGroup::Exec(_)) => (layout::exec_thread_endpoint_index(0), layout::EXEC_THREADS, false),
        None => match DOMAIN_KINDS[vm] {
            DomainKind::Process(LaunchGrants { image: Some(grant), .. }) => (
                0, grant.layout_index.map_or(layout::PEER_THREAD_CAPACITY, |i| layout::PROCESS_LAYOUTS[i].contexts()), false),
            DomainKind::Process(LaunchGrants { fork_vm: Some(_), .. }) => (0, 1, true),
            DomainKind::Process(LaunchGrants::APPLICATION) => (0, layout::APPLICATION_THREADS, false),
            DomainKind::ResourceManager | DomainKind::Service | DomainKind::NicDriver
                | DomainKind::Process(_) => (layout::AUXILIARY_ENDPOINT, 1, false),
        },
    };
    thread_group(vm).wait(|group| group.prepare_process(endpoint, capacity, super::RAM[vm].rpc_endpoints(), awaits_fork));
}
