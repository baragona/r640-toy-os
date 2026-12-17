// SPDX-License-Identifier: GPL-2.0-only
//! Resolve a signal under one parent lock and publish to a live fork VM.
use super::{
    BELLS, COMPONENTS, FORK_VMS, INTERRUPT_REQUEST, ORIGINAL_VMS, Ordering, QUEUE_BASES, RAM,
    SENDER_SHIFT, SIGNAL_REQUEST, VmId, fork_vm_generation, fork_vm_parent_vm,
    guest_memory_layout, process_tree, same_container, thread_group,
};

pub(super) fn signal_fork_vm(caller: usize, pid: u64, signal: u64) -> i64 {
    let (pid, group) = match thread_group::fork_vm_target(pid) {
        Ok(target) => target,
        Err(errno) => return errno,
    };
    ForkSignal { caller, pid, group, signal }.deliver()
}

struct ForkSignal {
    caller: usize,
    pid: u64,
    group: bool,
    signal: u64,
}

impl ForkSignal {
    fn in_tree(&self, index: usize) -> bool {
        let Self { caller, pid, group, .. } = *self;
        let target = ORIGINAL_VMS + index;
        caller != target
            && same_container(caller, target)
            && thread_group::tree_signal_target(
                process_tree(caller),
                process_tree(target),
                group,
                pid as u32,
                fork_vm_generation(index).unwrap_or(0),
            )
    }

    fn deliver(&self) -> i64 {
        let Self { caller, group, .. } = *self;
        // Consult the common parent without nesting thread-group locks.
        let direct = self.deliver_via(caller, None);
        if direct != -3 {
            return direct;
        }
        let Some(source) = COMPONENTS[caller].fork_vm_index() else {
            return direct;
        };
        let Some(parent) = fork_vm_parent_vm(source) else {
            return direct;
        };
        let sibling = self.deliver_via(parent, None);
        if sibling != -3 || group {
            return sibling;
        }
        // A supervisor can stop a subprocess after its immediate parent dies.
        // Only take the target parent's lock, then revalidate the candidate.
        for index in 0..guest_memory_layout::FORK_VM_COUNT {
            let Some(owner) = fork_vm_parent_vm(index) else {
                continue;
            };
            if owner != caller
                && owner != parent
                && COMPONENTS[owner].fork_vm_index().is_some()
                && self.in_tree(index)
            {
                return self.deliver_via(owner, Some(index));
            }
        }
        -3
    }

    fn deliver_via(&self, parent_vm: usize, exec_parent: Option<usize>) -> i64 {
        let Self { caller, pid, group, signal } = *self;
        thread_group(parent_vm).wait(|parent| {
            let lookup = if let Some(index) = exec_parent {
                // Exit clears the generation under this same lock. The parent's
                // wait table may already belong to a new process in its old slot.
                if !self.in_tree(index) {
                    return -3;
                }
                Ok(Some(index))
            } else if caller == parent_vm {
                parent.signal_target(pid as i32, signal == 0 && !group)
            } else {
                let Some(source) = COMPONENTS[caller].fork_vm_index() else {
                    return -3;
                };
                if fork_vm_parent_vm(source) != Some(parent_vm) || !same_container(caller, parent_vm)
                {
                    return -3;
                }
                let Some(generation) = fork_vm_generation(source) else {
                    return -3;
                };
                parent
                    .sibling_target(source, generation, pid as i32)
                    .map(Some)
            };
            let index = match lookup {
                Ok(None) => return 0,
                Ok(Some(index)) => index,
                Err(errno) => return errno,
            };
            self.validate_target(parent_vm, index)
        })
    }

    fn validate_target(&self, parent_vm: usize, index: usize) -> i64 {
        let Self { caller, pid, group, .. } = *self;
        let target = ORIGINAL_VMS + index;
        if caller == target
            || fork_vm_parent_vm(index) != Some(parent_vm)
            || !same_container(caller, target)
        {
            return -1;
        }
        let Some(generation) = fork_vm_generation(index) else {
            return -3;
        };
        if generation & !guest_memory_layout::EXEC_GENERATION != pid as u32 {
            return -3;
        }
        if group {
            let has_children = FORK_VMS
                .iter()
                .any(|p| p.parent.belongs_to(VmId(target), thread_group::ProcessId(pid as i32)));
            if let Err(errno) =
                thread_group::check_fork_vm_group(&RAM[target], pid, has_children)
            {
                return errno;
            }
        }
        self.publish(target, index)
    }

    fn publish(&self, target: usize, index: usize) -> i64 {
        let Self { caller, signal, pid, .. } = *self;
        if signal == 0 {
            return 0;
        }
        if signal == 9 {
            FORK_VMS[index].signal.store(pid, Ordering::Release);
        } else {
            let tag = if signal == thread_group::SIGINT {
                INTERRUPT_REQUEST
            } else {
                0
            };
            let mut sender = [0; 4];
            if !RAM[caller].read(RAM[caller].process_ids_address(0), &mut sender) {
                return -3;
            }
            let sender = u64::from(u32::from_le_bytes(sender));
            if sender >= 1 << (64 - SENDER_SHIFT) {
                return -22;
            }
            let request = pid | SIGNAL_REQUEST | tag | (sender << SENDER_SHIFT);
            // Coalesce duplicates. Never replace SIGKILL or a committed exit.
            if let Err(old) = FORK_VMS[index].signal.compare_exchange(
                0,
                request,
                Ordering::Release,
                Ordering::Relaxed,
            ) {
                if old & SIGNAL_REQUEST != 0 && (old ^ request) & INTERRUPT_REQUEST != 0 {
                    return -11;
                }
            }
        }
        BELLS.ring(QUEUE_BASES[target]);
        0
    }
}
