// SPDX-License-Identifier: GPL-2.0-only
mod acpi;
mod capability;
mod resource_manager_calls;
mod allocation;
mod syscall_exits;
#[allow(dead_code)] // The monitor uses the page layout; guests use the accessors.
#[path = "../ipc/mailboxes.rs"]
mod channel;
mod vmcs_fields;
#[allow(dead_code)]
#[path = "../linux_compat/shim_syscalls.rs"]
mod shim_syscalls;
mod interrupt;
mod jit;
mod linux_syscalls;
mod lock;
mod memory;
pub(crate) use scheduler::reserve_guest_memory;
mod exec_arguments;
mod page;
mod package;
mod nic_mmio;
mod nic_driver_calls;
mod pcie;
mod topology;
pub(crate) use topology::CORES;
pub mod platform;
mod rendezvous;
mod runqueue;
#[path = "../guests/kernel_requests.rs"]
mod kernel_requests;
mod threads;
mod virtual_tsc;
mod vmx;
mod vtd;

mod scheduler;
pub use scheduler::{ap, run, CORE_STACK_BYTES};

mod serial_status;
