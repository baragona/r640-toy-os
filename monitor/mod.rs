// SPDX-License-Identifier: GPL-2.0-only
mod acpi;
mod capability;
mod resource_manager_calls;
#[path = "vm_slot_lifecycle.rs"]
mod allocation;
#[path = "syscall_exit_profile.rs"]
mod syscall_exits;
#[allow(dead_code)] // The monitor uses the page layout; guests use the accessors.
#[path = "../ipc/guest_memory_layout.rs"]
mod channel;
mod vmcs_fields;
#[allow(dead_code)]
#[path = "../linux_shim/shim_local_syscalls.rs"]
mod shim_syscalls;
#[path = "exit_interruption_info.rs"]
mod interrupt;
#[path = "v8_code_range_reservation.rs"]
mod jit;
#[path = "forwarded_linux_syscalls.rs"]
mod linux_syscalls;
#[path = "monitor_lock.rs"]
mod lock;
#[path = "guest_memory.rs"]
mod memory;
pub(crate) use scheduler::reserve_guest_memory;
mod exec_arguments;
#[path = "dma_grant.rs"]
mod page;
#[path = "workload_package.rs"]
mod package;
#[path = "i350_mmio_grant.rs"]
mod nic_mmio;
mod nic_driver_calls;
mod pcie;
mod topology;
pub(crate) use topology::CORES;
#[path = "pci_configuration.rs"]
pub mod platform;
#[path = "core_rendezvous.rs"]
mod rendezvous;
#[path = "run_queue.rs"]
mod runqueue;
#[path = "../ipc/service_request_encoding.rs"]
mod service_request_encoding;
#[path = "worker_threads.rs"]
mod threads;
mod virtual_tsc;
mod vmx;
#[path = "vtd_iommu.rs"]
mod vtd;

mod scheduler;
pub use scheduler::{ap, run, CORE_STACK_BYTES};

#[path = "serial_progress_log.rs"]
mod serial_status;
