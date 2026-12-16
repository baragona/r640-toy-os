// SPDX-License-Identifier: GPL-2.0-only
// Monitor crate root: declares the monitor's modules (some shared via #[path] from boot/, ipc/ and linux_shim/) and exports run/ap entry points.
#[path = "boot/acpi.rs"]
mod acpi;
mod capabilities;
use toy_abi::resource_manager_calls;
mod vm_slot_lifecycle;
mod syscall_exit_profile;
#[allow(dead_code)] // The monitor uses the page layout; guests use the accessors.
#[path = "../ipc/guest_memory_layout.rs"]
mod guest_memory_layout;
mod vmcs_fields;
#[allow(dead_code)]
#[path = "../linux_shim/shim_local_syscalls.rs"]
mod shim_local_syscalls;
mod exit_interruption_info;
mod v8_code_range_reservation;
mod forwarded_linux_syscalls;
mod monitor_lock;
mod guest_memory;
pub(crate) use scheduler::reserve_guest_memory;
mod exec_arguments;
mod dma_grant;
mod workload_package;
mod i350_mmio_grant;
use toy_abi::nic_driver_calls;
#[path = "boot/pcie.rs"]
mod pcie;
#[path = "../build_config/topology.rs"]
mod topology;
pub(crate) use topology::CORES;
#[path = "boot/pci_configuration.rs"]
pub mod pci_configuration;
mod core_rendezvous;
mod run_queue;
#[path = "../ipc/service_request_encoding.rs"]
mod service_request_encoding;
mod worker_threads;
mod virtual_tsc;
mod vmx;
mod vtd_iommu;

mod scheduler;
pub use scheduler::{ap, run, CORE_STACK_BYTES};

mod serial_progress_log;
