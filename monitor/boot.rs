// SPDX-License-Identifier: GPL-2.0-only
#[cfg_attr(test, allow(dead_code))]
pub(crate) mod acpi;
#[cfg_attr(test, allow(dead_code))]
pub(crate) mod mmio;
pub(crate) mod pcie;

#[cfg(not(test))]
pub(crate) mod cpu_tables_and_registers;
#[cfg(not(test))]
pub(crate) mod pci_configuration;
#[cfg(not(test))]
pub(crate) mod start_application_processors;
#[cfg(not(test))]
pub(crate) mod tsc_ticks;

#[cfg(not(test))]
pub(crate) mod boot_volume;
