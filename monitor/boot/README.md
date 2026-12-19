# Monitor boot

Code that runs while taking the machine over from UEFI firmware and bringing up the hardware the monitor relies on. It reads ACPI tables while firmware memory is still mapped, selects and isolates the I350 NIC on PCIe, sets up CPU descriptor tables, calibrates the TSC and starts the application processors. The [boot module](../boot.rs) groups these files and exposes firmware parsers to host tests. Only the R640's hardware layout (one NIC function below a root port, one covering VT-d unit) is supported.

- [acpi.rs](acpi.rs) — checked ACPI table lookup by signature.
- [ap_trampoline.S](ap_trampoline.S) — real-mode SIPI trampoline into long mode.
- [cpu_tables_and_registers.rs](cpu_tables_and_registers.rs) — GDT/IDT, control registers, MSRs, IPIs and RDRAND.
- [mmio.rs](mmio.rs) — checked volatile MMIO register access.
- [monitor_entry.S](monitor_entry.S) — switch onto the monitor's GDT, stack and page tables; minimal fault handlers.
- [pci_configuration.rs](pci_configuration.rs) — NIC discovery, ACS isolation, BAR and DRHD selection.
- [pcie.rs](pcie.rs) — pure root-port and ACS capability checks.
- [start_application_processors.rs](start_application_processors.rs) — INIT/SIPI bring-up of the other cores.
- [tsc_ticks.rs](tsc_ticks.rs) — TSC reading, calibration and guest clocks.
- [boot_volume.rs](boot_volume.rs) reads a bounded file from the EFI boot volume.
