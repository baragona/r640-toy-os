# src

The firmware-facing binary crate. [main.rs](main.rs) is the UEFI application that the R640 loads over PXE: it sets up identity page tables, captures the firmware memory map, exits boot services, starts the other cores and hands control to the [monitor](../monitor/). It pulls the boot code in from [monitor/boot/](../monitor/boot/) via `#[path]`.

- [main.rs](main.rs) — `efi_main` entry point and firmware handoff.
