# Guest build

These files build the guest VM images. One crate root, [guest_main.rs](guest_main.rs), is compiled once per role (resource manager, network and file service kernel, NIC driver, demo web guest and demo app) with `--cfg role=...`, pulling in that role's sources with `#[path]`. The linker script places each segment where the monitor's memory layout expects it.

The Dockerfile runs [build_guests.sh](build_guests.sh), which reads its deployment options from environment variables.

- [build_guests.sh](build_guests.sh) — Validates deployment options and builds every guest ELF image.
- [guest_main.rs](guest_main.rs) — no_std crate root and entry point for all guest roles.
- [guest_layout.ld](guest_layout.ld) — Linker script for the guest memory layout.
- [print_guest_memory_layout.rs](print_guest_memory_layout.rs) — Host helper that prints layout constants for the linker.
