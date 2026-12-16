# Guest build

Each guest binary has its own Cargo package and crate root. The build script selects a package and passes its role and linker settings. The two demos share a package. The linker script places each segment where the monitor expects it.

The Dockerfile runs [build_guests.sh](build_guests.sh), which reads its deployment options from environment variables.

- [shared_memory_mappings.rs](shared_memory_mappings.rs) — Shared page declarations linked into guest binaries.
- [build_guests.sh](build_guests.sh) — Validates deployment options and builds every guest ELF image.
- [guest_entry.rs](guest_entry.rs) — shared entry point and panic handler for all guest roles.
- [guest_layout.ld](guest_layout.ld) — Linker script for the guest memory layout.
- [print_guest_memory_layout.rs](print_guest_memory_layout.rs) — Host helper that prints layout constants for the linker.

## Workspace layers

The default package in [monitor](../monitor/) builds the UEFI monitor. Cargo selects a separate target and linker for each guest. Build the image through the [Dockerfile](../Dockerfile) so each invocation receives its own workload files, layout and CPU settings.

| Layer | Packages | Allowed local dependencies |
|---|---|---|
| Shared numbers, layout and budgets | `toy-abi` | None |
| Transport and Linux compatibility | `toy-ipc`, `toy-linux-abi` | `toy-abi` |
| Runtime components | `toy`, `linux-shim`, `network-and-file-service`, `i350-driver`, `resource-manager`, `demo-guests` | Either shared layer |

Keep orchestration at the top of each component. Boot code accepts the AP entry point and stack size from its caller. File operations receive a view of socket paths. This lets lower modules work without importing the scheduler or socket dispatcher.

Run `python3 guest_build/test_workspace.py` to check the Cargo dependency direction. Cargo rejects crate cycles. The test also checks literal Rust source includes against the layer rules and scans qualified paths and imports for cycles within each package, including test modules and fuzz harnesses. It assumes unique file stems within each component and cannot resolve macro-generated references or aliases like the Rust compiler. The host integration harness in [monitor_tests.rs](../monitor/monitor_tests.rs) compiles several components together for tests. The [Loom models](../ipc/loom_models/) use a separate workspace and lockfile.
