# Guest build

Each guest binary has its own Cargo package and crate root. The build script selects a package and passes its role and linker settings. The two demos share a package. The linker script places each segment where the monitor expects it.

The Dockerfile runs [build_guests.sh](build_guests.sh), which reads its deployment options from environment variables.

- [shared_memory_mappings.rs](shared_memory_mappings.rs) — The shared-memory-mappings crate links page declarations into each guest with the same role flags as its binary.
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
| Runtime components | `toy`, `guest-kernel`, `network-and-file-service`, `i350-driver`, `resource-manager`, `demo-guests` | Either shared layer |

Keep orchestration at the top of each component. Boot code accepts the AP entry point and stack size from its caller. File operations receive a view of socket paths. This lets lower modules work without importing the scheduler or socket dispatcher.

Run `python3 guest_build/test_workspace.py` to check the Cargo dependency direction. Cargo rejects crate cycles. The test also checks literal Rust source includes against the layer rules and scans qualified paths and imports for cycles within each package, including test modules and fuzz harnesses. It assumes unique file stems within each component and cannot resolve macro-generated references or aliases like the Rust compiler. The host integration harness in [monitor_tests.rs](../monitor/monitor_tests.rs) checks guest memory against the [service test crate](../services/network_and_file_service/service_tests.rs) and the shared Linux ABI. Service tests run separately with the same launch budget. The [Loom models](../ipc/loom_models/) use a separate workspace and lockfile.

## Rust safety checks

Run `./check.sh` from the repository root. The image build runs Clippy for the guest kernel, each selected guest role and the UEFI monitor with their respective targets. All nine packages inherit the lint policy in [Cargo.toml](../Cargo.toml). Unsafe code requires a local exception with a safety rationale. Clippy rejects undocumented unsafe blocks, missing safety documentation and multiple unsafe operations in one block.

Arithmetic, indexing, casts, panic paths and function complexity produce review warnings. Deployment constants can make a range empty or a comparison constant in one image and meaningful in another, so these warnings remain visible without failing that image. Release, guest and guest kernel builds check integer overflow. Use checked arithmetic for fallible inputs and explicit wrapping arithmetic for modular counters.

- [host_test.sh](host_test.sh) builds and tests IPC with each host harness’s launch budgets.

## Warning budget

`./check.sh` runs [lint_budget.py](lint_budget.py) on Cargo JSON diagnostics
from the actual guest and UEFI builds. [lint_budget.json](lint_budget.json)
records counts by build role, crate and lint for the default deployment.
Missing counts mean zero. A new warning fails the check even if another
crate improved. A decrease requires lowering the corresponding count, so
the next build cannot spend the savings. Missing build targets fail too.

To inspect a fresh report, run
`docker buildx build --target lint-report -o type=local,dest=/tmp/toy-lints .`
and compare `/tmp/toy-lints/lint-report.json` with the tracked budget.
Review changes individually. Remove entries that reach zero.
Custom deployments share the workspace deny rules. Their generated inputs
can change warning counts, so the numeric comparison uses the standard build.
