# Shared ABI

[lib.rs](lib.rs) exports the contracts shared by the monitor and guests.

- [launch_config.rs](launch_config.rs) decodes launch settings shared by the linker, guests and monitor.
- [guest_layout.rs](guest_layout.rs) defines memory layout and resource budgets.
- [launch_packet_limits.rs](launch_packet_limits.rs) bounds launch records.
- [nic_driver_calls.rs](nic_driver_calls.rs) and [resource_manager_calls.rs](resource_manager_calls.rs) define hypercalls.
- [image_handoff.rs](image_handoff.rs) defines the checked deployment snapshot passed from the manager to the monitor.
- [service_request_numbers.rs](service_request_numbers.rs) identifies service operations.
- [topology.rs](topology.rs) defines processor counts and parses numeric settings.
- [unprivileged_identity.rs](unprivileged_identity.rs) defines the common application identity.

The build reads optional settings in `launch_config.rs`. The linker helper
and Rust crates consume the same `LAUNCH` value for a given image. Different
images can have different grants. Numeric budgets resolve against the
capacity of the consuming table. The build still chooses image sizes and
which diagnostic code to include before boot. The launch packet carries
per-process data such as arguments and environment strings.
- [image_directory.rs](image_directory.rs) defines the checked read-only image directory shared across address spaces.
