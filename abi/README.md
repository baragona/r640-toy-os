# Shared ABI

[lib.rs](lib.rs) exports the contracts shared by the monitor and guests.

- [launch_config.rs](launch_config.rs) decodes launch settings shared by the linker, guests and monitor.
- [guest_layout.rs](guest_layout.rs) defines memory layout and resource budgets.
- [launch_packet_limits.rs](launch_packet_limits.rs) bounds launch records.
- [nic_driver_calls.rs](nic_driver_calls.rs) and [resource_manager_calls.rs](resource_manager_calls.rs) define hypercalls.
- [service_request_numbers.rs](service_request_numbers.rs) identifies service operations.
- [topology.rs](topology.rs) defines processor counts and parses numeric settings.
- [unprivileged_identity.rs](unprivileged_identity.rs) defines the common application identity.
