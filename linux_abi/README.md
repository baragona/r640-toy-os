# Linux ABI

[lib.rs](lib.rs) exports the syscall and memory contracts shared by the guest kernel and monitor.

- [syscall_table.rs](guest_kernel_local_syscalls/syscall_table.rs) routes calls. [guest_kernel_local_syscalls.rs](guest_kernel_local_syscalls.rs) implements local operations.
- [clock_resolution.rs](clock_resolution.rs) describes the clocks available to applications.
- [futex_queue.rs](guest_kernel_local_syscalls/futex_queue.rs) tracks waiters and deadlines.
- [guest_page_tables.rs](guest_page_tables.rs) defines guest page table layout.
- [iovecs.rs](guest_kernel_local_syscalls/iovecs.rs) and [socket_control_messages.rs](guest_kernel_local_syscalls/socket_control_messages.rs) handle scatter/gather buffers and ancillary data.
- [initial_user_stack.rs](initial_user_stack.rs) and [argv_environment_staging.rs](argv_environment_staging.rs) build the initial stack and auxiliary vector.
