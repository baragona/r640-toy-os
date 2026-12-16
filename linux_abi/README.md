# Linux ABI

[lib.rs](lib.rs) exports the syscall and memory contracts shared by the shim and monitor.

- [syscall_table.rs](syscall_table.rs) routes calls. [shim_local_syscalls.rs](shim_local_syscalls.rs) implements local operations.
- [clock_resolution.rs](clock_resolution.rs) describes the clocks available to applications.
- [futex_queue.rs](futex_queue.rs) tracks waiters and deadlines.
- [guest_page_tables.rs](guest_page_tables.rs) defines guest page table layout.
- [iovecs.rs](iovecs.rs) and [socket_control_messages.rs](socket_control_messages.rs) handle scatter/gather buffers and ancillary data.
