# Linux syscall shim

The shim is a small CPL0 binary that runs inside each Linux workload VM
beneath the unmodified Linux program. Its LSTAR entry handles selected
syscalls locally (identity, clocks, signal masks and actions, `uname`,
futexes and similar) without a VM exit, and forwards everything else to
the monitor or to the service VM using the routing in `syscall_table.rs`.

The shim does not own the address space: the monitor still builds the
page tables, owns CR3 and validates copies the shim requests. The shim
also ships a minimal vDSO for clock reads. `build_shim.sh` produces
`shim.bin` (20 KiB flat) and `shim.bin.vdso` (4 KiB).

- [build_shim.sh](build_shim.sh): builds `shim.bin` and `shim.bin.vdso` into a given directory.
- [shim_entry.S](shim_entry.S): CPL0 entry, LSTAR syscall entry, forwarding and copy fixups.
- [shim_layout.ld](shim_layout.ld): linker script fixing shim code and constants offsets.
- [shim_main.rs](shim_main.rs): crate root; local dispatch, user access and monitor copy requests.
- [shim_local_syscalls.rs](../linux_abi/shim_local_syscalls.rs): syscalls completed in-guest, plus shim memory constants.
- [syscall_table.rs](../linux_abi/shim_local_syscalls/syscall_table.rs): per-syscall route (shim, concurrent or exclusive forward).
- [service_request_numbers.rs](../abi/service_request_numbers.rs): operation numbers for forwarded requests.
- [futex_queue.rs](../linux_abi/shim_local_syscalls/futex_queue.rs): futex wait queue with buckets and timeouts.
- [guest_page_tables.rs](../linux_abi/guest_page_tables.rs): guest page-table layout and writable-range checks.
- [initial_user_stack.rs](../linux_abi/initial_user_stack.rs): initial user stack for the embedded workload.
- [argv_environment_staging.rs](../linux_abi/argv_environment_staging.rs): argc/argv/envp/auxv header construction.
- [launch_packet_limits.rs](../abi/launch_packet_limits.rs): launch-packet ABI and stack address limits.
- [iovecs.rs](../linux_abi/shim_local_syscalls/iovecs.rs): iovec validation and marshalling for vectored I/O.
- [socket_control_messages.rs](../linux_abi/shim_local_syscalls/socket_control_messages.rs): SCM_RIGHTS/ucred translation.
- [clock_resolution.rs](../linux_abi/clock_resolution.rs): locally served clock IDs and resolution.
- [vdso.rs](vdso.rs) / [vdso.ld](vdso.ld): the vDSO source and its linker script.

## First filesystem move

Start with private tmpfs file contents. Keep path lookup, open descriptions
and shared offsets in the service while forked processes still occupy separate
VMs. A per-process copy of that state would let a child miss a parent's write
or keep using blocks after another process truncates the file.

The first target is repeated positional reads from a private file. Grant
the shim a read-only view of the file's pages and length, tied to its open
description. Revoke the view before changing the layout, recycling blocks
or reusing the descriptor. Keep the existing service path for shared mounts
and files without a valid view. Check short reads, holes, EOF, truncate and
descriptor reuse against Linux, then measure VM exits per read. Today all
of these reads still go through the service.
