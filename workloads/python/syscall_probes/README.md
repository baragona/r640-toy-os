# Syscall probes

Standalone programs that each exercise one area of the Linux ABI on the toy OS
and exit zero on success. The C and assembly probes are built by
[../Dockerfile](../Dockerfile) into the `arithmetic-python` image.

## Files

- [probe_brk.S](probe_brk.S): grow and restore the process break.
- [probe_random.S](probe_random.S): bounded `getrandom`.
- [probe_relro.S](probe_relro.S): read-only transition of a private page, as static glibc does.
- [probe_clock.c](probe_clock.c): realtime/monotonic clocks and EFAULT on a bad buffer.
- [probe_file.c](probe_file.c): stat/open/read/ENOENT against `/www/hello.txt`.
- [probe_map.c](probe_map.c): mmap, mprotect and munmap.
- [probe_poll.c](probe_poll.c): nonblocking listening socket with poll, accept and fcntl.
- [probe_shared_fork.c](probe_shared_fork.c): shared versus private mappings across fork.
- [probe_threads.c](probe_threads.c): pthreads, condvars and TLS.
- [probe_exec_feedback.c](probe_exec_feedback.c): Passenger-style feedback fd across fork, dup and exec.
- [fork.py](fork.py): CPython fork, private memory and waitpid.
- [subprocess_timeout.py](subprocess_timeout.py): child termination and reuse from a Python parent.
