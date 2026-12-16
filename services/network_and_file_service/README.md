# Network and file service

This service VM answers the Linux socket, file, pipe and epoll calls that a container's shim forwards to it. It owns the TCP/IP stack on top of the [I350 NIC driver](../../drivers/i350_nic/), the read-only files packaged in the container image, and writable tmpfs directories. Local socket traffic uses memory streams; external traffic uses the TCP stack.

Current limitations: each service instance is trusted by the clients it serves. Private container deployments can run multiple instances. Storage is diskless and in-memory only. Table sizes and quotas are fixed at build time. Cargo builds the guest from [main.rs](main.rs). The host test harness is [socket_fuzz.rs](socket_fuzz.rs).

- [file_storage_mappings.rs](file_storage_mappings.rs) — Linker-backed storage for the image index and writable files.
- [descriptor_layout.rs](descriptor_layout.rs) — Descriptor ranges and stream slots.
- [network_and_file_service.rs](network_and_file_service.rs) — Main loop: routes frames between the NIC driver, the TCP and socket stacks, demo guests and the workload.
- [sockets.rs](sockets.rs) — Linux socket calls over TCP and local memory streams; dispatches per-process requests.
- [tcp.rs](tcp.rs) — Small TCP implementation for listeners and outbound connections.
- [ethernet_ipv4_udp.rs](ethernet_ipv4_udp.rs) — Address configuration, checksums and ARP, ICMP echo and UDP replies.
- [ipv4_route_config.rs](ipv4_route_config.rs) — Next-hop selection and ARP request building and parsing.
- [event_loop_descriptors.rs](event_loop_descriptors.rs) — Per-process epoll, pipe and local Unix socket objects.
- [descriptor_passing_scm_rights.rs](descriptor_passing_scm_rights.rs) — Queues SCM_RIGHTS descriptors in flight between processes.
- [open_descriptions.rs](open_descriptions.rs) — Per-process descriptor slot tables with fork and close-on-exec handling.
- [process_descriptor_tables.rs](process_descriptor_tables.rs) — Per-process standard streams, console aliases and listener slots.
- [open_files.rs](open_files.rs) — Linux file calls over image files, tmpfs, named pipes and an optional database file.
- [open_files_tests.rs](open_files_tests.rs) — Host unit tests for `open_files.rs`.
- [image_filesystem.rs](image_filesystem.rs) — Compact sorted index of the read-only image files.
- [tmpfs.rs](tmpfs.rs) — Build-time tmpfs budgets and mount paths.
- [tmpfs_file_storage.rs](tmpfs_file_storage.rs) — Block allocator for tmpfs file contents.
- [directory_rename.rs](directory_rename.rs) — Renames a tmpfs directory subtree.
- [named_pipe.rs](named_pipe.rs) — Bounded FIFO buffer for named pipes.
- [in_memory_database_file.rs](in_memory_database_file.rs) — Fixed-size writable file for SQLite workloads.
- [ssh_shell_channel.rs](ssh_shell_channel.rs) — Duplex channel between an SSH session and the shell VM.
- [socket_fuzz.rs](socket_fuzz.rs) — Host fuzz test driving the socket, file and TCP code with random requests and frames.
