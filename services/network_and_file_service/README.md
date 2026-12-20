# Network and file service

This service VM answers the Linux socket, file, pipe and epoll calls that a container's guest kernel forwards to it. It owns the TCP/IP stack on top of the [I350 NIC driver](../../drivers/i350_nic/), the read-only files packaged in the container image, and writable tmpfs directories. Local socket traffic uses memory streams; external traffic uses the TCP stack.

After 32 quiet sweeps the service arms a wait and rechecks its request rings. An arriving RPC wakes the service. Each monitor tick releases any remaining waits so stream changes, DMA and deadlines can make progress without a notification. A quiet service checks again once per tick until work resumes. Processing a request counts as activity even when it produces no Ethernet frame.

Current limitations: each service instance is trusted by the clients it serves. Private container deployments can run multiple instances. Storage is diskless and in-memory only. Table sizes and quotas are fixed at build time. Cargo builds the guest from [main.rs](main.rs). The host test harness is [socket_fuzz.rs](socket_fuzz.rs).

- [file_storage_mappings.rs](file_storage_mappings.rs) — Linker-backed storage for the image index and writable files.
- [descriptor_layout.rs](descriptor_layout.rs) — Descriptor ranges and stream capacity.
- [network_and_file_service.rs](network_and_file_service.rs) — Main loop: routes frames between the NIC driver, the TCP and socket stacks, demo guests and the workload.
- [sockets.rs](sockets.rs) selects an endpoint, restores parked calls, and completes or parks each request.
- [request_decoding.rs](sockets/request_decoding.rs) resolves paths and captures the caller’s descriptor and stream state for one attempt. A retry resolves the original request again.
- [request_dispatch.rs](sockets/request_dispatch.rs) checks local operations, redirected descriptors and standard streams in order before dispatching by operation.
- [connection_calls.rs](sockets/connection_calls.rs) handles socket setup and options. [stream_calls.rs](sockets/stream_calls.rs) handles established streams and TCP output.
- [descriptor_calls.rs](sockets/descriptor_calls.rs) handles duplication, flags and descriptor passing. [file_calls.rs](sockets/file_calls.rs) handles paths and file operations. [readiness_calls.rs](sockets/readiness_calls.rs) handles select, poll and epoll.
- [tcp.rs](tcp.rs) — Small TCP implementation for listeners and outbound connections.
- [ethernet_ipv4_udp.rs](ethernet_ipv4_udp.rs) — Address configuration, checksums and ARP, ICMP echo and UDP replies.
- [ipv4_route_config.rs](ipv4_route_config.rs) — Next-hop selection and ARP request building and parsing.
- [event_loop_descriptors.rs](event_loop_descriptors.rs) — Per-process epoll, pipe and local Unix socket objects.
- [event_loop_tests.rs](event_loop_descriptors/event_loop_tests.rs) — Pipe, socket and readiness tests.
- [descriptor_passing_scm_rights.rs](event_loop_descriptors/descriptor_passing_scm_rights.rs) — Queues SCM_RIGHTS descriptors in flight between processes.
- [open_descriptions.rs](open_descriptions.rs) — Per-process descriptor tables with fork and close-on-exec handling.
- [process_descriptor_tables.rs](sockets/process_descriptor_tables.rs) — Per-process standard streams, console aliases and listener entries.
- [open_files.rs](open_files.rs) — Linux file calls over image files, tmpfs, named pipes and an optional database file.
- [open_files_tests.rs](open_files/open_files_tests.rs) — Host unit tests for `open_files.rs`.
- [record_locks.rs](open_files/record_locks.rs) — Process-owned byte ranges for regular files.
- [image_filesystem.rs](file_storage/image_filesystem.rs) — Compact sorted index of the read-only image files.
  DirectoryStorage mounts the checked OCI directory into caller-owned tables without mapping the file payload into the service. File and directory names must currently be UTF-8. Device entries supply metadata only. The private runtime service takes the directory from its own storage grant once, before handling requests. Deployments with no runtime directory still use generated tables.
- [tmpfs.rs](file_storage/tmpfs.rs) — Build-time tmpfs budgets and mount paths.
- [tmpfs_file_storage.rs](file_storage/tmpfs_file_storage.rs) — Block allocator for tmpfs file contents.
- [directory_rename.rs](open_files/directory_rename.rs) — Renames a tmpfs directory subtree.
- [pipe_queue.rs](../../ipc/pipe_queue.rs) — Shared ring storage and pipe read/write rules.
- [named_pipe.rs](open_files/named_pipe.rs) — Bounded FIFO buffer for named pipes.
- [in_memory_database_file.rs](file_storage/in_memory_database_file.rs) — Fixed-size writable file for SQLite workloads.
- [stream_bridge.rs](stream_bridge.rs) — Duplex channel between an SSH session and the shell VM.
- [socket_fuzz.rs](socket_fuzz.rs) — Host fuzz test driving the socket, file and TCP code with random requests and frames.
- [service_tests.rs](service_tests.rs) checks file and event descriptors and exports the storage size used in monitor mapping tests.
