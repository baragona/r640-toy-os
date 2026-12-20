# Guest memory submodules

Private submodules of [guest_memory.rs](../guest_memory.rs), which models each VM's RAM, its EPT and the guest page tables the monitor builds. Each guest owns its RAM; only RPC endpoints, shared regions and explicitly granted shared mappings may alias. The monitor's own records, never a guest page walk, decide which host page backs a guest address. Building guest page tables here is a current limitation: the plan is to move process page tables into the guest kernel.

- [initialize_guest.rs](initialize_guest.rs) builds the guest address space and loads its executable.
- [page_table.rs](page_table.rs) — Page table storage and entry encoding.
- [command_line.rs](command_line.rs) — Initial workload arguments.
- [timed_endpoints.rs](timed_endpoints.rs) — bitmap of RPC endpoints with a pending timed request.
- [file_payload.rs](file_payload.rs) checks offsets and binds file slices to an immutable image index.
- [file_mappings.rs](file_mappings.rs) — file-backed mappings of packaged files and /proc/self/maps output.
- [free_pages.rs](free_pages.rs) — highest-free-run search for the heap allocator.
- [private_frames.rs](private_frames.rs) tracks every 2 MiB range exposed through a firmware allocation, including address lookups and fork copies. Exec clears exposed ranges while the VM is stopped. Reclaim always clears the entire allocation before reuse.
- [isolation_checks.rs](isolation_checks.rs) — test-only walkers asserting EPT and page-table isolation.
- [page_entries.rs](page_entries.rs) — typed constructors for EPT leaves and guest PTEs.
- [reservations.rs](reservations.rs) — unbacked address-range reservations.
- [shared_mappings.rs](shared_mappings.rs) — shared anonymous frames and tmpfs file aliases.
- [sparse_pages.rs](sparse_pages.rs) — sparse private data above the first 512 GiB.
- [test_backing.rs](test_backing.rs) — lazily allocated RAM backing for host tests.

- [rpc_endpoint_table.rs](rpc_endpoint_table.rs) — endpoint pages, connection grants and per-process routing.

### Heap grants

Images with mutable data and executable views start with no EPT leaves for the
unused heap. Allocation clears the requested pages and grants backing before
publishing user PTEs. Fork installs grants for inherited mappings, including
hidden sparse backing and PROT_NONE pages. Fixed EPTs still grant the bounded
heap at load time. A page once exposed counts toward the next exec scrub even
after munmap. Returning a memory allocation to the pool clears it in full.

- [service_storage.rs](service_storage.rs) leases zeroed service stacks and tmpfs storage from the manager’s pool. Each lease rebuilds the EPT leaves and read-only metadata for its image.
