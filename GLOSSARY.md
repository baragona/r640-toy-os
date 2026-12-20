# Project vocabulary

The [naming principle](README.md#code-quality-principles) explains why these
names were chosen. Use the same noun in Rust, file names and documentation.

The workspace test reads the third column as forbidden identifier components.
A Type.field rule applies only to that struct. An equals sign restricts a rule to a whole identifier. A trailing star matches
the start of a component. Use _* for a leading word and =prefix* for a literal
prefix. Every term must appear in code. Architecture names such as
IA32_KERNEL_GS_BASE retain their vendor spelling in documentation.

The fourth column gives the name a term takes when the code is renamed. Rename
one term per commit, then move the new name into the first column and retire
the old one. The check rejects a planned name that is already in use alongside
the current term.

| Term | Meaning | Retired identifiers | Planned name |
| --- | --- | --- | --- |
| cpu | One logical processor, meaning one hardware thread. It hosts vCPUs | =monitorcore =corerendezvous =run_core =serve_core | |
| page | 4096 bytes of address space | | |
| host_frame | A 4096-byte host page checked for use in an EPT mapping | =ownedpage | |
| guest_phys_addr | Physical address interpreted by a guest or EPT | =guest_phys =guestphys | |
| host_phys_addr | Physical address of backing memory on the host | =host_phys =hostphys | |
| guest_virt_addr | Address translated by a guest page table | =guest_virt =guestvirt | |
| monitor | Hypervisor in VMX root mode. It enforces EPT, VT-d and grants and is not a domain | | |
| domain | Unit of isolation and accounting. It holds grants and a budget, and is a container, service or driver | | |
| domain_kind | VM purpose within the deployment, one of process, service, NIC driver or resource manager. Independent of launch order | =vmrole primary_* second_* third_* fourth_* nested_* sql web shell =v8* =component_kind =componentkind | |
| vm | One EPT address space and its vCPUs. A domain has one or more VMs | | |
| vcpu | Schedulable virtual CPU context | | |
| vcpu_ref | A VM and a vCPU number within it. The monitor resolves this pair to a host-local VcpuId | =vcpu_target =vcputarget | |
| right | One permitted operation, such as read, write, map, execute or notify | =capabilities =capabilityright =capabilitytable =capabilitytransfer =capability_call | |
| grant | A domain's revocable rights over one region, device or endpoint | | |
| launch_grants | Grants a process receives at launch: endpoints, memory, thread budget and exec permission | =processbinding =process_grants =processgrants | |
| image_budget | Image layout selection, thread and reply budgets and exec permission used to derive process grants | =image_grant =imagegrant | |
| process_state | Runtime lifecycle of a process, kept separate from its grants | | |
| generation | Counter detecting stale IDs, changed membership or a wake since a queue scan | =epoch | |
| container | Domain running one OCI workload | | |
| guest_kernel | Ring-0 Linux ABI layer inside a container: the container's library OS | shim shims | |
| process | Linux address space and its process state | | |
| thread | Schedulable execution context within a process | | |
| child_process | A process in relation to its parent. Use wait_index for a wait-table key and ProcessTermination for exit status | =child =child_index =childtermination | |
| fork_vm | VM hosting one forked process. Disappears when fork moves into the guest kernel. Retire this term with that implementation | worker* | |
| service | Domain holding state that mutually distrusting domains share | =kernel =kernel_service kernels | |
| driver | Domain holding a device grant | | |
| resource_manager | Allocator of budgets and grants, run on request | | |
| control_plane | Docker-compatible management API | | |
| cpu_run_queue | Runnable vCPUs on one CPU | =run_queue =runqueue | |
| cpu_assignment | Subset of a thread group a vCPU may run | =run_partition =partition_threads | |
| region | Contiguous range of guest pages covered by one grant | | |
| page_pool | Pages or page tables reserved for one owner | =bank =bankreservation =bank_base =bank_fork_vms =memory_bank =memorybank | |
| image | OCI image, used byte for byte as an immutable input | | |
| peer | The other domain on a grant or stream | | |
| rpc_endpoint_table | A domain's RPC endpoint pages and their routing and timing state | | |
| byte_ring | Byte buffer with one RingWriter and one or more RingReader views | lane lanes | |
| published | Position through which the writer has published bytes | ByteRing.head RingReader.head RingWriter.head | |
| acknowledged | Position through which a reader has acknowledged bytes | ByteRing.cursor RingReader.cursor | |
| doorbell | Wakeup hint. Readiness always comes from shared state | | |
| rpc_endpoint | One side of a request and reply exchange, with one request outstanding per direction | mailbox mailboxes | |
| stream | Duplex byte connection over two rings | | |
| stream_id | Identifies one of several parallel streams between two peers | =connection_index =connectionindex | |
| message | Framed unit on a ring. Prefer request, reply or frame where one applies | | |
| index | Position in a named collection. Name the collection or the entry | slot* | |

Planned terms not yet in code: launch_recipe (deployment overrides such as
argv, environment, mounts and budgets, kept in workloads/), image_index (the
read-only map from image paths to file contents, replacing package_table),
park and wake (stopping a vCPU until an event arrives, and the event that
resumes it).

Use singular noun phrases for public types and plural names or Table or Set
for collections. Put the owner first, then the thing, then any qualifier, as
in cpu_run_queue. Name a file for its main type or job in snake_case. Keep
workload names in launch recipes. Name domains by kind and grants, never by
launch order. Use lifecycle enums for mutually exclusive states.

Start functions with verbs, predicates with is_, has_ or can_, and conversions
with to_, from_ or as_. Pair publish/observe, reserve/commit, map/unmap,
grant/revoke, park/wake and open/close. Name syscall arguments arg0 to arg5.
Put units last, as in RING_BYTES, TIMEOUT_NS or INTERVAL_S.

Use distinct types at boundaries. DomainId, VmId, VcpuId, ProcessId, ThreadId,
StreamId, GrantId and Fd name different identities. GuestPhysAddr, HostPhysAddr and
GuestVirtAddr distinguish address spaces. A Generation<T> belongs to one kind of
identity. These are naming conventions while conversion of older integer APIs
continues.
