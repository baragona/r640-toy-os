# Project vocabulary

Use the same noun in Rust, file names and documentation. The workspace
test reads the last column as forbidden identifier components. An equals
sign restricts a rule to a whole identifier. A trailing star matches the start of a component. Use _* for a leading word and =prefix* for a literal prefix. Architecture names such as
IA32_KERNEL_GS_BASE retain their vendor spelling in documentation.

| Term | Meaning | Retired identifiers |
| --- | --- | --- |
| component_kind | What runs in a VM. Only a process has process grants | =vmrole primary_* second_* third_* fourth_* nested_* sql web shell =v8* |
| process_grants | Endpoints, memory rights and execution resources assigned to an address space | =processbinding |
| image_grant | Thread budget, reply endpoints and exec permission assigned to an image | |
| process_state | Runtime lifecycle of a process, maintained separately from its grants | |
| monitor | Hypervisor that enforces isolation and grants | |
| vm | Guest isolated by EPT | |
| container | OCI workload running in one or more VMs | |
| shim | Ring-0 Linux compatibility layer in an application VM | |
| service | VM serving requests from other VMs | kernel kernels |
| driver | VM with authority over a device | |
| resource_manager | Allocator of resources and capabilities | |
| control_plane | Docker-compatible management API | |
| vcpu | Schedulable virtual CPU context | |
| vcpu_target | VM identity and a vCPU index within its scheduling grant. Resolves to a global VcpuId | |
| core | Physical execution resource hosting vCPUs | |
| process | Linux application address space and process state | |
| thread | Schedulable execution context within a process | |
| child_process | A process in relation to its parent. Use wait_index for a wait-table key and ProcessTermination for exit status | =child =child_index =childtermination |
| fork_vm | VM currently used to run a forked child | worker* |
| run_queue | Work eligible to run on a core | |
| partition | Threads assigned to a core | |
| page | 4096 bytes of mapped memory | |
| frame | Physical page | |
| memory_bank | Independently allocated group of memory pages or page tables | =bank =bankreservation =bank_base =bank_fork_vms |
| image | Packaged executable content and its launch metadata | |
| peer | The other endpoint of a grant, including a stream connection | |
| second | Time unit or position in an ordered tuple such as syscall arguments. Name launch participants by their grants or function, never by launch order | |
| rpc_endpoint_table | Per-domain RPC pages and their routing and timing state | |
| region | Mapped range of pages | |
| grant | Revocable right to a region or device | |
| capability | Authority to perform an operation | |
| epoch | Counter invalidating earlier grants or memberships | |
| generation | Counter distinguishing successive uses of an ID | |
| byte_ring | Byte buffer with one RingWriter and one or more RingReader views | lane lanes |
| head | Position through which the writer has published bytes | |
| cursor | Reader's acknowledged position | |
| doorbell | Wakeup hint. Readiness comes from the shared state | |
| rpc_endpoint | One side of a request/reply exchange with one message outstanding per direction | mailbox mailboxes |
| stream | Duplex byte connection over two rings | |
| connection_index | Selects a parallel stream between two peers | |
| message | Framed unit on a ring | |
| guest_phys | Physical address interpreted by a guest or EPT | |
| host_phys | Physical address of backing memory on the host | |
| guest_virt | Address translated by a guest page table | |
| index | Position in a named collection. Name the collection or the entry | slot* |

Use singular noun phrases for public types and plural names or Table or Set
for collections. Name a file for its main type or job in snake_case. Keep
workload names in workload recipes. Describe roles by capability, independent
of launch order. Use lifecycle enums for mutually exclusive states.

Start functions with verbs, predicates with is_, has_ or can_, and conversions
with to_, from_ or as_. Pair publish/observe, reserve/commit, map/unmap,
grant/revoke and open/close. Put units last, as in RING_BYTES or TIMEOUT_NS.

Use distinct types at boundaries. VmId, VcpuId, ContainerId, ProcessId,
ThreadId and Fd name different identities. GuestPhys, HostPhys and GuestVirt
distinguish address spaces. A Generation<T> belongs to one kind of identity.
These are naming conventions while conversion of older integer APIs continues.
