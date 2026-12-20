# Peer IPC

How protection domains share memory for peer IPC: page ownership rules,
stream byte rings, grants and the source files that implement them.

## Ownership

For control words and byte ring payloads, exactly one protection domain can write
each byte. A writer serializes all its own vCPUs. Readers get read-only EPT
mappings, including through aliases. Group fields by writer on 4 KiB pages.
A cache line per hot position reduces contention but cannot enforce ownership.
Two VMs may share a page for reading. They cannot each own writable fields
on that page. Explicit application data shared writable by several processes
(e.g. MAP_SHARED) carries no trusted IPC metadata.

Each local stream connection has two dedicated 4 KiB pages. Each service
writes one page and reads the other. Its page holds 2 KiB of outgoing
bytes, the publication position and the acknowledgment for incoming bytes.
Each service has a separate control page for its connection flags.
A generation bit coordinates reuse within the service grant. It cannot authorize a new grant.

Each service pair defaults to one connection per event descriptor, bounded
by the shared pages left after RPC allocation divided across all grants.
`EXTRA_STREAM_CONNECTIONS` explicitly budgets connections beyond the first. Both endpoints must use the same layout.
Writes can return partial progress. A private client with two upstreams
can use every byte ring on both grants concurrently.

Exact address and port grants on private streams connect the two service
VMs directly. An exact grant takes precedence over a service-local loopback
listener. Other loopback ports stay local. The local TCP fallback in `sockets.rs` handles packets addressed
to the service itself. Applications still enter the monitor for socket I/O.
They have no direct mapping of the other container’s stream pages.

## Progress under backpressure

* Watch publication and acknowledgment counters when deciding whether to
  retry blocked stream operations. A reader can drain a byte ring and a peer
  can refill it between sweeps. Both samples say “readable” even though a
  second reader needs another turn. The same holds for writers and space.

* A service owns its state and never waits synchronously for a caller.
  Its round-robin sweep visits each endpoint at most once. A full reply
  byte ring leaves the next request queued. If credit disappears after a call
  commits, that endpoint retains the result in its existing payload buffer.
  Only delivery is retried. A different caller can still close a descriptor
  or supply the bytes needed to unblock a read.
* Receive progress must be independent of send progress. Services drain
  full incoming byte rings into private socket storage even while local writers
  are blocked. A direct guest kernel implementation must preserve this property
  when a thread sleeps. Never hold a lock, queue claim or sole service
  thread across a wait for another peer.
* Finite storage cannot guarantee that two applications can both finish
  arbitrary blocking writes before either reads. Protocols that need that
  guarantee must negotiate a bounded request size with reserved receive
  space, or allow concurrent reads and partial writes. Adding queue depth
  alone only moves the point at which both writers can block.

## Byte rings and doorbells

One writer publishes bytes to a fixed, nonempty set of readers. Each
reader publishes its own acknowledgment. The writer snapshots its published position
and each acknowledgment once and uses the least remaining room. A slow or
dishonest reader can stall that byte ring. An independent byte ring per writer
keeps other senders independent. Request and reply use opposite byte rings.

RPC endpoints use a one-frame byte ring in each direction for service calls,
replies and Ethernet packets. The counter counts frames. One publication
covers the payload, length and reset of the cancellation marker. The reader
checks the counter and length before copying, then acknowledges the sampled
counter even on a malformed frame. A sender cannot reuse the buffer before
that acknowledgment. Direction-specific size checks stay in the endpoint.

Private Ethernet peers acknowledge incoming frames before retrying a
blocked send. Each link holds one private snapshot until it can dispatch
the frame. This lets both peers drain full byte rings simultaneously. When
the region closes, the link drops queued input and pending output.

Stream positions wrap at 2^32. Pipes use the same byte rings inside the service,
where descriptor operations serialize access. For a non-power-of-two pipe
capacity, positions wrap at twice the capacity and larger positions are invalid.
Pipe writes publish the entire request or leave the ring untouched.
Reject a wrapping distance greater than capacity before indexing. A producer
writes atomic bytes relaxed, then publishes its published position with release ordering.
A consumer acquires that position, copies bytes into private storage, then
acknowledges with release ordering unless peeking. The producer acquires
acknowledgments before reuse. Parse only the private copy. A compromised
writer can change payload bytes during a copy, so even a bounded copy has
no integrity guarantee. No peer value supplies a pointer or a grant.

The position itself is a single-writer event. A running peer polls it without
an exit. Notifications are hints. Always recheck the predicate, including
closure, after a wake. A position wrapping to an earlier value cannot hide a
full lap from a conforming paused reader because its acknowledgment bounds
the producer.

## Idle CPUs and polling guests

The driver and service poll through 32 empty passes after progress. They then
yield until a notification or the next millisecond tick. A quiet guest parks
again after one rescan. This bounds the wait for another poll when DMA or
a stream position advances without an explicit notification.

Secondary CPUs sample the wake generation before scanning runnable queues. On
CPUs with MONITOR/MWAIT they arm the monitor and recheck the generation before
sleeping. The generation occupies its own 128-byte block so parking one vCPU
doesn't wake other CPUs just by changing a neighboring bit.

CPU zero still polls the clock and wakes the pool every millisecond.
CPUs without MONITOR/MWAIT still spin. Eliminating background CPU use
requires a hardware wake source for incoming packets and timer deadlines.

## Socket reply recovery

Before parking, the vCPU owner publishes its endpoint in a dedicated cache
line. When the boot CPU can run that vCPU, it checks the reply position
during queue selection. The service publishes the reply without a CPUID
exit. Other placements arm a doorbell because their CPUs can enter MWAIT.
The timer also checks each parked position without locking the thread group.
Only an unread reply warrants taking the lock to confirm the thread still
owns the pending request. A stale hint cannot authorize delivery. The timer
never consumes a reply, and the next tick retries a missed notification.

## Static region lifetime

Each private pair also shares one monitor-owned control page. Only the
participating network and file services map it, read-only through EPT. The low 32 bits
of one atomic word hold membership, the high 32 bits the generation. Both members
start live at generation one. A service retirement clears its bit and increments
the generation in one operation. Duplicate exits do nothing. Membership can only
shrink, so the generation cannot wrap. Local streams check for the original pair
before and after copying. A reader that observes closure discards the copy
without advancing its position. Departure ends every byte ring, even with unread data.
An ordinary stream shutdown still allows draining. These pages stay reserved
for the boot. Closing a pair does not withdraw its translations.

For static broadcasts, member zero writes and member i+1 owns reader
position i. Each publish snapshots membership once and computes free space
from surviving readers. Departure can delay a racing write by one attempt.
A missing producer or last reader closes publication. This helper assumes
pinned pages and does not provide dynamic revocation.

## Dynamic membership and parking (target contract)

The monitor owns a separate read-only-to-members control page with membership,
a nonrepeating generation and terminal state. Bind rights to region, generation, member
identity and page set. Validate the grant and its rights on join, leave,
transfer and revoke. Serialize changes, quiesce affected peers, withdraw stale
translations on every relevant CPU, then release-publish the next generation
and notify waiters. Reject stale handles and retire on generation exhaustion.
A device grant also requires DMA quiescence and VT-d invalidation before
reassignment. Never repurpose a page until access has ended and it is scrubbed.

On member death, revoke its grant and close affected byte rings from the monitor
control page. Readers acquire the generation and closure before and after copying,
discard on change, and never consult a dead peer for a final length. Graceful
stream shutdown instead release-publishes EOF after the last data, which
readers can drain. Do not infer death from a peer-written shutdown flag.

For parking, spin briefly, arm a receiver-owned wait word, then recheck the
event and generation before sleeping. The sender publishes before checking the
wait word. Use a sequentially consistent store/load handshake on both sides
or an equivalent full barrier. Release/acquire on different words alone
does not prevent a lost wake. The monitor must serialize queueing with wake
delivery. A receiver with multiple senders needs a separate signal per writer
or a monitor-owned aggregate. The existing socket wake path remains separate.

The byte ring implementation supports multiple readers. Local streams use one
reader per direction. Dynamic region membership, shared parking, device
grants, pipelined RPC and direct application byte rings are future work.

### File timestamps

The monitor copies the vDSO wall clock into endpoint zero of each service
bank when it advances timers. Services see millisecond wall time even
without a pending poll. A service samples it on request receipt and uses
a local nanosecond counter to distinguish edits in the same tick. This
metadata is advisory. A missing wall clock leaves only the local counter.
Timeouts continue to use the separate monotonic clock.

### Host checks

From `ipc/loom_models` inside the build container, run
`RUSTFLAGS="--cfg loom" cargo test --locked --test ordering` to model
byte and frame publication, position wrap, buffer reuse and parking races. Mount
`monitor` alongside `ipc` for the doorbell model. Only the models use Loom
atomics. The OS has no dependency on the checks crate.

The cargo-fuzz target can also run directly with stable Rust and libFuzzer.

```sh
cargo rustc --locked --features libfuzzer-sys --bin records -- \
  -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3 \
  -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
  -Cllvm-args=-sanitizer-coverage-pc-table
target/debug/records -runs=100000 -max_len=512
```

The input drives whole writes, partial broadcasts, independent reads and
writer and reader departure against two reference queues. A departed reader can leave
unread bytes behind. Only surviving readers limit the next broadcast.
The framing belongs to the test driver. The byte ring carries bytes.

## Files

- [lib.rs](lib.rs) — Exports the shared transport primitives.
- [guest_layout.rs](../abi/guest_layout.rs) defines guest addresses, role assignments and IPC budgets.
- [guest_memory_layout.rs](guest_memory_layout.rs) defines the shared pages.
- [vcpu_doorbells.rs](vcpu_doorbells.rs) tracks pending wakes and parked vCPUs.
- [byte_ring.rs](byte_ring.rs): owned ByteRing storage for pipes and borrowed ring views for shared pages.
- [pipe_queue.rs](pipe_queue.rs) implements pipe reads, atomic writes and poll readiness. The service still owns descriptor lifetimes across processes in separate VMs.
- [byte_ring_fuzz.rs](byte_ring/byte_ring_fuzz.rs): randomised tests of byte rings against hostile positions and peers.
- [local_stream.rs](guest_memory_layout/local_stream.rs): local stream sockets on per-connection page pairs.
- [stream_read_ahead.rs](guest_memory_layout/stream_read_ahead.rs): per-socket read-ahead buffer draining stream byte rings.
- [package_table.rs](guest_memory_layout/package_table.rs): per-process package-file descriptor tables in reply pages.
- [reply_wait.rs](reply_wait.rs): arm and recheck for RPC replies and bounded service waits.
- [rpc_endpoint.rs](guest_memory_layout/rpc_endpoint.rs): RPC endpoint over a byte ring pair.
- [service_request_encoding.rs](service_request_encoding.rs): wire format for syscalls forwarded to the service.
- [shared_memory_mappings.rs](../guest_build/shared_memory_mappings.rs): linker-placed statics naming the shared pages per role.
- [shared_region.rs](shared_region.rs): membership/generation control for static shared regions and broadcast byte rings.
- [unprivileged_identity.rs](../abi/unprivileged_identity.rs): the single unprivileged uid/gid used by guest kernel and service.
- [loom_models/](loom_models/README.md): Loom ordering models and a record fuzzer for these files.
