# Peer IPC

## Ownership

For control words and lane payloads, exactly one protection domain can write
each byte. A writer serializes all its own vCPUs. Readers get read-only EPT
mappings, including through aliases. Group fields by writer on 4 KiB pages.
A cache line per hot cursor reduces contention but cannot enforce ownership.
Two VMs may share a page for reading. They cannot each own writable fields
on that page. Explicit application data shared writable by several processes
(e.g. MAP_SHARED) carries no trusted IPC metadata.

Local streams currently use two pages per pair of services. Each page holds
outgoing bytes, the publication cursor, the acknowledgment for incoming bytes
and connection flags for that endpoint. A connection generation bit is a
reuse handshake within a grant. It cannot authorize a new grant.

`EXTRA_STREAM_LANES` selects two through eight extra lanes per page pair.
With two through four extras each lane holds at least 512 bytes. With five
through eight each holds 256 bytes. Both endpoints must use the same layout.
Writes can return partial progress. A private client with two upstreams
can use every lane on both grants concurrently.

## Lane and event

One producer publishes bytes to a fixed, nonempty set of consumers. Each
consumer publishes its own acknowledgment. The producer snapshots its head
and each acknowledgment once and uses the least remaining room. A slow or
dishonest reader can stall that lane. An independent lane per producer
keeps other senders independent. Request and reply use opposite lanes.

Use wrapping u32 byte positions and a power-of-two capacity below 2^31.
Reject a wrapping distance greater than capacity before indexing. A producer
writes atomic bytes relaxed, then publishes its head with release ordering.
A consumer acquires that head, copies bytes into private storage, then
acknowledges with release ordering unless peeking. The producer acquires
acknowledgments before reuse. Parse only the private copy. A compromised
writer can change payload bytes during a copy, so even a bounded copy has
no integrity guarantee. No peer value supplies a pointer or a grant.

The cursor itself is a single-writer event. A running peer polls it without
an exit. Notifications are hints. Always recheck the predicate, including
closure, after a wake. A cursor wrapping to an earlier value cannot hide a
full lap from a conforming paused reader because its acknowledgment bounds
the producer.

## Region lifecycle and parking (target contract)

The monitor owns a separate read-only-to-members control page with membership,
a nonrepeating epoch and terminal state. Bind rights to region, epoch, member
identity and page set. Validate capability and rights on join, leave,
transfer and revoke. Serialize changes, quiesce affected peers, withdraw stale
translations on every relevant core, then release-publish the next epoch
and notify waiters. Reject stale handles and retire on epoch exhaustion.
A device grant also requires DMA quiescence and VT-d invalidation before
reassignment. Never repurpose a page until access has ended and it is scrubbed.

On member death, revoke its grant and close affected lanes from the monitor
control page. Readers acquire the epoch and closure before and after copying,
discard on change, and never consult a dead peer for a final length. Graceful
stream shutdown instead release-publishes EOF after the last data, which
readers can drain. Do not infer death from a peer-written shutdown flag.

For parking, spin briefly, arm a receiver-owned wait word, then recheck the
event and epoch before sleeping. The sender publishes before checking the
wait word. Use a sequentially consistent store/load handshake on both sides
or an equivalent full barrier. Release/acquire on different words alone
does not prevent a lost wake. The monitor must serialize queueing with wake
delivery. A receiver with multiple senders needs a separate signal per writer
or a monitor-owned aggregate. The existing socket wake path remains separate.

The lane implementation supports multiple readers. Local streams use one
reader per direction. Dynamic region membership, shared parking, device
grants and migration of pipes and service RPC are future work.
