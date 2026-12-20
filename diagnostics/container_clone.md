# Container clone acceptance test

This is a target. The checker consumes measurements and cannot produce a
clone. A restart from the same boot image does not qualify.

Import an OCI image at runtime. For a cold request start with no template,
initialize the application to its explicit ready point, freeze it and clone
it. For warm requests reuse that immutable template and pre-cleared VM
resources. Keep image digest, configuration, budget, CPU placement and
request payload fixed. Record them alongside the results. Use one host
monotonic nanosecond clock across CPUs, independent of guest time.

1. Quiesce every template vCPU and outstanding I/O. Exclude live device
   queues, IPC bindings and external connections. Fence writable translations
   once before sharing pages. Retain the template while clones reference it.
2. Give each clone private writable state, fresh grants and its own budget.
   Write different bytes to the same virtual address and file in two clones.
   Check their isolation and verify a later clone sees the original data.
3. Refresh virtual time and inject fresh entropy before resuming user code.
   A generation identifies a clone but supplies no randomness. Require a
   resume hook for runtimes caching random state. Exclude templates with
   per-instance secrets or unrefreshable state. Clones retain the template's
   address layout, so assume no independent ASLR between siblings.
4. Record every request, including failures. Timestamp receipt before
   decoding, first ring-3 instruction after resume, and first valid reply.
   Measure the first instruction with a guest probe at the resume point.
   VM entry alone cannot establish that user code ran. Count private page
   copies caused by writes through the first reply.
5. Run at least one cold request and 100 warm requests per series. Pass the
   expected total independently so missing replies fail the run. The warm
   first-instruction p99 must be below 1,000,000 ns. Report first-response
   latency separately to expose work deferred into the first request.

Use one JSON object per request in a JSON Lines file, for example

    {"id":1,"mode":"cold","received_ns":500,"user_ns":1100500,"response_ns":1700500,"cow_faults":12}

Run `python3 diagnostics/container_clone.py samples.jsonl --expected 101`.
Run each workload separately. The checker verifies sample completeness,
ordering and the latency budget. Isolation and resume checks require the
live workload.

## Request boundary

The [resource manager decoder](../resource_manager/launch_request.rs) accepts
a single JSON object. To prepare a template, send the same request as for
an ordinary run with the source key changed from `run` to `freeze_when_ready`.
The digest below illustrates the format.

    {"source":{"freeze_when_ready":"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},"budget":{"memory_pages":4096,"writable_pages":64,"vcpus":1}}

Only after the freeze and translation fences succeed may the manager publish
a template reference. A clone request using an example reference looks like

    {"source":{"clone":{"id":0,"generation":7}},"budget":{"memory_pages":4096,"writable_pages":64,"vcpus":1}}

The decoder checks structure only. Before admitting a clone, resolve the
reference in the caller's namespace, check the generation and frozen state,
and pin the template until the last shared page is released. Reject stale
references and insufficient budgets before dispatch. Charge writable storage
separately from guest RAM. Replenish clean VM resources during teardown,
after revocation and scrubbing. Never assign a partially scrubbed resource.
