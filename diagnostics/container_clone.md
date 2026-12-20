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
