# Runtime deployment acceptance test

This is the completion criterion for **Boot once**. The current system still
builds workload data into the boot configuration.

1. Build a single base image without an application, application filesystem,
   deployment configuration or access to an OCI registry. Record its digest
   and boot it once. Keep the same monitor and resource manager running
   throughout the test.
2. Choose two different OCI images after boot. Import by digest, reject a
   corrupted layer without consuming a grant, and launch the first image.
   Supply the command, environment, working directory, mounts, service names,
   network grants, ports and budgets in the runtime request. Launch the
   default HTTP demo through this same interface.
3. Run two deployments with identical internal names and ports. Check that
   writes and lookups stay local. Stop one with a pending request and a
   parked vCPU. The survivor must continue serving its own data.
4. Reuse the released capacity for the other image. Repeat beyond the
   number of simultaneously available VM identities. Check that old handles
   fail, stale notifications cannot wake a new occupant, and a new occupant
   sees no previous memory, descriptors, requests or writable files.
   Verify page pool, VMCS, vCPU, endpoint and queue availability returns
   to baseline after the final stop.
5. Verify the boot identity and base image digest are unchanged. Exercise
   run, ps, inspect, logs and stop without a build tool on the control path.

## Removal checklist

Remove each superseded path as its callers migrate. Check Docker stages,
hardware and QEMU launchers, demos, benchmarks, test fixtures and docs.

- Replace generated workload Rust, embedded application binaries, and
  pre-boot workload file binding with runtime image import and indexing.
- Replace per-program launch generators and compiled deployment settings
  with one request decoder. Remove build arguments for workload selection,
  budgets, network identity, topology and launch order.
- Remove compile-time deployment fallback branches and their tests. Carry
  their behavior checks forward against the runtime interface. A missing
  request leaves an idle base system.
- Keep compilation of the trusted base and its hardware interfaces separate
  from deployment. No demo or diagnostic should require a workload-specific
  monitor rebuild.
