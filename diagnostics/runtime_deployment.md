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
   Launch at least three containers from one digest using ordinary run
   requests. Share the immutable image bytes. Give each launch a separate
   writable layer, network grant and storage budget. Write different data to
   the same path in each, including a copy of an image file. Fill one
   container's quota and confirm the others can still write. Recreate it
   and check that the original image file is intact and temporary files
   are gone. Repeat with a shared network and verify the same isolation.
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
- Delete PRIVATE_PAIR_COPY and PAIR_COPY across packaging, resource
  management, RPC mappings and networking. Repeated launches of a digest
  must require no replica-specific code. Remove build-time tmpfs sizing and
  the dependency of writable storage isolation on WORKLOAD_NETWORK.
- Remove compile-time deployment fallback branches and their tests. Carry
  their behavior checks forward against the runtime interface. A missing
  request leaves an idle base system.
- Keep compilation of the trusted base and its hardware interfaces separate
  from deployment. No demo or diagnostic should require a workload-specific
  monitor rebuild.

## Prove the old path is gone

Before declaring the migration complete, build from a clean checkout with
the workload directory absent from the base build context. Boot with only
the base artifact on the boot medium. Verify that no application starts
until a request arrives. Run the HTTP demo and a multi-container deployment
against that same boot from a client without a compiler or Docker daemon.
Stop them, restart the base without requests and verify it stays idle.

Review the entire tracked tree, including test-only builds, for these
current entry points and their replacements.

| Current dependency | Removal criterion |
| --- | --- |
| Dockerfile and guest_build/build_guests.sh | No application arguments, generated application sources or per-peer service builds |
| workloads/embed_workload_files.py and workloads/launch_programs.py | No build-time launch generator or program selection, including default demos |
| abi/launch_config.rs and monitor/scheduler/domain_layout.rs | No compiled deployment settings or embedded application executables |
| Boot media and launch scripts | No automatic discovery of files.list, image-init or companion data at boot |
| Monitor tests, diagnostics and workload guides | Fixtures exercise runtime requests and all examples use the same deployment interface |

A base build may still embed the guest kernel and other trusted components.
A client may prepare OCI data offline. Neither operation may select which
applications the running system starts.

## Runtime templates

Use the same runtime launch request for an image digest or an immutable
template handle with a generation. Freeze a ready domain by explicit request.
Reserve the complete budget and fresh grants before publishing a clone.
Return a capacity error if the clean pool is empty. Charge scrubbing to
teardown and return resources to the pool only after fencing and clearing
them. See the [clone acceptance test](container_clone.md).
