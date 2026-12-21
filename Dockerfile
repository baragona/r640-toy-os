# SPDX-License-Identifier: GPL-2.0-only
# Multi-stage build of the bootable toy image: compiles the monitor, guest kernel and
# workload payloads, with test-image, production-check and production targets.
FROM scratch AS loopback-payload
FROM scratch AS second-payload
FROM scratch AS peer-payload
FROM scratch AS linux-payload
FROM --platform=$BUILDPLATFORM rust:1.95.0-bookworm@sha256:6258907abe69656e41cd992e0b705cdcfabcbbe3db374f92ed2d47121282d4a1 AS http-build
RUN rustup component add clippy && rustup target add x86_64-unknown-uefi x86_64-unknown-none x86_64-unknown-linux-musl
WORKDIR /src
COPY Cargo.toml Cargo.lock clippy.toml ./
COPY abi ./abi
COPY workloads ./workloads
COPY guest_kernel ./guest_kernel
COPY linux_abi ./linux_abi
RUN workloads/musl_http_server/build_musl_http_server.sh /tmp/linux

FROM scratch AS musl-http
COPY --from=http-build /tmp/linux/httpd /httpd
ENTRYPOINT ["/httpd"]

FROM http-build AS build
ENV RUST_MIN_STACK=16777216
COPY ipc ./ipc
COPY guest_build ./guest_build
COPY services ./services
COPY drivers ./drivers
COPY demo_guests ./demo_guests
COPY resource_manager ./resource_manager
COPY monitor ./monitor
COPY --from=linux-payload / /tmp/extra-linux/
ARG PEER_EXECUTABLE
ARG LINUX_EXECUTABLE=
ARG LINUX_MODE=arithmetic
ARG LINUX_PREFORK_MIB=128
ARG RUNTIME_EPT_LEAF_MIB
ARG PRIMARY_MEMORY_MIB
ARG LINUX_RESTART_ON_TEMPFAIL=0
ARG LINUX_EXEC_CHILD
ARG CONTAINER_EXEC_AFTER_LISTEN=0
ARG CONTAINER_START_TOGETHER=0
ARG CONTAINER_WAIT_FOR_PEER=0
ARG LINUX_EXEC_THREADS=1
ARG PRIMARY_THREADS=4
ARG PEER_THREADS=4
ARG PRIMARY_FORK=0
ARG PRIMARY_FORK_THREADS
ARG PEER_FORK=0
ARG SECOND_STREAM_FORK=0
ARG LOOPBACK_FORK=0
ARG PACKAGE_DESCRIPTIONS
ARG EXTRA_STREAM_CONNECTIONS
ARG INITIAL_STACK_PAGES
ARG SPARSE_RUNS
ARG PIPE_BUFFERS
ARG LOCAL_SOCKET_BYTES
ARG LOCAL_STREAM_BUFFERS
ARG UNIX_SOCKET_NAMES
ARG SHARED_MEMORY_PAGES
ARG SHARED_ANON_FRAMES
ARG SHARED_FILE_PAGES
ARG EVENT_OBJECTS
ARG EVENT_DESCRIPTORS
ARG LINUX_CORE_THREADS=1
ARG LINUX_THREAD_POOL
ARG LINUX_WORKER_VCPUS=1
ARG WORKLOAD_TMPFS_SLOTS
ARG WORKLOAD_TMPFS_DIRS
ARG WORKLOAD_TMPFS_PATH_BYTES
ARG WORKLOAD_TMPFS_PATH
ARG WORKLOAD_TMPFS_MIB
ARG PEER_TMPFS_MIB
ARG PEER_TMPFS_SLOTS
ARG PEER_TMPFS_DIRS
ARG PEER_TMPFS_PATH
ARG PEER_RUNTIME_DIR
ARG LINUX_RUNTIME_FILE
ARG PRIVATE_PAIR_COPY=0
ARG SECOND_STREAM_EXECUTABLE
ARG SECOND_STREAM_IPV4
ARG SECOND_STREAM_PORT
ARG PEER_IPV4
ARG WORKLOAD_NETWORK=lan
ARG PRIVATE_STREAM=0
ARG STREAM_TARGET_IPV4
ARG LOOPBACK_EXECUTABLE
ARG SECOND_STREAM_THREADS=4
ARG LOOPBACK_THREADS=4
ARG LOOPBACK_TMPFS_PATH
ARG LOOPBACK_TMPFS_MIB
ARG LOOPBACK_TMPFS_SLOTS
ARG LOOPBACK_TMPFS_DIRS
ARG REQUEST_HANDLER_PORT=80
ARG LINUX_LISTEN_PORT=8080
ARG PEER_LISTEN_PORT
ARG LINUX_BIND=10.0.2.15
ARG MONITOR_SERIAL=0
ARG DIAGNOSTIC_CLOCK_DIVISOR=1
ARG LINUX_DIAGNOSTIC=0
ARG SYSCALL_EXITS=0
ARG CHECK_GUEST_TABLES=0
ARG SOCKET_FUZZ_SEED=a911c63526b3da1f
ARG SOCKET_FUZZ_ROUNDS=16000
ARG SMP_CORES=
ARG VM_CPU_MASKS
ARG WORKER_CPU_MASKS
ARG VM_VCPUS
ARG VM_QUANTA
ARG APP_FAULT_TEST=0
ARG TOY_GATEWAY=0x0a000202
ARG TOY_IPV4=0x0a00020f
ENV GUEST_KERNEL_IMAGE=/tmp/linux/guest_kernel.bin
ENV CARGO_TARGET_X86_64_UNKNOWN_UEFI_RUSTFLAGS="-C force-frame-pointers=yes -C link-arg=/timestamp:0"
RUN --mount=from=loopback-payload,target=/tmp/loopback-payload --mount=from=second-payload,target=/tmp/second-payload --mount=from=peer-payload,target=/tmp/peer-payload --mount=type=tmpfs,target=/run/monitor-tests --mount=type=secret,id=tls_identity --mount=type=secret,id=tls_ca \
    if [ -z "$LINUX_EXECUTABLE" ] && [ "$WORKLOAD_NETWORK" != private ]; then export LINUX_EXECUTABLE=httpd; fi && \
    if [ "$LINUX_MODE" = container ] && [ -z "$LINUX_EXEC_CHILD" ] && [ -s "/tmp/extra-linux/$LINUX_EXECUTABLE.path" ]; then export LINUX_EXEC_CHILD="$(cat "/tmp/extra-linux/$LINUX_EXECUTABLE.path")"; fi && \
    export SHELL_ELF=/tmp/shell.elf AUTHORIZED_KEYS=/tmp/authorized_keys && touch "$SHELL_ELF" "$AUTHORIZED_KEYS" && \
    if [ "$LINUX_EXECUTABLE" = dropbearmulti ]; then cp /tmp/extra-linux/bash "$SHELL_ELF" && cp /tmp/extra-linux/authorized_keys "$AUTHORIZED_KEYS" && test -s "$AUTHORIZED_KEYS"; fi && \
    export TLS_IDENTITY=/dev/null TLS_CA=/dev/null && \
    case "$LINUX_MODE" in tls-server) export TLS_IDENTITY=/run/secrets/tls_identity && test -s "$TLS_IDENTITY";; tls-client*) export TLS_CA=/run/secrets/tls_ca && test -s "$TLS_CA";; esac && \
    . ./workloads/launch_profile.sh && \
    export CONTAINER_EXEC_REQUEST=/tmp/container-exec-request WORKLOAD_FILES=/tmp/workload-files.rs && python3 workloads/embed_workload_files.py /tmp/extra-linux "$WORKLOAD_FILES" "$LINUX_EXECUTABLE" && \
    peer_test= && if [ -n "$PEER_EXECUTABLE" ]; then \
        test "$PEER_EXECUTABLE" = "$(basename -- "$PEER_EXECUTABLE")" && \
        test -f "/tmp/peer-payload/$PEER_EXECUTABLE" && \
        env -u CONTAINER_EXEC_REQUEST -u LINUX_EXEC_CHILD IMAGE_LAUNCH_REQUEST=/tmp/peer-launch python3 workloads/embed_workload_files.py /tmp/peer-payload /tmp/peer-files.rs "$PEER_EXECUTABLE" && \
        export PEER_LAUNCH=/tmp/peer-launch PEER_IMAGE_FILES=/tmp/peer-files.rs PEER_PROGRAM="/tmp/peer-payload/$PEER_EXECUTABLE" && peer_test=--cfg=peer_image_test; \
    fi && \
    if [ -n "$SECOND_STREAM_EXECUTABLE" ]; then \
        test "$SECOND_STREAM_EXECUTABLE" = "$(basename -- "$SECOND_STREAM_EXECUTABLE")" && \
        test -f "/tmp/second-payload/$SECOND_STREAM_EXECUTABLE" && \
        env -u CONTAINER_EXEC_REQUEST -u LINUX_EXEC_CHILD IMAGE_LAUNCH_REQUEST=/tmp/second-launch python3 workloads/embed_workload_files.py /tmp/second-payload /tmp/second-files.rs "$SECOND_STREAM_EXECUTABLE" && \
        export SECOND_STREAM_IMAGE_FILES=/tmp/second-files.rs SECOND_STREAM_PROGRAM="/tmp/second-payload/$SECOND_STREAM_EXECUTABLE" && peer_test="$peer_test --cfg=upstream_link_test"; \
    fi && \
    if [ -n "$LOOPBACK_EXECUTABLE" ]; then \
        test "$LOOPBACK_EXECUTABLE" = "$(basename -- "$LOOPBACK_EXECUTABLE")" && \
        test -f "/tmp/loopback-payload/$LOOPBACK_EXECUTABLE" && \
        env -u CONTAINER_EXEC_REQUEST -u LINUX_EXEC_CHILD IMAGE_LAUNCH_REQUEST=/tmp/loopback-launch python3 workloads/embed_workload_files.py /tmp/loopback-payload /tmp/loopback-files.rs "$LOOPBACK_EXECUTABLE" && \
        export LOOPBACK_IMAGE_FILES=/tmp/loopback-files.rs LOOPBACK_PROGRAM="/tmp/loopback-payload/$LOOPBACK_EXECUTABLE"; \
    fi && \
    if [ "$LINUX_EXECUTABLE" = node ] || [ "$LINUX_MODE" = jit ]; then export RESERVE_JIT_RANGE=1; fi && \
    guest_kernel/build_guest_kernel.sh /tmp/linux && TOY_IPV4=$TOY_IPV4 guest_build/build_guests.sh /tmp/guests && export GUEST_DIR=/tmp/guests LINUX_HTTPD=/tmp/linux/httpd && \
    if [ -n "$LINUX_EXECUTABLE" ] && [ "$LINUX_EXECUTABLE" != httpd ]; then export LINUX_HTTPD="/tmp/extra-linux/$LINUX_EXECUTABLE"; fi && \
    for auxiliary in "" stream-writer; do \
        ( unset LAUNCH_BRIDGE_PORT LAUNCH_RESTART_STATUS; \
        if [ -n "$auxiliary" ]; then export LAUNCH_BRIDGE_PORT=9123; fi; \
        env -u LAUNCH_EXEC -u STORAGE_BARRIER -u WORKLOAD_NETWORK \
            -u PRIMARY_FORK -u PRIMARY_FORK_THREADS -u PEER_FORK -u SECOND_STREAM_FORK -u LOOPBACK_FORK \
            -u LOOPBACK_IMAGE_FILES -u STREAM_CONNECT_IPV4 -u STREAM_LISTEN_IPV4 -u PRIVATE_PAIR_COPY -u SECOND_STREAM_IMAGE_FILES -u SECOND_STREAM_IPV4 LINUX_WORKER_VCPUS=1 LINUX_THREAD_POOL= LINUX_EXEC_CHILD= LINUX_EXEC_THREADS=1 LINUX_CORE_THREADS=1 IMAGE_CONTAINER=0 AUXILIARY_GRANT="$auxiliary" sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs -o /tmp/socket-check && /tmp/socket-check ) || exit 1; \
    done && \
    if [ "$LINUX_MODE" = container ]; then \
        . ./workloads/stream_grants.sh && export STREAM_PEER_IPV4="${PEER_IPV4:-}" && \
        for grant in $(if [ -n "${STREAM_TARGET_IPV4:-}" ]; then echo accept connect; else echo pair; fi); do \
            if [ "$grant" = connect ]; then export STREAM_PEER_IPV4="$TOY_IPV4" TOY_IPV4="$PEER_IPV4"; unset SECOND_STREAM_IPV4 SECOND_STREAM_PORT; fi; \
            grant_streams "$grant" || exit 1; \
            port=$PEER_LISTEN_PORT; if [ "$grant" = connect ]; then port=$LINUX_LISTEN_PORT; fi; \
            STREAM_PEER_PORT="$port" sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs -o /tmp/container-socket-check && /tmp/container-socket-check || exit 1; \
        done; \
    fi && \
    TMPDIR=/run/monitor-tests sh guest_build/host_test.sh -C opt-level=2 -C debug-assertions=yes -C overflow-checks=yes $peer_test --test monitor/monitor_tests.rs -o /run/monitor-tests/check && RUST_MIN_STACK=16777216 /run/monitor-tests/check && rm /run/monitor-tests/check && \
    if [ -z "$LINUX_EXECUTABLE" ]; then export LINUX_HTTPD=/tmp/no-application && touch "$LINUX_HTTPD"; fi && \
    python3 guest_build/lint_budget.py monitor --locked --release --target x86_64-unknown-uefi && \
    cargo build --locked --release --target x86_64-unknown-uefi && \
    mkdir /tmp/selected-linux && if [ -s "$LINUX_HTTPD" ]; then cp "$LINUX_HTTPD" /tmp/selected-linux/; fi && \
    for image in workload peer second loopback; do \
        name="$image"; if [ "$name" = workload ]; then name=toy; fi; \
        if [ -f "/tmp/$image-files.bin" ]; then mv "/tmp/$image-files.bin" "/tmp/selected-linux/$name.bin" || exit 1; fi; \
    done

FROM scratch AS test-image
COPY --from=build /src/target/x86_64-unknown-uefi/release/toy.efi /
COPY --from=build /tmp/selected-linux/ /

FROM build AS production-check
RUN python3 guest_build/lint_budget.py report >/tmp/lint-report.json && test "$SYSCALL_EXITS" = 0 && test "$MONITOR_SERIAL" = 0 && test "$DIAGNOSTIC_CLOCK_DIVISOR" = 1 && test "$CHECK_GUEST_TABLES" = 0 && test "$LINUX_DIAGNOSTIC" = 0 && test "$APP_FAULT_TEST" = 0

# Compare like-for-like deployments. Custom image budgets change generated code.
FROM production-check AS lint-check
RUN --mount=type=bind,source=guest_build/lint_budget.json,target=/tmp/budget.json python3 guest_build/lint_budget.py check /tmp/budget.json

FROM scratch AS lint-report
COPY --from=production-check /tmp/lint-report.json /

# Independent of the deployment image. Keep model-checker dependencies out of it.
FROM http-build AS local-check
ENV RUST_MIN_STACK=16777216
ENV CARGO_BUILD_JOBS=1 RUST_TEST_THREADS=1
COPY ipc ./ipc
RUN cd ipc/loom_models && RUSTFLAGS='--cfg loom' cargo test --locked --release && \
    cargo rustc --locked --features libfuzzer-sys --bin records -- \
      -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3 \
      -Cllvm-args=-sanitizer-coverage-inline-8bit-counters \
      -Cllvm-args=-sanitizer-coverage-pc-table && \
    target/debug/records -seed=1 -runs=100000 -max_len=512
RUN --mount=type=bind,target=/checkout cd /checkout && \
    CARGO_TARGET_DIR=/tmp/import-check cargo test --locked -p resource-manager --lib && \
    python3 -B guest_build/test_workspace.py && \
    python3 -B -m unittest discover -s diagnostics && \
    python3 -B -m unittest discover -s workloads

# Exercise the loopback client and the listener with two outbound grants.
RUN --mount=type=bind,target=/checkout cd /checkout && \
    mkdir /tmp/empty && python3 workloads/embed_workload_files.py /tmp/empty /tmp/package.rs httpd && \
    export WORKLOAD_FILES=/tmp/package.rs LAUNCH_EXEC=1 LINUX_EXECUTABLE=httpd LINUX_EXEC_CHILD=/bin/true \
    IMAGE_CONTAINER=1 LINUX_MODE=container LINUX_WORKER_VCPUS=1 LINUX_EXEC_THREADS=1 LINUX_CORE_THREADS=1 \
    TOY_IPV4=0x0a4e0002 TOY_GATEWAY=0x0a4e0001 WORKLOAD_NETWORK=private \
    PRIVATE_STREAM=1 STREAM_PEER_IPV4=0x0a4e0003 STREAM_PEER_PORT=8000 \
    EXTRA_STREAM_CONNECTIONS=11 \
    TLS_IDENTITY=/dev/null TLS_CA=/dev/null AUTHORIZED_KEYS=/dev/null && \
    STREAM_CONNECT_IPV4=0x7f000001 sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/loopback-check && /tmp/loopback-check --test-threads=1 && \
    STREAM_LISTEN_IPV4=0x0a4e0002 sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/bind-check && /tmp/bind-check --test-threads=1 && \
    STREAM_LISTEN_IPV4=0x0a4e0002 STREAM_CONNECT_IPV4=0x0a4e0003 sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/pair-check && /tmp/pair-check --test-threads=1 && \
    STREAM_CONNECT_IPV4=0x0a4e0003 sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/address-check && /tmp/address-check --test-threads=1 && \
    EVENT_DESCRIPTORS=1024 LOCAL_STREAM_BUFFERS=16 PIPE_BUFFERS=16 \
    sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/descriptor-check && RUST_MIN_STACK=16777216 /tmp/descriptor-check default_pool_covers_independent_process_tables open_description_pool_recycles_after_a_child_drops_its_table && \
    PRIMARY_FORK=12 EVENT_DESCRIPTORS=48 LOCAL_STREAM_BUFFERS=96 PIPE_BUFFERS=16 LOCAL_SOCKET_BYTES=1968 \
    sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/process-check && RUST_MIN_STACK=16777216 /tmp/process-check default_pool_covers_independent_process_tables && \
    EVENT_DESCRIPTORS=48 EVENT_OBJECTS=128 STREAM_CONNECT_IPV4=0x7f000001 SECOND_STREAM_IPV4=0x0a4e0004 SECOND_STREAM_PORT=8001 \
    SECOND_STREAM_IMAGE_FILES=/tmp/package.rs LOOPBACK_IMAGE_FILES=/tmp/package.rs \
    sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/client-check && /tmp/client-check --test-threads=1 && \
    EVENT_DESCRIPTORS=96 EVENT_OBJECTS=258 LOCAL_STREAM_BUFFERS=16 STREAM_LISTEN_IPV4=0x7f000001 STREAM_CONNECT_IPV4=0x0a4e0003 SECOND_STREAM_IPV4=0x0a4e0004 SECOND_STREAM_PORT=8001 \
    SECOND_STREAM_IMAGE_FILES=/tmp/package.rs LOOPBACK_IMAGE_FILES=/tmp/package.rs \
    sh guest_build/host_test.sh --cfg 'role="service"' --test services/network_and_file_service/socket_fuzz.rs \
      -o /tmp/listener-check && /tmp/listener-check --test-threads=1

FROM scratch AS production
COPY --from=production-check /src/target/x86_64-unknown-uefi/release/toy.efi /
COPY --from=production-check /tmp/selected-linux/ /
