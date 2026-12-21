#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Guest build script: validates deployment options, then builds the corresponding Cargo binary for each role
# (app, service, driver, responder, manager and optional peer services) into ELF images under the output directory.
set -eu
out=$1
. ./workloads/stream_grants.sh
if [ -n "${LOOPBACK_TMPFS_PATH:-}${LOOPBACK_TMPFS_MIB:-}" ]; then
    test -n "${LOOPBACK_IMAGE_FILES:-}" || { echo "loopback storage needs a loopback image" >&2; exit 1; }
fi
if [ -n "${STREAM_TARGET_IPV4:-}" ]; then
    case "$STREAM_TARGET_IPV4" in
        0x7f000001|"$TOY_IPV4") ;;
        *) echo "stream target must be the listening image address or localhost" >&2; exit 1 ;;
    esac
    test "${PRIVATE_STREAM:-0}" = 1 && test -n "${PEER_IMAGE_FILES:-}" || exit 1
    if [ -n "${SECOND_STREAM_IMAGE_FILES:-}" ] && [ "${PRIVATE_PAIR_COPY:-0}" != 1 ]; then
        test -s "${LOOPBACK_IMAGE_FILES:-}" || exit 1
    fi
fi
case "${CONTAINER_START_TOGETHER:-0}:${CONTAINER_WAIT_FOR_PEER:-0}" in
    0:0|1:0|0:1) ;;
    *) echo "select at most one private startup mode" >&2; exit 1 ;;
esac
if [ "${CONTAINER_START_TOGETHER:-0}" = 1 ] || [ "${CONTAINER_WAIT_FOR_PEER:-0}" = 1 ]; then
    if [ "${WORKLOAD_NETWORK:-}" != private ] || [ "${CONTAINER_EXEC_AFTER_LISTEN:-0}" != 0 ] || [ -s "${CONTAINER_EXEC_REQUEST:-/dev/null}" ]; then
        echo "client startup requires a private pair without an exec health check" >&2
        exit 1
    fi
elif [ "${WORKLOAD_NETWORK:-}" = private ] && [ -n "$LINUX_EXECUTABLE" ]; then
    if [ "${CONTAINER_EXEC_AFTER_LISTEN:-0}" != 1 ] || [ ! -s "${CONTAINER_EXEC_REQUEST:-/dev/null}" ]; then
        echo "private deployment requires a health check, concurrent startup or waiting for the peer" >&2
        exit 1
    fi
fi
mkdir -p "$out"
rustc --edition=2021 --crate-type rlib --crate-name toy_abi abi/lib.rs --out-dir "$out"
rustc --edition=2021 --extern toy_abi="$out/libtoy_abi.rlib" guest_build/print_guest_memory_layout.rs -o "$out/guest-memory-layout"
layout=$("$out/guest-memory-layout")
read -r ipc_base endpoints report_base large_stack library_base dma_base service_private diagnostic max_tmpfs_mib bytes_per_mib service_stack_bytes runtime_pairs <<EOF
$layout
EOF
rm "$out/guest-memory-layout"
# Each expression scopes the generated package to its own grant. The
# scheduler consumes the resulting array without naming the topology.
emit_image() {
    cat <<RUST
{
    #[allow(dead_code)]
    mod package { include!(concat!(env!("GUEST_DIR"), "/$2-process.rs")); }
    static FILESYSTEM: guest_memory::BootFilesystem = guest_memory::BootFilesystem::new(
        "$2.bin", package::PACKAGE_META, package::PAYLOAD_BYTES, package::FILES,
    );
    ProcessImage::new($1, &FILESYSTEM, package::EXECUTABLES,
        Some((package::LAUNCH_PACKET, package::EXECUTABLE_PATH)),
        include_bytes!(concat!(env!("GUEST_DIR"), "/$2-service.elf")))
},
RUST
}
images="app service driver responder manager"
if [ -n "${PEER_IMAGE_FILES:-}" ]; then images="$images peer-service"; fi
if [ -n "${SECOND_STREAM_IMAGE_FILES:-}${SECOND_STREAM_IPV4:-}${SECOND_STREAM_PORT:-}" ]; then
    test "${PRIVATE_STREAM:-0}" = 1 && test -n "${PEER_IMAGE_FILES:-}" && test -s "${SECOND_STREAM_IMAGE_FILES:-}" || exit 1
    test -s "${SECOND_STREAM_PROGRAM:-}" && test -n "${SECOND_STREAM_PORT:-}" || exit 1
    if [ "${PRIVATE_PAIR_COPY:-0}" = 1 ]; then
        test "$PEER_IPV4" = "$SECOND_STREAM_IPV4" && test "$PEER_LISTEN_PORT" = "$SECOND_STREAM_PORT" &&
            test "${CONTAINER_EXEC_AFTER_LISTEN:-0}" = 1 || exit 1
    else
        python3 - "$TOY_IPV4" "$PEER_IPV4" "$SECOND_STREAM_IPV4" <<'PYNET'
import sys
hosts = {int(ip, 16) for ip in sys.argv[1:]}
if len(hosts) != 3 or len({ip >> 8 for ip in hosts}) != 1 or any(ip & 255 in (0, 255) for ip in hosts):
    sys.exit("private streams need three distinct host addresses in the same /24")
PYNET
    fi
    images="$images second-service"
    cp "$SECOND_STREAM_IMAGE_FILES" "$out/second-process.rs"
else
    : > "$out/second-service.elf"
fi
if [ -n "${LOOPBACK_IMAGE_FILES:-}" ]; then
    test -n "${STREAM_TARGET_IPV4:-}" && test -s "${SECOND_STREAM_IMAGE_FILES:-}" &&
        test "${PRIVATE_PAIR_COPY:-0}" = 0 && test "${CONTAINER_EXEC_AFTER_LISTEN:-0}" = 0 &&
        test -s "${LOOPBACK_PROGRAM:-}" || exit 1
    images="$images loopback-service"
    cp "$LOOPBACK_IMAGE_FILES" "$out/loopback-process.rs"
else
    : > "$out/loopback-service.elf"
fi
# Emit the deployment's image list. The monitor allocates one thread group
# and one service VM for each entry, in the manager's grant order.
{
    echo '['
    index=0
    while [ "$index" -lt "$runtime_pairs" ]; do
        echo "ProcessImage::new($index, &guest_memory::APPLICATION_FILESYSTEM, &[], None, IMAGES[1]),"
        index=$((index + 1))
    done
    if [ -n "${SECOND_STREAM_IMAGE_FILES:-}" ]; then
        emit_image 0 second
    fi
    if [ -n "${LOOPBACK_IMAGE_FILES:-}" ]; then
        emit_image 1 loopback
    elif [ "${PRIVATE_PAIR_COPY:-0}" = 1 ]; then
        echo 'ProcessImage::new(1, &guest_memory::APPLICATION_FILESYSTEM, guest_memory::workload::EXECUTABLES, None, IMAGES[1]),'
    fi
    echo ']'
} > "$out/process-images.rs"
for image in $images; do (
    primary_ipv4=$TOY_IPV4
    primary_port=${LINUX_LISTEN_PORT:-8080}
    export STREAM_PEER_PORT=${PEER_LISTEN_PORT:-$primary_port}
    if [ "${PRIVATE_STREAM:-0}" = 1 ]; then
        test "${WORKLOAD_NETWORK:-}" = private
        export STREAM_PEER_IPV4=${PEER_IPV4:?missing private stream destination}
    fi
    unset CONTAINER_TMPFS_PATH CONTAINER_TMPFS_MIB CONTAINER_RUNTIME_DIR CONTAINER_TMPFS_SLOTS CONTAINER_TMPFS_DIRS CONTAINER_TMPFS_PATH_BYTES
    mount=
    mib=
    if [ "$image" = service ] && [ -n "${STREAM_TARGET_IPV4:-}" ]; then
        grant_streams accept
    else
        grant_streams pair
    fi
    if [ "$image" = service ]; then
        if [ -n "${WORKLOAD_RUNTIME_DIR:-}" ]; then export CONTAINER_RUNTIME_DIR=$WORKLOAD_RUNTIME_DIR; fi
        mount=${WORKLOAD_TMPFS_PATH:-}
        mib=${WORKLOAD_TMPFS_MIB:-}
        if [ -n "$mount" ]; then
            export CONTAINER_TMPFS_DIRS=${WORKLOAD_TMPFS_DIRS:-}
            export CONTAINER_TMPFS_PATH_BYTES=${WORKLOAD_TMPFS_PATH_BYTES:-}
        fi
    fi
    # Keep deployment-wide mount budgets identical in every RPC layout.
    peer_mib=${PEER_TMPFS_MIB:-}
    role=$image
    files=$WORKLOAD_FILES
    executable=$LINUX_EXECUTABLE
    if [ -n "${LOOPBACK_IMAGE_FILES:-}" ]; then
        case "$image" in
            service) export CONTAINER_EXEC_AFTER_LISTEN=1 ;;
            peer-service|second-service) unset STREAM_TARGET_IPV4 ;;
            loopback-service)
                PEER_IMAGE_FILES=$LOOPBACK_IMAGE_FILES
                PEER_PROGRAM=$LOOPBACK_PROGRAM
                PEER_LISTEN_PORT=$primary_port
                PEER_TMPFS_PATH=${LOOPBACK_TMPFS_PATH:-}
                peer_mib=${LOOPBACK_TMPFS_MIB:-}
                unset PEER_RUNTIME_DIR CONTAINER_WAIT_FOR_PEER ;;
        esac
    fi
    if [ "$image" = second-service ]; then
        PEER_IMAGE_FILES=$SECOND_STREAM_IMAGE_FILES
        PEER_PROGRAM=$SECOND_STREAM_PROGRAM
        PEER_IPV4=$SECOND_STREAM_IPV4
        PEER_LISTEN_PORT=$SECOND_STREAM_PORT
        peer_mib=
        unset PEER_RUNTIME_DIR PEER_TMPFS_PATH CONTAINER_WAIT_FOR_PEER
    fi
    if [ "$image" = peer-service ] || [ "$image" = second-service ] || [ "$image" = loopback-service ]; then
        test "$LINUX_MODE" = container
        export LINUX_LISTEN_PORT=${PEER_LISTEN_PORT:-$primary_port}
        unset SECOND_STREAM_IPV4 SECOND_STREAM_PORT
        export STREAM_PEER_PORT=$primary_port
        unset LINUX_RUNTIME_FILE
        # Only the service holding the listener signal grant may send it.
        export CONTAINER_EXEC_AFTER_LISTEN=${CONTAINER_WAIT_FOR_PEER:-0}
        if [ "${WORKLOAD_NETWORK:-}" = private ]; then
            export STREAM_PEER_IPV4=$primary_ipv4
            export TOY_IPV4=${PEER_IPV4:?private peer needs an IPv4 address}
            if [ -n "${STREAM_TARGET_IPV4:-}" ]; then grant_streams connect; else grant_streams pair; fi
            python3 - "$primary_ipv4" "$TOY_IPV4" <<'PYNET'
import sys
a, b = (int(ip, 16) for ip in sys.argv[1:])
if a == b or a >> 8 != b >> 8 or any(ip & 255 in (0, 255) for ip in (a, b)):
    sys.exit("private Ethernet requires two distinct host addresses in the same /24")
PYNET
        fi
        if [ -n "${PEER_RUNTIME_DIR:-}" ]; then
            case "$PEER_RUNTIME_DIR" in
                /run/*|/var/run/*) ;;
                *) echo "peer runtime directory must be under /run or /var/run" >&2; exit 1 ;;
            esac
            case "$PEER_RUNTIME_DIR/" in
                *//*|*/./*|*/../*) echo "invalid peer runtime directory" >&2; exit 1 ;;
            esac
            export CONTAINER_RUNTIME_DIR=$PEER_RUNTIME_DIR
        fi
        mount=${PEER_TMPFS_PATH:-}
        mib=$peer_mib
        role=service
        files=$PEER_IMAGE_FILES
        executable=${PEER_PROGRAM##*/}
    fi
    storage_bytes=0
    private_bytes=0
    if [ "$role" = service ]; then private_bytes=$service_private; fi
    if [ -n "$mib" ]; then
        test -n "$mount"
        case "$mib" in 0*|*[!0-9]*) exit 1 ;; esac
        test "$mib" -le "$max_tmpfs_mib"
        export CONTAINER_TMPFS_MIB=$mib
        # One 4 KiB payload and two x86-64 index words per block.
        storage_bytes=$((mib * bytes_per_mib))
    fi
    if [ -n "$mount" ]; then
        test "$LINUX_MODE" = container
        python3 - "$mount" <<'PYMOUNT'
import sys
path = sys.argv[1].encode()
components = path.split(b"/")
if (len(path) > 112 or components[0] or any(c in (b"", b".", b"..") for c in components[1:])
        or components[1] in (b"tmp", b"dev", b"proc", b"sys", b"run")):
    sys.exit("invalid container tmpfs mount path")
PYMOUNT
        export CONTAINER_TMPFS_PATH=$mount
        case "$image" in
            service) export CONTAINER_TMPFS_SLOTS=${WORKLOAD_TMPFS_SLOTS:-} ;;
            peer-service) export CONTAINER_TMPFS_SLOTS=${PEER_TMPFS_SLOTS:-} CONTAINER_TMPFS_DIRS=${PEER_TMPFS_DIRS:-} ;;
            loopback-service) export CONTAINER_TMPFS_SLOTS=${LOOPBACK_TMPFS_SLOTS:-} CONTAINER_TMPFS_DIRS=${LOOPBACK_TMPFS_DIRS:-} ;;
        esac
    fi
    # The service's packaged path index can exceed the space between code and
    # RPC endpoints. Place its constants in the existing read-only library segment.
    library_limit=0x100000
    if [ "$role" = service ]; then
        if [ "$large_stack" = 1 ]; then
            # Reserve a guard below the service entry point.
            library_limit=$((0x100000 - 4096))
        fi
        echo '*(.rodata.cst*)' > "$out/early_rodata.ld"
        : > "$out/local_rodata.ld"
        echo '*(.rodata .rodata.*)' > "$out/service_rodata.ld"
    else
        : > "$out/early_rodata.ld"
        echo '*(.rodata .rodata.*)' > "$out/local_rodata.ld"
        : > "$out/service_rodata.ld"
    fi
    set --
    if [ "$storage_bytes" -gt 0 ]; then set -- "$@" --cfg large_tmpfs; fi
    features=
    if [ "$role" = app ] && [ "${APP_FAULT_TEST:-0}" = 1 ]; then
        test "$diagnostic" = 1 || { echo "Fault probe requires LINUX_DIAGNOSTIC=1" >&2; exit 1; }
        features=--features=fault-probe
    fi
    if [ "$diagnostic" = 1 ]; then set -- "$@" --cfg linux_diagnostic; fi
    # guest_layout.ld aligns guest addresses; --nmagic avoids padding the ELF file to match.
    case "$role" in
        driver) package=i350-driver ;;
        service) package=network-and-file-service ;;
        manager) package=resource-manager ;;
        app|responder) package=demo-guests ;;
        *) exit 1 ;;
    esac
    export WORKLOAD_FILES="$files" LINUX_EXECUTABLE="$executable"
    # Linker sections and the guest must agree on the same role and diagnostics.
    guest_flags="${RUSTFLAGS:-} $* --cfg role=\"$role\" -C force-frame-pointers=yes -C relocation-model=static -C no-redzone=yes"
    # Large service stacks scale with the mounted filesystem. Reserve half
    # for callers and nested calls. Keep Clippy's default for ordinary stacks.
    lint_config="$PWD"
    if [ "$role" = service ] && [ "$service_stack_bytes" -gt 2097152 ]; then
        lint_config="$(realpath "$out")/service-lints"
        mkdir -p "$lint_config"
        # Keep any single by-value buffer below one eighth of the guarded
        # stack, including when the descriptor budget grows. The frame
        # check above still covers all buffers and temporaries together.
        {
            cat clippy.toml
            echo "stack-size-threshold = $((service_stack_bytes / 2))"
            echo "array-size-threshold = $((service_stack_bytes / 8))"
        } > "$lint_config/clippy.toml"
    fi
    CLIPPY_CONF_DIR="$lint_config" RUSTFLAGS="$guest_flags" python3 guest_build/lint_budget.py "$image" --locked --profile guest $features -p "$package" --target x86_64-unknown-none
    RUSTFLAGS="$guest_flags" cargo rustc --locked --profile guest $features -p "$package" --bin "$package" --target x86_64-unknown-none -- \
        -C link-arg=--nmagic -C link-arg=--defsym=library_base="$library_base" -C link-arg=--defsym=library_limit="$library_limit" -C link-arg=--defsym=private_bytes="$private_bytes" -C link-arg=--defsym=storage_bytes="$storage_bytes" -C link-arg=--defsym=report_base="$report_base" -C link-arg=--defsym=dma_base="$dma_base" -C link-arg=--defsym=ipc_base="$ipc_base" -C link-arg=--defsym=socket_endpoints="$endpoints" -C link-arg=-L"$(realpath "$out")" -C link-arg=-T"$PWD/guest_build/guest_layout.ld"
    cp "${CARGO_TARGET_DIR:-target}/x86_64-unknown-none/guest/$package" "$out/$image.elf"
); done
# The scheduler's auxiliary VM normally hosts the demo responder guest.
# A private deployment starts the second service there with its own image root.
auxiliary=responder
if [ "${WORKLOAD_NETWORK:-}" = private ]; then auxiliary=service; fi
if [ "${WORKLOAD_NETWORK:-}" = private ] && [ -n "$LINUX_EXECUTABLE" ]; then
    test "${LINUX_MODE:-}" = container && test -n "${PEER_IMAGE_FILES:-}" || exit 1
    auxiliary=peer-service
    cp "$PEER_IMAGE_FILES" "$out/shared-pool.rs"
else
    cat > "$out/shared-pool.rs" <<'EMPTY_IMAGE'
pub(crate) const PAYLOAD_BYTES: usize = 0;
pub(crate) const PACKAGE_META: &[(&str, u64)] = &[];
pub(crate) const FILES: &[(&str, &[u8])] = &[];
pub(crate) const EXECUTABLES: &[&str] = &[];
pub(crate) const EXECUTABLE_PATH: &[u8] = &[];
pub(crate) const LAUNCH_PACKET: &[u8] = &[];
EMPTY_IMAGE
fi
ln -f "$out/$auxiliary.elf" "$out/auxiliary.elf"
