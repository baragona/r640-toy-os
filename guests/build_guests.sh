#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
out=$1
mkdir -p "$out"
case "${LINUX_EXEC_THREADS:-1}" in
    1|2) endpoints=4 ;;
    3|4|5|6) endpoints=$((3 + LINUX_EXEC_THREADS)) ;;
    *) exit 1 ;;
esac
if [ "${LINUX_MODE:-}" = container ]; then endpoints=$((endpoints + 1)); fi
ipc_base=0x160000
case "${LINUX_CORE_THREADS:-1}" in
    1) ;;
    17) endpoints=$((endpoints + 16 + 8 + 3)); ipc_base=0x132000 ;;
    15|16) endpoints=$((endpoints + LINUX_CORE_THREADS - 1 + 8 + 3)); ipc_base=0x130000 ;;
    *) exit 1 ;;
esac
if [ "${LINUX_CORE_THREADS:-1}" = 17 ] && [ "${LINUX_THREAD_POOL:-0}" -gt 24 ]; then
    endpoints=$((endpoints + LINUX_THREAD_POOL - 24))
fi
images="app kernel driver web manager"
if [ -n "${PEER_IMAGE_FILES:-}" ]; then images="$images peer-kernel"; fi
for image in $images; do (
    role=$image
    files=$WORKLOAD_FILES
    executable=$LINUX_EXECUTABLE
    if [ "$image" = peer-kernel ]; then
        test "$LINUX_MODE" = container
        export TLS_IDENTITY=/dev/null TLS_CA=/dev/null AUTHORIZED_KEYS=/dev/null PYTHON_ZIP=/dev/null
        unset LINUX_RUNTIME_FILE
        role=kernel
        files=$PEER_IMAGE_FILES
        executable=${PEER_PROGRAM##*/}
    fi
    # The kernel's packaged path index can exceed the space between code and
    # mailboxes. Place its constants in the existing read-only library segment.
    library_limit=0x100000
    if [ "$image" = peer-kernel ] || { [ "$role" = kernel ] && [ "${LINUX_CORE_THREADS:-1}" -gt 1 ]; }; then
        if [ "${LINUX_CORE_THREADS:-1}" -gt 1 ]; then library_limit=0x9f000; fi
        echo '*(.rodata .rodata.*)' > "$out/early_rodata.ld"
    else
        : > "$out/early_rodata.ld"
    fi
    set --
    if [ "${APP_FAULT_TEST:-0}" = 1 ]; then set -- --cfg app_fault_test; fi
    if [ "${LINUX_DIAGNOSTIC:-0}" = 1 ]; then set -- "$@" --cfg linux_diagnostic; fi
    # guest_layout.ld aligns guest addresses; --nmagic avoids padding the ELF file to match.
    WORKLOAD_FILES="$files" LINUX_EXECUTABLE="$executable" rustc guests/guest_main.rs "$@" --edition=2021 --target x86_64-unknown-none \
        --cfg "role=\"$role\"" -C panic=abort -C opt-level=z -C lto -C strip=symbols \
        -C relocation-model=static -C no-redzone=yes -C link-arg=--nmagic -C link-arg=--defsym=library_limit="$library_limit" -C link-arg=--defsym=ipc_base="$ipc_base" -C link-arg=--defsym=socket_endpoints="$endpoints" -C link-arg=-L"$out" -C link-arg=-Tguests/guest_layout.ld \
        -o "$out/$image.elf"
); done
