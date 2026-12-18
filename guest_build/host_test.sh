#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Each host harness gets the IPC crate built with its own launch budgets.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
rustc --edition=2021 --crate-name toy_abi --crate-type rlib abi/lib.rs --out-dir "$dir"
host_rustc() {
    rustc --edition=2021 -L "dependency=$dir" --extern toy_abi="$dir/libtoy_abi.rlib" "$@"
}
rustc --edition=2021 --test abi/lib.rs -o "$dir/abi_tests"
"$dir/abi_tests" --test-threads=1
case " $* " in
    *" monitor/monitor_tests.rs "*)
        host_rustc --test linux_abi/lib.rs -o "$dir/linux_abi_tests"
        "$dir/linux_abi_tests" --test-threads=1
        host_rustc -C opt-level=2 -C debug-assertions=yes -C overflow-checks=yes --crate-type rlib --crate-name toy_linux_abi linux_abi/lib.rs --out-dir "$dir"
        set -- --extern toy_linux_abi="$dir/libtoy_linux_abi.rlib" "$@"
        ;;
esac
host_rustc --test ipc/lib.rs -o "$dir/ipc_tests"
"$dir/ipc_tests" --test-threads=1
host_rustc -C opt-level=2 -C debug-assertions=yes -C overflow-checks=yes --cfg test --crate-name toy_ipc --crate-type rlib ipc/lib.rs --out-dir "$dir"
host_rustc --extern toy_ipc="$dir/libtoy_ipc.rlib" "$@"
