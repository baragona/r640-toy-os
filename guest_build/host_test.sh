#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Each host harness gets the IPC crate built with its own launch budgets.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
rustc --edition=2021 --test ipc/lib.rs -o "$dir/ipc_tests"
"$dir/ipc_tests" --test-threads=1
rustc --edition=2021 -C opt-level=2 -C debug-assertions=yes -C overflow-checks=yes --cfg test --crate-name toy_ipc --crate-type rlib ipc/lib.rs --out-dir "$dir"
rustc --edition=2021 --extern toy_ipc="$dir/libtoy_ipc.rlib" "$@"
