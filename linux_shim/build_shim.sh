#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Builds shim.bin (flat 20 KiB in-guest shim) and shim.bin.vdso (4 KiB vDSO)
# into the output directory given as $1, using rustc and rust-lld.
set -eu
out=$1
mkdir -p "$out"
target=x86_64-unknown-linux-musl
lib=$(rustc --print target-libdir --target "$target")/self-contained
host=$(rustc -vV | sed -n 's/^host: //p')
ld=$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld
target_dir=${CARGO_TARGET_DIR:-target}
RUSTFLAGS="-C relocation-model=static" cargo clippy --message-format=short --locked --profile shim -p linux-shim --target x86_64-unknown-none
RUSTFLAGS="-C relocation-model=static" cargo build --locked --profile shim -p linux-shim -p toy-linux-abi --target x86_64-unknown-none
"$ld" -flavor gnu -m elf_x86_64 --oformat=binary -Map="$out/shim.map" --gc-sections -T linux_shim/shim_layout.ld -o "$out/shim.bin" -u shim_start "$target_dir/x86_64-unknown-none/shim/liblinux_shim.a" "$lib/libc.a"
test "$(wc -c < "$out/shim.bin")" -eq 20480
shim_dir="$target_dir/x86_64-unknown-none/shim"
rustc linux_shim/vdso.rs --target x86_64-unknown-none --edition 2021 -L "dependency=$shim_dir/deps" --extern "toy_linux_abi=$shim_dir/libtoy_linux_abi.rlib" --crate-type lib --emit=obj -C panic=abort -C overflow-checks=yes -o "$out/vdso.o"
"$ld" -flavor gnu -m elf_x86_64 -shared -s --hash-style=sysv --no-undefined -soname linux-vdso.so.1 -T linux_shim/vdso.ld -o "$out/shim.bin.vdso" "$out/vdso.o"
test "$(wc -c < "$out/shim.bin.vdso")" -le 4096
truncate -s 4096 "$out/shim.bin.vdso"
