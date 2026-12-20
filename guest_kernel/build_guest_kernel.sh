#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Builds guest_kernel.bin (flat 20 KiB guest kernel) and guest_kernel.bin.vdso (4 KiB vDSO)
# into the output directory given as $1, using rustc and rust-lld.
set -eu
out=$1
mkdir -p "$out"
target=x86_64-unknown-linux-musl
lib=$(rustc --print target-libdir --target "$target")/self-contained
host=$(rustc -vV | sed -n 's/^host: //p')
ld=$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld
target_dir=${CARGO_TARGET_DIR:-target}
RUSTFLAGS="-C force-frame-pointers=yes -C relocation-model=static" python3 guest_build/lint_budget.py guest-kernel --locked --profile guest_kernel -p guest-kernel --target x86_64-unknown-none
RUSTFLAGS="-C force-frame-pointers=yes -C relocation-model=static" cargo build --locked --profile guest_kernel -p guest-kernel -p toy-linux-abi --target x86_64-unknown-none
"$ld" -flavor gnu -m elf_x86_64 --oformat=binary -Map="$out/guest_kernel.map" --gc-sections -T guest_kernel/guest_kernel_layout.ld -o "$out/guest_kernel.bin" -u guest_kernel_start "$target_dir/x86_64-unknown-none/guest_kernel/libguest_kernel.a" "$lib/libc.a"
test "$(wc -c < "$out/guest_kernel.bin")" -eq 20480
guest_kernel_dir="$target_dir/x86_64-unknown-none/guest_kernel"
rustc guest_kernel/vdso.rs --target x86_64-unknown-none --edition 2021 -L "dependency=$guest_kernel_dir/deps" --extern "toy_linux_abi=$guest_kernel_dir/libtoy_linux_abi.rlib" --crate-type lib --emit=obj -C opt-level=s -C relocation-model=pic -C force-frame-pointers=yes -C panic=abort -C overflow-checks=yes -o "$out/vdso.o"
"$ld" -flavor gnu -m elf_x86_64 -shared -s --hash-style=sysv --no-undefined -soname linux-vdso.so.1 -T guest_kernel/vdso.ld -o "$out/guest_kernel.bin.vdso" "$out/vdso.o"
readelf -r "$out/guest_kernel.bin.vdso" | grep -q "There are no relocations"
test "$(wc -c < "$out/guest_kernel.bin.vdso")" -le 4096
truncate -s 4096 "$out/guest_kernel.bin.vdso"
