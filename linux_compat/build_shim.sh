#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
set -eu
out=$1
mkdir -p "$out"
target=x86_64-unknown-linux-musl
lib=$(rustc --print target-libdir --target "$target")/self-contained
host=$(rustc -vV | sed -n 's/^host: //p')
ld=$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld
rustc linux_compat/shim_main.rs --target x86_64-unknown-none --edition 2021 --crate-type lib --emit=obj -C opt-level=s -C relocation-model=static -C panic=abort -o "$out/shim.o"
"$ld" -flavor gnu -m elf_x86_64 --oformat=binary -Map="$out/shim.map" --gc-sections -T linux_compat/shim_layout.ld -o "$out/shim.bin" "$out/shim.o" "$lib/libc.a"
test "$(wc -c < "$out/shim.bin")" -eq 20480
rustc linux_compat/vdso.rs --target x86_64-unknown-none --edition 2021 --crate-type lib --emit=obj -C panic=abort -o "$out/vdso.o"
"$ld" -flavor gnu -m elf_x86_64 -shared -s --hash-style=sysv --no-undefined -soname linux-vdso.so.1 -T linux_compat/vdso.ld -o "$out/shim.bin.vdso" "$out/vdso.o"
test "$(wc -c < "$out/shim.bin.vdso")" -le 4096
truncate -s 4096 "$out/shim.bin.vdso"
