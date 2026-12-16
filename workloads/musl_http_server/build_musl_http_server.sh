#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Build http_server.rs as a static musl x86-64 ELF (OUT/httpd) using rustc and
# rust-lld from the Rust toolchain, then print its program headers.
set -eu
out=$1
mkdir -p "$out"
target=x86_64-unknown-linux-musl
lib=$(rustc --print target-libdir --target "$target")/self-contained
host=$(rustc -vV | sed -n 's/^host: //p')
ld=$(rustc --print sysroot)/lib/rustlib/$host/bin/rust-lld
rustc workloads/musl_http_server/http_server.rs --edition 2021 --target "$target" --crate-type staticlib -C panic=abort -C opt-level=z -C lto=fat -C relocation-model=static -o "$out/libhttp.a"
"$ld" -flavor gnu -static --gc-sections -z separate-code --image-base=0x100000 -s -o "$out/httpd" "$lib/crt1.o" "$out/libhttp.a" "$lib/libc.a"
readelf -lW "$out/httpd"
