#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# On x86-64 Linux, trace the unprivileged executable in a fresh, empty root.
set -eu
binary=$(realpath "${1:?path to static python}")
trace=$(realpath -m "${2:?path for strace output}")
test "$(uname -m)" = x86_64
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
install -m755 "$binary" "$root/python"
chmod 755 "$root"
result=$(sudo strace -f -o "$trace" chroot --userspec=65534:65534 "$root" \
    /python -I -S -c 'print(6 * 7)')
test "$result" = 42
# Drop the host chroot utility's startup so the trace starts at the ELF under test.
sudo sed -i '1,/execve("\/python"/{ /execve("\/python"/!d; }' "$trace"
grep -q 'execve("/python"' "$trace"
grep -q 'exited with 0' "$trace"
printf '%s\n' "$result"
