#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Run as root for a temporary chroot and private loopback network.
set -eu
payload=$(realpath "${1:?provide the packaged Node executable}")
here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(mktemp -d)
trap 'rm -rf -- "$root"' EXIT
chmod 755 "$root"
mkdir "$root/www"
install -m755 "$payload" "$root/node"
install -m755 "$(command -v qemu-x86_64-static)" "$root/qemu"
cp "$here/../python/http_document_root/hello.txt" "$root/www/"
unshare -n sh -se -- "$root" "$here" <<'SH'
ip link set lo up
ulimit -c 0
PKG_EXECPATH=PKG_INVOKE_NODEJS chroot --userspec=65534:65534 "$1" /qemu \
    -cpu max,vendor=GenuineIntel /node --allow-natives-syntax --v8-pool-size=1 \
    --max-old-space-size=12 -e "$(cat "$2/jit_check.js" "$2/http.js")" &
pid=$!
trap 'kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true' EXIT
for i in $(seq 1 100); do
    if ss -lnt | grep -q ':8080 '; then break; fi
    kill -0 "$pid"
    sleep 0.1
done
python3 "$2/../python/check_files.py" 127.0.0.1 --overlap --node-version v22.23.5
SH
