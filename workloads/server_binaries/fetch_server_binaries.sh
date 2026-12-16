#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Fetch published x86-64 ELF payloads. UPX is needed to unpack the SQLite release.
set -eu
out=${1:?usage: fetch_server_binaries.sh OUTPUT_DIRECTORY}
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fetch() {
    curl --fail --location --silent --show-error "$2" -o "$tmp/$1"
    (cd "$tmp" && echo "$3  $1" | sha256sum -c -)
}
gh=https://github.com
raw=https://raw.githubusercontent.com
# Extract the published amd64 server without executing the container.
image=tigersmile/memcached@sha256:c33a7a754c42e6c8bdd77950d18fee3733ea95089ee21d24aadaeea42a6fd79c
docker pull --platform linux/amd64 "$image"
container=$(docker create --platform linux/amd64 "$image")
trap 'docker rm "$container" >/dev/null; rm -rf "$tmp"' EXIT
docker cp "$container:/memcached" "$tmp/memcached.upx"
docker rm "$container" >/dev/null
trap 'rm -rf "$tmp"' EXIT
upx -d "$tmp/memcached.upx" -o "$tmp/memcached"
(cd "$tmp" && echo "ccd18d8ee9d879652ef78db08d89b4f95f1052c1e4a719339ab6a19bd6580cc7  memcached" | sha256sum -c -)
fetch openssl.tar.xz "$gh/stunnel/static-curl/releases/download/8.23.0-1/curl-linux-x86_64-dev-8.23.0-1.tar.xz" 0c56942d16ead76eb8c5838443dd7d1fbdfb2549b2cff8cdd88a336de70e6dce
tar -xOf "$tmp/openssl.tar.xz" curl-x86_64/bin/openssl > "$tmp/openssl"
fetch haproxy "$raw/styliteag/haproxy-static-build/b9927a4e35d06e44a08ce609ea5b30b9ff42ad1a/dist/linux_amd64/haproxy-3.3.6" 6ea09538c6d7f07840c5f9d724aa6204b9092d90de38abe9983bdc9ed94e3b7a
fetch nginx "$raw/jirutka/nginx-binaries/0d3ae6d7a521371a0da2cb08ef7fa8c70825c0e3/nginx-1.31.6-x86_64-linux" ed87d0f5752c83b3178f5dc3c2b75aaef74ff03c1898078af9d72a5e537c4db3
fetch redis-server "$gh/phlummox-dev/redis-static-binaries/releases/download/6.2.5.0/redis-server" f8514c1ec1aa7522dcc06e978385ab155872fb4fe264f3cefa2392d516c86a66
fetch sqlite3.upx "$gh/CompuRoot/static-sqlite3/releases/download/3.46.1_01/sqlite3" 1b924069810732113d5fce16c75e75c04ce0f744bf9e35b986f4f68770170bd7
static="$raw/ryanwoodsmall/static-binaries/668bee8770bb49622eaf121edfdb37e4b81edfdc/x86_64"
fetch curl "$static/curl" 8005d926cb1330c52065f223cb2f857aac8860dcf240e1a383e5c56a6e6e0d8a
fetch bash "$static/bash" 06151fdb74a7709dab7fba82991206f3824b1d01fb89e3599605f3a1186cd06b
fetch dropbearmulti "$static/dropbearmulti" 481745ad4ef1abd8002282c285409d631b6f081b9192a635e1326e13d47ef798
upx -d "$tmp/sqlite3.upx" -o "$tmp/sqlite3"
for name in openssl memcached haproxy nginx redis-server sqlite3 bash dropbearmulti curl; do
    install -m 755 "$tmp/$name" "$out/$name"
done
# Same deterministic body as the transfer verifier and the TLS fixture.
python3 - "$out/transfer.bin" <<'PY'
import struct
import sys

with open(sys.argv[1], "wb") as output:
    for index in range(32768):
        output.write(struct.pack("<I", index * 0x9e3779b1 & 0xffffffff))
PY
