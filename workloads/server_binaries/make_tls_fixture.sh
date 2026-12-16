#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Create a short-lived CA and a server identity in a new local directory.
set -eu
umask 077
mkdir -m 700 "${1:?usage: make_tls_fixture.sh NEW_DIRECTORY}"
cd "$1"
openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj /CN=R640-Test-CA \
    -keyout ca.key -out ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj /CN=r640.test \
    -keyout server.key -out server.csr
echo 'subjectAltName=DNS:r640.test' > extensions
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 2 -extfile extensions -out server.pem
cat server.pem server.key > identity.pem
rm ca.key server.key server.csr ca.srl extensions
