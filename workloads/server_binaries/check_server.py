# SPDX-License-Identifier: GPL-2.0-only
"""Probe the precompiled service on a booted toy OS guest."""
import argparse
import http.client
import socket

p = argparse.ArgumentParser(description=__doc__)
p.add_argument("service", choices=("nginx", "redis"))
p.add_argument("host")
args = p.parse_args()
if args.service == "nginx":
    client = http.client.HTTPConnection(args.host, 8080, timeout=5)
    try:
        client.request("GET", "/")
        reply = client.getresponse()
        assert reply.status == 200 and reply.getheader("Server", "").startswith("nginx/")
        assert reply.read() == b"nginx on toy OS\n"
        print("nginx returned its expected HTTP response")
    finally:
        client.close()
else:
    with socket.create_connection((args.host, 8080), timeout=5) as client:
        with client.makefile("rb") as reader:
            for command, expected in [
                (b"PING", b"+PONG\r\n"),
                (b"SET toy-check r640", b"+OK\r\n"),
                (b"GET toy-check", b"$4\r\n"),
            ]:
                client.sendall(command + b"\r\n")
                actual = reader.readline(128)
                assert actual == expected, (command, actual)
            assert reader.readline(128) == b"r640\r\n"
        print("Redis answered PING, SET and GET on one connection")
