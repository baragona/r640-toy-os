# SPDX-License-Identifier: GPL-2.0-only
"""Probe the native monitor's UDP and HTTP services from a different machine."""
import argparse
import http.client
import ipaddress
import secrets
import socket
import struct
import subprocess


def verify_ept_report(report, target):
    origin, access, address = struct.unpack("<QQQ", report)
    # The demo app is VM zero. Its CPL3 write must hit the exact peer byte.
    if origin != 1 or access & 0x3f != 0x0a or address != target:
        raise RuntimeError("VMM did not confirm the expected EPT write denial")


def check_http(address, port=80, root=b"Hello from the R640 userspace HTTP task.\n"):
    nonce = secrets.token_hex(16)
    for method, path, status, body in [
        ("GET", "/", 200, root),
        ("GET", "/echo/" + nonce, 200, nonce.encode()),
        ("GET", "/missing", 404, b"Not found\n"),
        ("POST", "/", 405, b"GET only\n"),
    ]:
        client = http.client.HTTPConnection(str(address), port, timeout=5)
        try:
            client.request(method, path)
            response = client.getresponse()
            if (response.status, response.read()) != (status, body):
                raise RuntimeError(f"unexpected HTTP response to {method} {path}")
        finally:
            client.close()
    # Keep the header incomplete long enough to exercise TCP reassembly.
    with socket.create_connection((str(address), port), timeout=5) as sock:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.sendall(f"GET /echo/{nonce} HTTP/1.1\r\nHost: test\r\n".encode())
        sock.settimeout(0.2)
        try:
            sock.recv(1)
        except socket.timeout:
            pass
        else:
            raise RuntimeError("server answered before receiving complete headers")
        sock.settimeout(5)
        sock.sendall(b"\r\n")
        response = http.client.HTTPResponse(sock)
        response.begin()
        if response.status != 200 or response.read() != nonce.encode():
            raise RuntimeError("split HTTP request failed")
    print("HTTP root, fresh echo, split request, 404 and 405 passed")


def check(address, fault_test=False, ept_test=False):
    subprocess.run(["ping", "-n", "-c", "3", "-W", "2", str(address)], check=True)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(2)
        sock.connect((str(address), 6400))
        for size in [0, 1, 31, 1400] + [16] * 64:
            nonce = secrets.token_bytes(size)
            sock.send(b"ping" + nonce)
            response = sock.recv(2048)
            if response != (b"bare" + nonce if nonce else b"pong"):
                raise RuntimeError(f"incorrect response for {size}-byte nonce")
        sock.send(b"drop")
        try:
            sock.recv(2048)
        except socket.timeout:
            pass
        else:
            raise RuntimeError("unexpected reply to unsupported application request")
        if fault_test or ept_test:
            if ept_test:
                sock.send(b"ept-fault".ljust(24, b"\0"))
                if sock.recv(128) != bytes(24):
                    raise RuntimeError("unexpected initial EPT fault")
                sock.send(b"addr")
                target, = struct.unpack("<I", sock.recv(128))
            sock.send(b"ept!" if ept_test else b"test")
            sock.send(b"ping")
            try:
                sock.recv(128)
            except socket.timeout:
                pass
            else:
                raise RuntimeError("application still answering after its fault")
            subprocess.run(["ping", "-n", "-c", "4", "-W", "2", str(address)], check=True)
            if ept_test:
                sock.send(b"ept-fault".ljust(24, b"\0"))
                verify_ept_report(sock.recv(128), target)
                print("VMM confirmed CPL3 write denial at the read-only peer page")
            # Issue a second, fresh request after ICMP has established liveness.
            sock.send(b"ping" + secrets.token_bytes(16))
            try:
                sock.recv(128)
            except socket.timeout:
                print("Application stopped while service and driver continued answering ICMP")
            else:
                raise RuntimeError("unexpected UDP reply after app termination")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=ipaddress.IPv4Address)
    diagnostics = parser.add_mutually_exclusive_group()
    diagnostics.add_argument("--ept-test", action="store_true", help="verify the hardware EPT write denial")
    diagnostics.add_argument("--fault-test", action="store_true", help="fault the application in a diagnostic image")
    parser.add_argument("--linux-only", action="store_true", help="probe the static Linux server on port 8080 only")
    args = parser.parse_args()
    if args.linux_only:
        check_http(args.server, 8080, b"Hello from the static Linux HTTP server.\n")
        raise SystemExit(0)
    check(args.server, args.fault_test, args.ept_test)
    check_http(args.server)
    check_http(args.server, 8080, b"Hello from the static Linux HTTP server.\n")
    print("ICMP, UDP ping/pong, 67 fresh nonce echoes and invalid-prefix rejection passed")
