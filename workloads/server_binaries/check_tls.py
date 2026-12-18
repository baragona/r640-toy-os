# SPDX-License-Identifier: GPL-2.0-only
"""Check the completed s_client process on a diagnostic toy OS image."""
import argparse
import socket
import struct

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("host")
parser.add_argument("--wrong-hostname", action="store_true")
args = parser.parse_args()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
    client.settimeout(3)
    client.connect((args.host, 6400))

    def query(request):
        client.send(request)
        return client.recv(len(request) + 1)

    _, _, _, exited, status, reason = struct.unpack("<BIiBIH", query(b"linux-status-v01"))
    count, matched = struct.unpack("<QQ", query(b"stdout-check".ljust(16, b"\0")))
    errors = query(b"stderr".ljust(256, b"\0")).rstrip(b"\0")
if not exited or reason:
    raise SystemExit(f"guest has no clean process exit: exited={exited}, VM exit={reason}")
if args.wrong_hostname:
    if status == 0 or count or b"hostname mismatch" not in errors:
        raise SystemExit(f"expected hostname verification failure: rc={status}, bytes={count}, {errors!r}")
    print("wrong hostname rejected before application data")
else:
    header = b"HTTP/1.0 200 ok\r\nContent-type: text/plain\r\n\r\n"
    if status or not matched or count != len(header) + 131072:
        raise SystemExit(f"TLS transfer failed: rc={status}, bytes={count}, matched={matched}, {errors!r}")
    print("verified the full HTTP header and all 131072 fixture bytes from s_client stdout")
