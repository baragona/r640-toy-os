# SPDX-License-Identifier: GPL-2.0-only
"""Use the service name and the same Redis key in every deployment."""
import argparse
from redis import Redis

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("instance")
parser.add_argument("action", choices=("set", "get"))
parser.add_argument("--reads", type=int, default=1)
args = parser.parse_args()
if args.reads < 1:
    parser.error("--reads must be positive")

expected = args.instance.encode()
with Redis(host="redis", port=6379, socket_connect_timeout=5, socket_timeout=5) as client:
    if args.action == "set" and not client.set("same-key", expected):
        raise RuntimeError("Redis did not acknowledge SET")
    for _ in range(args.reads):
        if client.get("same-key") != expected:
            raise RuntimeError("deployment read the wrong value")
