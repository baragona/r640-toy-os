#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read monitor-owned syscall counters from a trusted local QEMU diagnostic boot."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import socket
import time


FUTEX = ("timed-wait-expired", "wait-queued", "timed-wait-queued", "wait-eagain", "wake-empty", "wake-hit", "error")


def layout(log):
    with log.open("rb") as stream:
        for line in stream:
            match = re.search(rb"toy syscall-pages(-v[23])? ([0-9a-f]{1,16}) ([0-9a-f]{8})$", line.rstrip())
            if match:
                base, count = (int(word, 16) for word in match.groups()[1:])
                if base and not base % 4096 and 0 < count <= 65536:
                    return base, count, {None: 0, b"-v2": 6, b"-v3": 7}[match[1]]
                break
    raise ValueError("missing or invalid syscall-pages record")


def request(wire, command, **args):
    wire.write(json.dumps(dict(execute=command, arguments=args)).encode() + b"\n")
    wire.flush()
    for line in wire:
        reply = json.loads(line)
        if "return" in reply:
            return reply["return"]
        if "error" in reply:
            raise RuntimeError(reply["error"])
    raise EOFError("QMP disconnected")


def read_page(wire, address):
    words = []
    for offset in (0, 2048):
        cmd = f"xp /256gx 0x{address + offset:x}"
        output = request(wire, "human-monitor-command", **{"command-line": cmd})
        for line in output.splitlines():
            _, _, values = line.partition(":")
            words.extend(int(v, 16) for v in re.findall(r"0x[0-9a-fA-F]+", values))
    if len(words) != 512:
        raise ValueError("incomplete counter page")
    return words


def snapshot(wire, base, count, vm, *, by_vm=False, buckets=0):
    result = Counter()
    for index in range(count):
        page = read_page(wire, base + 4096 * index)
        if vm is not None and page[0] != vm:
            continue
        for label, value in zip(("other-nr", "clock", "copy-out", "exchange-record",
                                 "exchange-word", "other-helper", "cr3"), page[1:8]):
            result[(page[0], label) if by_vm else label] += value
        if buckets:
            for label, value in zip(FUTEX[-buckets:], page[-buckets:]):
                result[(page[0], label) if by_vm else label] += value
            page = page[:-buckets]
        for nr, value in enumerate(page[8:]):
            if value:
                result[(page[0], nr) if by_vm else nr] += value
    if not result:
        raise ValueError("no vCPU assigned to this VM")
    return +result


def check_budget(counts, limit):
    # Futex outcomes classify syscall exits already counted under nr 202.
    total = sum(value for key, value in counts.items()
                if (key[1] if isinstance(key, tuple) else key) not in FUTEX)
    if total > limit:
        raise SystemExit(f"{total} profiled exits exceed budget {limit}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, default=Path("serial.log"))
    parser.add_argument("--qmp", default="qmp.sock")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--by-vm", action="store_true", help="prefix each count with its decimal VM index")
    scope.add_argument("--vm", type=int, help="decimal VM index, default all VMs")
    parser.add_argument("--seconds", type=float, help="sample interval, default since boot")
    parser.add_argument("--max-exits", type=int,
                        help="fail above this total of syscall, guest_kernel and CR3 exits in the sample")
    args = parser.parse_args()
    if args.max_exits is not None and args.max_exits < 0:
        parser.error("--max-exits must be nonnegative")
    base, count, buckets = layout(args.log)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(10)
        sock.connect(args.qmp)
        with sock.makefile("rwb") as wire:
            if "QMP" not in json.loads(wire.readline()):
                raise ValueError("expected QMP greeting")
            request(wire, "qmp_capabilities")
            counts = snapshot(wire, base, count, args.vm, by_vm=args.by_vm, buckets=buckets)
            if args.seconds is not None:
                time.sleep(args.seconds)
                later = snapshot(wire, base, count, args.vm, by_vm=args.by_vm, buckets=buckets)
                later.subtract(counts)
                if any(n < 0 for n in later.values()):
                    raise ValueError("counter reset during measurement")
                counts = later
    for key, value in counts.most_common():
        if value:
            if args.by_vm:
                vm, key = key
                print(vm, end=" ")
            kind = "syscall" if isinstance(key, int) or key == "other-nr" else "guest_kernel"
            if key in FUTEX:
                kind = "futex"
            print(value, "vmexit" if key == "cr3" else kind, key)
    if args.max_exits is not None:
        check_budget(counts, args.max_exits)


if __name__ == "__main__":
    main()
