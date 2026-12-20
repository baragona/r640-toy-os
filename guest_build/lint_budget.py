#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Collect Cargo diagnostics at the actual guest and monitor build targets."""
import json
import subprocess
import sys
from collections import Counter
from pathlib import Path


def collect(records, root):
    counts = {}
    for record in records:
        if record["reason"] not in ("compiler-message", "compiler-artifact"):
            continue
        source = Path(record["target"]["src_path"])
        if not source.is_relative_to(root):
            continue
        crate = record["target"]["name"]
        warnings = counts.setdefault(crate, Counter())
        if record["reason"] == "compiler-message":
            message = record["message"]
            if message["level"] == "warning" and message.get("code"):
                warnings[message["code"]["code"]] += 1
                for span in message["spans"]:
                    if span["is_primary"]:
                        print(f'{span["file_name"]}:{span["line_start"]} '
                              f'{message["code"]["code"]} {message["message"]}', file=sys.stderr)
            else:
                print(message["rendered"], file=sys.stderr)
    return counts


def clippy(label, args):
    with subprocess.Popen(["cargo", "clippy", "--message-format=json", *args],
                          stdout=subprocess.PIPE) as cargo:
        counts = collect(map(json.loads, cargo.stdout), Path.cwd())
        if cargo.wait():
            sys.exit(cargo.returncode)
    if not counts:
        sys.exit("No workspace crates checked")
    folder = Path("/tmp/toy-lints")
    folder.mkdir(exist_ok=True)
    (folder / (label + ".json")).write_text(json.dumps(counts))
    for crate, warnings in sorted(counts.items()):
        print(f"{label}/{crate}  {sum(warnings.values())} warnings")


def report():
    counts = {}
    for path in sorted(Path("/tmp/toy-lints").glob("*.json")):
        for crate, warnings in json.loads(path.read_text()).items():
            # Count each compilation context separately so a reduction in
            # one guest cannot mask a regression in another.
            counts[f"{path.stem}/{crate}"] = warnings
    if not counts:
        sys.exit("Missing Cargo diagnostics")
    return counts


def regressions(previous, current):
    for target in sorted(previous.keys() - current.keys()):
        yield f"Missing Clippy run for {target}"
    for target, counts in current.items():
        limits = previous.get(target, {})
        for lint in sorted(counts.keys() | limits.keys()):
            count = counts.get(lint, 0)
            limit = limits.get(lint, 0)
            if count > limit:
                yield f"{target} {lint} increased from {limit} to {count}"
            elif count < limit:
                yield f"Lower {target} {lint} budget from {limit} to {count}"


if __name__ == "__main__":
    if sys.argv[1] == "check":
        errors = list(regressions(json.loads(Path(sys.argv[2]).read_text()), report()))
        if errors:
            sys.exit("\n".join(errors))
    elif sys.argv[1] == "report":
        print(json.dumps(report(), sort_keys=True, indent=2))
    else:
        clippy(sys.argv[1], sys.argv[2:])
