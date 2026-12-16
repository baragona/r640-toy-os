# SPDX-License-Identifier: GPL-2.0-only
"""Check a diagnostics/guest_status.py report for an Ubuntu workload."""
import argparse
import ast
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("workload", choices=("grep", "sed", "missing-pcre2"))
parser.add_argument("report", type=Path)
args = parser.parse_args()
fields = dict(line.split(": ", 1) for line in args.report.read_text().splitlines()
              if ": " in line)
stdout = ast.literal_eval(fields["stdout"])
stderr = ast.literal_eval(fields["stderr"])
status = int(fields["process exit"])

if args.workload == "missing-pcre2":
    passed = status == 127 and not stdout and b"libpcre2-8.so.0" in stderr
else:
    expected = {"grep": b"R640\n", "sed": b"Hello from the R640 Ubuntu server.\n"}
    passed = status == 0 and stdout == expected[args.workload] and not stderr
if not passed:
    raise SystemExit(f"{args.workload}: exit {status}, stdout {stdout!r}, stderr {stderr!r}")
print(f"{args.workload} passed")
