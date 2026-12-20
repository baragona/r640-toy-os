# SPDX-License-Identifier: GPL-2.0-only
"""Validate a complete cold and warm clone measurement series."""
import argparse
import json
from pathlib import Path


def p99(values):
    return sorted(values)[(99 * len(values) - 1) // 100]


def summarize(records, expected):
    series = {"cold": [], "warm": []}
    seen = set()
    for row in records:
        if not isinstance(row, dict) or row.get("mode") not in ("cold", "warm"):
            raise ValueError("expected a cold or warm sample")
        fields = ("id", "received_ns", "user_ns", "response_ns", "cow_faults")
        if any(type(row.get(key)) is not int or row[key] < 0 for key in fields):
            raise ValueError("missing or invalid measurement")
        if row["id"] in seen or row.get("error") is not None:
            raise ValueError("duplicate or failed request")
        seen.add(row["id"])
        start = row["received_ns"]
        if not start < row["user_ns"] <= row["response_ns"]:
            raise ValueError("invalid timestamp order")
        series[row["mode"]].append((row["user_ns"] - start,
                                    row["response_ns"] - start, row["cow_faults"]))
    if len(seen) != expected or not series["cold"] or len(series["warm"]) < 100:
        raise ValueError("incomplete clone measurement series")
    report = {}
    for mode, samples in series.items():
        user, response, faults = zip(*samples)
        report[mode] = {
            "count": len(samples),
            "user_p99_ns": p99(user),
            "response_p99_ns": p99(response),
            "cow_faults_p99": p99(faults),
        }
    return report


def check(report):
    if report["warm"]["user_p99_ns"] >= 1_000_000:
        raise ValueError("warm clone p99 must be below 1 ms")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("samples", type=Path)
    parser.add_argument("--expected", required=True, type=int)
    args = parser.parse_args()
    try:
        with args.samples.open() as stream:
            report = summarize(map(json.loads, stream), args.expected)
        print(json.dumps(report))
        check(report)
    except (OSError, ValueError) as error:
        parser.error(str(error))
