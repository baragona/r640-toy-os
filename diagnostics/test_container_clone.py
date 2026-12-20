# SPDX-License-Identifier: GPL-2.0-only
import unittest

from container_clone import check, summarize


class CloneSamples(unittest.TestCase):
    def setUp(self):
        self.rows = [dict(id=i, mode="warm" if i else "cold", received_ns=100,
                          user_ns=1_000_099 if i else 2_000_100,
                          response_ns=3_000_100, cow_faults=7)
                     for i in range(101)]

    def test_nearest_rank_and_strict_threshold(self):
        self.rows[1]["user_ns"] += 1
        report = summarize(self.rows, 101)
        check(report)
        self.assertEqual(report["cold"]["user_p99_ns"], 2_000_000)
        self.assertEqual(report["warm"]["response_p99_ns"], 3_000_000)
        self.assertEqual(report["warm"]["cow_faults_p99"], 7)
        self.rows[2]["user_ns"] += 1
        with self.assertRaises(ValueError):
            check(summarize(self.rows, 101))

    def test_dropped_or_invalid_requests(self):
        for rows, expected in ((self.rows[1:], 100), (self.rows[:-1], 100), (self.rows, 102)):
            with self.assertRaises(ValueError):
                summarize(rows, expected)
        for change in (dict(id=1), dict(error="timeout"), dict(user_ns=99),
                       dict(response_ns=None), dict(cow_faults=-1)):
            with self.assertRaises(ValueError):
                summarize(self.rows[:-1] + [dict(self.rows[-1], **change)], 101)
