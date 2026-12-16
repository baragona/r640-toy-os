# SPDX-License-Identifier: GPL-2.0-only
# Unit tests for syscall_exits.py counter aggregation and page reads.
import io
import unittest
from unittest.mock import patch

import syscall_exits as profile


class Profiles(unittest.TestCase):
    def test_counts_are_aggregated_by_vm_and_original_number(self):
        def read(_, address):
            index = address // 4096
            page = [0] * 512
            page[0] = 4 if index < 3 else 5
            page[1] = 2
            page[2] = 1
            page[8] = index
            page[-1] = 3
            return page

        with patch.object(profile, "read_page", read):
            self.assertEqual(profile.snapshot(None, 4096, 3, 4),
                             {0: 3, 503: 6, "other-nr": 4, "clock": 2})
            self.assertEqual(profile.snapshot(None, 4096, 3, None)[0], 6)
            with self.assertRaises(ValueError):
                profile.snapshot(None, 4096, 3, 7)

    def test_grouped_snapshot_reads_each_page_once(self):
        pages = [[vm, 0, 2] + [0] * 5 + [value] + [0] * 503
                 for vm, value in [(4, 3), (7, 10), (4, 5)]]
        with patch.object(profile, "read_page", side_effect=pages) as read:
            counts = profile.snapshot(None, 4096, 3, None, by_vm=True)
        self.assertEqual(read.call_count, 3)
        self.assertEqual(counts, {(4, 0): 8, (7, 0): 10,
                                  (4, "clock"): 4, (7, "clock"): 2})

    def test_grouped_interval_reports_per_vm_deltas(self):
        def page(vm, count):
            return [vm] + [0] * 6 + [count // 4, count] + [0] * 503

        samples = [page(4, 9), page(7, 20), page(4, 13), page(7, 23)]
        with (patch("sys.argv", ["profile", "--by-vm", "--seconds", "0"]),
              patch.object(profile, "layout", return_value=(4096, 2, False)),
              patch.object(profile.socket, "socket") as sock,
              patch.object(profile, "request"),
              patch.object(profile, "read_page", side_effect=samples),
              patch("sys.stdout", new_callable=io.StringIO) as output):
            wire = sock.return_value.__enter__.return_value.makefile.return_value
            wire.__enter__.return_value.readline.return_value = b'{"QMP": {}}'
            profile.main()
        self.assertEqual(output.getvalue().splitlines(), ["4 4 syscall 0", "7 3 syscall 0", "4 1 vmexit cr3"])

    def test_futex_buckets_are_versioned_and_separate_from_syscalls(self):
        page = [4] + [0] * 511
        page[8 + 202] = 21
        page[-6:] = range(1, 7)
        page[-7] = 8
        for suffix, buckets in [("", 0), ("-v2", 6), ("-v3", 7)]:
            log = unittest.mock.Mock()
            log.open.return_value = io.BytesIO(f"toy syscall-pages{suffix} 1000 00000001\n".encode())
            self.assertEqual(profile.layout(log), (4096, 1, buckets))
            with patch.object(profile, "read_page", return_value=page):
                counts = profile.snapshot(None, 4096, 1, None, by_vm=True, buckets=buckets)
            self.assertEqual(counts[4, 202], 21)
            self.assertEqual(counts[4, 503], 0 if buckets else 6)
            self.assertEqual(counts[4, "wake-hit"], 5 if buckets else 0)
            self.assertEqual(counts[4, "timed-wait-expired"], 8 if buckets == 7 else 0)
            self.assertEqual(counts[4, 497], 0 if buckets == 7 else 8)

    def test_budget_counts_each_exit_once_across_vms(self):
        profile.check_budget({}, 0)
        profile.check_budget({202: 3, "wake-empty": 3}, 3)
        counts = {(1, 202): 3, (1, "wake-empty"): 3, (2, "clock"): 2, (2, "cr3"): 1}
        profile.check_budget(counts, 6)
        with self.assertRaisesRegex(SystemExit, "6 profiled exits exceed budget 5"):
            profile.check_budget(counts, 5)

    def test_short_qmp_read_is_an_error(self):
        with patch.object(profile, "request", return_value="00001000: 0x0000000000000001"):
            with self.assertRaises(ValueError):
                profile.read_page(None, 4096)


if __name__ == "__main__":
    unittest.main()
