# SPDX-License-Identifier: GPL-2.0-only
import struct
import unittest

from network_smoke_test import verify_ept_report


class FaultReportTests(unittest.TestCase):
    def test_only_expected_guest_write_matches(self):
        target = 0x1234
        verify_ept_report(struct.pack("<QQQ", 1, 0x18a, target), target)
        for origin, access, address in (
            (0, 10, target),
            (1 << 32 | 1, 10, target),
            (1, 9, target),
            (1, 10, target + 1),
        ):
            with self.subTest(origin=origin, access=access, address=address):
                with self.assertRaises(RuntimeError):
                    verify_ept_report(struct.pack("<QQQ", origin, access, address), target)
