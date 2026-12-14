# SPDX-License-Identifier: GPL-2.0-only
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

    def test_short_qmp_read_is_an_error(self):
        with patch.object(profile, "request", return_value="00001000: 0x0000000000000001"):
            with self.assertRaises(ValueError):
                profile.read_page(None, 4096)


if __name__ == "__main__":
    unittest.main()
