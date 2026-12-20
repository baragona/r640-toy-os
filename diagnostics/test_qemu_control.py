# SPDX-License-Identifier: GPL-2.0-only
import struct
import unittest

from qemu_control import fragments, stop_packet


class ControlUploadTests(unittest.TestCase):
    def test_fragment_boundaries_preserve_bytes_and_one_final_frame(self):
        for size in (1, 4059, 4060, 4061, 8120, 200000):
            with self.subTest(size=size):
                body = bytes(i % 251 for i in range(size))
                parts = (body[i:i + 73] for i in range(0, size, 73))
                received = bytearray()
                for frame, final in fragments((size, parts), 4076):
                    self.assertEqual(struct.unpack_from("<QQ", frame), (len(received), size))
                    self.assertGreater(len(frame), 16)
                    self.assertLessEqual(len(frame), 4076)
                    received.extend(frame[16:])
                    self.assertEqual(final, len(received) == size)
                self.assertEqual(received, body)

    def test_no_final_fragment_for_invalid_lengths(self):
        for total in (0, 31, 33):
            with self.assertRaises(ValueError):
                for _, final in fragments((total, [bytes(32)]), 24):
                    self.assertFalse(final)

    def test_stop_uses_same_envelope(self):
        [(frame, final)] = fragments(stop_packet(7), 4076)
        self.assertTrue(final)
        self.assertEqual(frame, struct.pack("<QQQ", 0, 19, 11) + b'{"stop": 7}')
