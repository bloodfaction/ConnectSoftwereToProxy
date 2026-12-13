"""Tests for the Windows backend helpers (packet logic is platform independent)."""

from __future__ import annotations

import unittest

from c2p.platform.win32 import WinDivertRouter, _normalize_ip
from c2p.platform.win32_packets import packet_summary


class Win32HelperTests(unittest.TestCase):
    def test_available_is_false_off_windows(self):
        if __import__("os").name == "nt":
            self.skipTest("running on Windows")
        self.assertFalse(WinDivertRouter().available())

    def test_normalize_ip(self):
        self.assertEqual(_normalize_ip("10.0.0.1"), bytes([10, 0, 0, 1]))
        self.assertEqual(_normalize_ip("::1"), bytes([0] * 15 + [1]))
        self.assertEqual(_normalize_ip("::ffff:10.0.0.1"), bytes([10, 0, 0, 1]))
        self.assertIsNone(_normalize_ip("not-an-ip"))

    def test_router_construction_off_windows(self):
        router = WinDivertRouter()
        self.assertIsNone(router.take_destination("10.0.0.1", 1234))
        router.forget_destination("10.0.0.1", 1234)

    def test_packet_summary(self):
        self.assertIn("->", packet_summary(bytes.fromhex("4500002800010000400600000a0000010a000002")))
        self.assertEqual(packet_summary(b""), "unparseable packet")


if __name__ == "__main__":
    unittest.main()
