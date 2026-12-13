"""Checks for the one-click launchers (``start`` and ``start.cmd``)."""

from __future__ import annotations

import os
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PERSIAN = re.compile(r"[\u0600-\u06FF\uFB50-\uFEFF]")


class StartScriptTests(unittest.TestCase):
    def test_scripts_exist(self):
        self.assertTrue((ROOT / "start").is_file())
        self.assertTrue((ROOT / "start.cmd").is_file())

    def test_scripts_are_english(self):
        for name in ("start", "start.cmd"):
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertEqual(PERSIAN.findall(text), [], name)

    def test_scripts_delegate_to_bootstrap(self):
        self.assertIn("c2p.bootstrap", (ROOT / "start").read_text(encoding="utf-8"))
        self.assertIn("c2p.bootstrap", (ROOT / "start.cmd").read_text(encoding="utf-8"))

    def test_bash_launcher_is_executable(self):
        if os.name == "nt":  # pragma: no cover - POSIX-only check
            self.skipTest("executable bit is not meaningful on Windows")
        self.assertTrue(os.access(ROOT / "start", os.X_OK))


if __name__ == "__main__":
    unittest.main()
