"""Tests for process-name resolution."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from c2p.processes import ProcessResolver, pid_exists


class ProcessResolverTests(unittest.TestCase):
    def test_missing_process(self):
        self.assertEqual(ProcessResolver().find("c2p-definitely-not-running-xyz"), [])

    def test_finds_current_interpreter(self):
        matches = ProcessResolver().find("python3")
        self.assertIn(os.getpid(), [item.pid for item in matches])

    def test_finds_spawned_script_by_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "c2p_target_probe.py"
            script.write_text("import time\n\ntime.sleep(60)\n", encoding="utf-8")
            process = subprocess.Popen([sys.executable, str(script)])
            self.addCleanup(process.wait)
            self.addCleanup(process.terminate)
            deadline = time.time() + 5
            matches = []
            while time.time() < deadline and not matches:
                matches = ProcessResolver().find(str(script))
                time.sleep(0.1)
            self.assertTrue(matches, "spawned process was not found by path")
            self.assertEqual(matches[0].pid, process.pid)
            self.assertTrue(pid_exists(process.pid))
            self.assertFalse(pid_exists(999999))

    def test_finds_spawned_script_by_basename(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "c2p_target_basename.py"
            script.write_text("import time\n\ntime.sleep(60)\n", encoding="utf-8")
            process = subprocess.Popen([sys.executable, str(script)])
            self.addCleanup(process.wait)
            self.addCleanup(process.terminate)
            deadline = time.time() + 5
            found = []
            while time.time() < deadline and not found:
                found = ProcessResolver().find(script.name)
                time.sleep(0.1)
            self.assertTrue(found)
            self.assertEqual(found[0].pid, process.pid)

    def test_partial_search(self):
        matches = ProcessResolver().find("python", partial=True)
        self.assertIn(os.getpid(), [item.pid for item in matches])

    def test_pid_info(self):
        info = ProcessResolver().get(os.getpid())
        self.assertIsNotNone(info)
        self.assertEqual(info.pid, os.getpid())
        self.assertTrue(info.name)


if __name__ == "__main__":
    unittest.main()
