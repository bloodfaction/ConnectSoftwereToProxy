"""State-file tests."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from c2p.state import RunningState, clear_state, load_state, save_state


class StateTests(unittest.TestCase):
    def test_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            state = RunningState(
                pid=1234,
                started_at="2026-01-01T00:00:00+00:00",
                target="chrome.exe",
                pids=[1234, 1235],
                local_port=10809,
                proxy="http://127.0.0.1:1080",
                router="iptables",
            )
            save_state(state, path)
            loaded = load_state(path)
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.pid, 1234)
            self.assertEqual(loaded.pids, [1234, 1235])
            self.assertEqual(loaded.target, "chrome.exe")
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["local_port"], 10809)

    def test_missing_and_corrupt(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            self.assertIsNone(load_state(path))
            path.write_text("not json", encoding="utf-8")
            self.assertIsNone(load_state(path))
            path.write_text(json.dumps({"pid": "x"}), encoding="utf-8")
            self.assertIsNone(load_state(path))

    def test_clear(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "state.json"
            save_state(RunningState(pid=1, started_at="", target=None, pids=[1], local_port=0, proxy="", router=""), path)
            clear_state(path)
            self.assertFalse(path.exists())


if __name__ == "__main__":
    unittest.main()
