"""CLI smoke tests."""

from __future__ import annotations

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

from c2p import cli


class CliTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(cli.main(["version"]), 0)

    def test_find_missing_process(self):
        self.assertEqual(cli.main(["find", "c2p-no-such-process-xyz"]), 1)

    def test_find_json(self):
        output = io.StringIO()
        with redirect_stdout(output):
            code = cli.main(["find", "python3", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(output.getvalue())
        self.assertTrue(any(item["pid"] == os.getpid() for item in data))

    def test_status_without_state(self):
        with tempfile.TemporaryDirectory() as home:
            previous = os.environ.get("C2P_HOME")
            os.environ["C2P_HOME"] = home
            try:
                self.assertEqual(cli.main(["status"]), 0)
                self.assertEqual(cli.main(["status", "--json"]), 0)
            finally:
                if previous is None:
                    os.environ.pop("C2P_HOME", None)
                else:
                    os.environ["C2P_HOME"] = previous

    def test_run_requires_command(self):
        with self.assertRaises(SystemExit):
            cli.main(["run", "--proxy", "http://127.0.0.1:1080"])

    def test_invalid_proxy(self):
        with self.assertRaises(SystemExit):
            cli.main(["start", "--name", "x", "--proxy", "socks4://127.0.0.1:1080"])


if __name__ == "__main__":
    unittest.main()
