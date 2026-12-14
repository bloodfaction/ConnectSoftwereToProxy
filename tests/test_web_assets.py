"""Static checks for the dashboard assets.

These guard two regressions that reached users: a JavaScript ``$("id")`` call
for an element that the HTML never renders (which raised
``can't access property "value", $(...) is null``), and Persian text leaking
back into the interface after it was switched to English.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import unittest
from pathlib import Path

WEB_DIR = Path(__file__).resolve().parent.parent / "c2p" / "web"

PERSIAN = re.compile(r"[\u0600-\u06FF\uFB50-\uFEFF]")


class WebAssetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html = (WEB_DIR / "index.html").read_text(encoding="utf-8")
        cls.js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    def test_every_js_element_id_exists_in_html(self):
        ids_in_html = set(re.findall(r'id="([^"]+)"', self.html))
        ids_used = set(re.findall(r'\$\("([^"]+)"\)', self.js))
        self.assertEqual(sorted(ids_used - ids_in_html), [])
        self.assertIn("selected-pid", ids_in_html)

    def test_select_all_control_exists(self):
        self.assertIn("select-all", self.html)
        self.assertIn("selection-count", self.html)
        self.assertIn("pids:", self.js)

    def test_dashboard_uses_english(self):
        self.assertEqual(PERSIAN.findall(self.html), [])
        self.assertEqual(PERSIAN.findall(self.js), [])
        self.assertIn('lang="en"', self.html)
        self.assertNotIn('dir="rtl"', self.html)

    def test_javascript_syntax(self):
        node = shutil.which("node")
        if not node:  # pragma: no cover - node is optional
            self.skipTest("node is not installed")
        result = subprocess.run(
            [node, "--check", str(WEB_DIR / "app.js")],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
