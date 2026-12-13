"""Linux iptables backend tests (skipped gracefully when not privileged)."""

from __future__ import annotations

import os
import subprocess
import unittest

from c2p.platform.linux import IptablesRouter
from c2p.router import RouterError


class LinuxRouterTests(unittest.TestCase):
    def test_install_uninstall_roundtrip_or_clear_error(self):
        router = IptablesRouter()
        if not router.available():
            with self.assertRaises(RouterError) as ctx:
                router.install(os.getpid(), 12345)
            message = str(ctx.exception).lower()
            self.assertTrue("owner" in message or "permission" in message or "root" in message, message)
            # Removing rules that never existed must not raise.
            router.uninstall(os.getpid())
            return
        port = 12345
        try:
            router.install(os.getpid(), port)
            listing = subprocess.run(
                ["iptables", "-t", "nat", "-S", "OUTPUT"],
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout
            self.assertIn(f"--pid-owner {os.getpid()}", listing)
            router.uninstall(os.getpid())
            listing = subprocess.run(
                ["iptables", "-t", "nat", "-S", "OUTPUT"],
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout
            self.assertNotIn(f"--pid-owner {os.getpid()}", listing)
        finally:
            router.uninstall_all()


if __name__ == "__main__":
    unittest.main()
