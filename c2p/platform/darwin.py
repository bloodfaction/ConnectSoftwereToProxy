"""macOS backend.

macOS's packet-filter (``pf``) can match users and groups, but not process IDs,
so true per-process redirection is not available without private APIs
(NetworkExtension/NEProvider, which require code signing and entitlements).

Two honest options exist:

1. ``c2p run --proxy ... -- /Applications/App.app/Contents/MacOS/App`` — the
   relay is started and the application is launched with ``http_proxy`` /
   ``https_proxy`` / ``ALL_PROXY`` environment variables (works for apps that
   honour them, e.g. many CLI tools and Chromium-based browsers).
2. A ``pf`` rule that redirects *all* traffic of a user to the relay
   (``pf.conf`` snippet below) — coarser than per-process but functional.
"""

from __future__ import annotations

from typing import List, Optional

from ..log import Log
from ..router import RouterError


class DarwinRouter:
    def __init__(self, log: Optional[Log] = None) -> None:
        self.log = log or Log()
        self._pids: List[int] = []

    def available(self) -> bool:
        return False

    def install(self, pid: int, port: int, block_quic: bool = False) -> None:
        raise RouterError(
            "macOS cannot redirect a single process with pf (no PID matching). "
            "Use 'c2p run --proxy ... -- <app>' to launch the application with "
            "proxy environment variables, or configure pf per user."
        )

    def uninstall(self, pid: int) -> None:
        if pid in self._pids:
            self._pids.remove(pid)

    def uninstall_all(self) -> None:
        self._pids.clear()

    def describe(self) -> str:
        return "macOS (launch mode only)"

    def pf_hint(self, port: int) -> str:
        return (
            "# Add to /etc/pf.conf (requires sudo):\n"
            "rdr pass on lo0 inet proto tcp from any to any port 80 -> 127.0.0.1 port {port}\n"
            "rdr pass on lo0 inet proto tcp from any to any port 443 -> 127.0.0.1 port {port}\n"
            "# then: sudo pfctl -f /etc/pf.conf -e"
        ).format(port=port)
