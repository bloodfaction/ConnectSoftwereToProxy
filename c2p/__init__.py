"""c2p — connect a single application's traffic to a proxy.

The package resolves an application by name (or PID), then redirects only that
application's TCP connections to a local relay that forwards them through the
user-supplied upstream proxy (HTTP CONNECT or SOCKS5).
"""

__version__ = "0.1.0"
