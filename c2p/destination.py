"""How the relay learns the *original* destination of a redirected connection.

When a connection is redirected to a local relay the original destination is
not part of the TCP handshake any more, so the relay has to recover it from
the operating system:

* Linux — ``SO_ORIGINAL_DST`` (set by iptables/nftables ``REDIRECT``).
* Windows — a table kept by the WinDivert loop, keyed by (source ip, port).
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Destination:
    host: str
    port: int

    def authority(self) -> str:
        if ":" in self.host and not self.host.startswith("["):
            return f"[{self.host}]:{self.port}"
        return f"{self.host}:{self.port}"


class Resolver(Protocol):
    def resolve(self, sock: socket.socket, peer: tuple[str, int] | None) -> Destination | None:
        ...

    def forget(self, peer: tuple[str, int] | None) -> None:  # pragma: no cover - optional
        ...


class NullResolver:
    """Resolver used when no OS-level redirection is active."""

    def resolve(self, sock: socket.socket, peer: tuple[str, int] | None) -> Destination | None:
        return None

    def forget(self, peer: tuple[str, int] | None) -> None:
        return None


def parse_sockaddr(raw: bytes) -> Destination | None:
    """Parse a ``struct sockaddr``/``sockaddr_in``/``sockaddr_in6`` blob."""
    if len(raw) < 4:
        return None
    family = struct.unpack("!H", raw[0:2])[0]
    port = struct.unpack("!H", raw[2:4])[0]
    if family == socket.AF_INET and len(raw) >= 8:
        return Destination(socket.inet_ntoa(raw[4:8]), port)
    if family == socket.AF_INET6 and len(raw) >= 24:
        return Destination(socket.inet_ntop(socket.AF_INET6, raw[8:24]), port)
    return None


class SoOriginalDstResolver:
    """Linux resolver: read the destination saved by ``REDIRECT``."""

    def resolve(self, sock: socket.socket, peer: tuple[str, int] | None) -> Destination | None:
        try:
            raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ORIGINAL_DST, 16)
        except (OSError, AttributeError):
            return None
        return parse_sockaddr(raw)

    def forget(self, peer: tuple[str, int] | None) -> None:
        return None


class RouterMappingResolver:
    """Windows resolver: ask the WinDivert router for the recorded destination."""

    def __init__(self, router) -> None:
        self._router = router

    def resolve(self, sock: socket.socket, peer: tuple[str, int] | None) -> Destination | None:
        if peer is None:
            return None
        return self._router.take_destination(peer[0], peer[1])

    def forget(self, peer: tuple[str, int] | None) -> None:
        if peer is None:
            return None
        self._router.forget_destination(peer[0], peer[1])
