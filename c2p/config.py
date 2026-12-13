"""Configuration objects shared by the engine, the CLI and the dashboard."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from urllib.parse import unquote, urlsplit

ProxyKind = Literal["http", "socks5"]


@dataclass
class ProxyConfig:
    """Upstream proxy settings.

    ``kind`` is either ``"http"`` (HTTP CONNECT proxy) or ``"socks5"``.
    ``use_tls`` is set when the proxy URL used ``https://``.
    """

    kind: ProxyKind
    host: str
    port: int
    username: str | None = None
    password: str | None = None
    use_tls: bool = False
    timeout: float = 15.0

    @classmethod
    def from_url(cls, value: str, *, default_kind: ProxyKind = "http", timeout: float = 15.0) -> "ProxyConfig":
        raw = value.strip()
        if not raw:
            raise ValueError("empty proxy address")
        if "://" not in raw:
            raw = f"{default_kind}://{raw}"
        parts = urlsplit(raw)
        scheme = parts.scheme.lower()
        if scheme in ("http", "https"):
            kind: ProxyKind = "http"
        elif scheme in ("socks5", "socks5h"):
            kind = "socks5"
        else:
            raise ValueError(
                f"unsupported proxy scheme '{scheme}' (use http://, https:// or socks5://)"
            )
        host = parts.hostname
        if not host:
            raise ValueError("proxy URL has no host")
        if parts.port is not None:
            port = parts.port
        elif scheme == "https":
            port = 443
        elif kind == "socks5":
            port = 1080
        else:
            port = 80
        return cls(
            kind=kind,
            host=host,
            port=port,
            username=unquote(parts.username) if parts.username else None,
            password=unquote(parts.password) if parts.password else None,
            use_tls=scheme == "https",
            timeout=timeout,
        )

    def redacted(self) -> str:
        auth = " · auth" if self.username else ""
        tls = " (TLS)" if self.use_tls else ""
        return f"{self.kind}://{self.host}:{self.port}{tls}{auth}"


@dataclass
class EngineOptions:
    """Local relay and behaviour switches."""

    local_host: str = "127.0.0.1"
    local_port: int = 10809
    block_quic: bool = False
    handshake_timeout: float = 15.0
    max_header_bytes: int = 65536
    connect_timeout: float = 15.0
