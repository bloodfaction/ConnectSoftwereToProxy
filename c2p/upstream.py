"""Client-side implementations of upstream proxies.

Three flavours are provided:

* :class:`HttpConnectUpstream` — HTTP CONNECT (optionally over TLS).
* :class:`Socks5Upstream` — SOCKS5 with optional username/password auth.
* :class:`DirectUpstream` — plain TCP (used by tests and by ``--no-proxy``).

Each ``connect(host, port)`` returns an already-established
``(StreamReader, StreamWriter)`` pair that can be piped to the application.
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import socket
import ssl
import struct
from abc import ABC, abstractmethod

from .config import ProxyConfig

SOCKS5_ERRORS = {
    1: "general failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


class UpstreamError(RuntimeError):
    """Base error for upstream failures."""


class UpstreamAuthError(UpstreamError):
    """The proxy rejected the supplied credentials."""


def _authority(host: str, port: int) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]:{port}"
    return f"{host}:{port}"


class Upstream(ABC):
    """Base class."""

    def __init__(self, config: ProxyConfig) -> None:
        self._config = config

    def describe(self) -> str:
        return self._config.redacted()

    async def close(self) -> None:  # pragma: no cover - default no-op
        return None

    @abstractmethod
    async def connect(self, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        raise NotImplementedError


class _TcpUpstream(Upstream):
    async def _open(self) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        kwargs: dict = {}
        if self._config.use_tls:
            kwargs["ssl"] = ssl.create_default_context()
        return await asyncio.wait_for(
            asyncio.open_connection(self._config.host, self._config.port, **kwargs),
            timeout=self._config.timeout,
        )


class HttpConnectUpstream(_TcpUpstream):
    """HTTP CONNECT proxy."""

    async def connect(self, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await self._open()
        target = _authority(host, port)
        lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
        if self._config.username:
            credentials = f"{self._config.username}:{self._config.password or ''}"
            token = base64.b64encode(credentials.encode("utf-8")).decode("ascii")
            lines.append(f"Proxy-Authorization: Basic {token}")
        request = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        writer.write(request)
        await writer.drain()
        try:
            status = await self._read_status(reader)
        except (asyncio.IncompleteReadError, ConnectionError, OSError) as exc:
            writer.close()
            raise UpstreamError(f"proxy closed the connection during CONNECT: {exc}") from exc
        if status == 407:
            writer.close()
            raise UpstreamAuthError("proxy requires authentication (HTTP 407)")
        if status != 200:
            writer.close()
            raise UpstreamError(f"proxy refused CONNECT (HTTP {status})")
        return reader, writer

    async def _read_status(self, reader: asyncio.StreamReader) -> int:
        line = await reader.readline()
        if not line:
            raise UpstreamError("empty response from proxy")
        parts = line.decode("latin-1", "replace").split(" ", 2)
        if len(parts) < 2 or not parts[1].isdigit():
            raise UpstreamError(f"malformed proxy response: {line!r}")
        status = int(parts[1])
        # Drain headers up to the blank line (bounded).
        total = len(line)
        while True:
            header = await reader.readline()
            if not header:
                break
            total += len(header)
            if total > 65536:
                raise UpstreamError("proxy response headers too large")
            if header in (b"\r\n", b"\n"):
                break
        return status


class Socks5Upstream(_TcpUpstream):
    """SOCKS5 proxy (RFC 1928), with optional username/password auth (RFC 1929)."""

    async def connect(self, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        reader, writer = await self._open()
        await self._negotiate_auth(reader, writer)
        request = bytearray([5, 1, 0]) + self._encode_address(host, port)
        writer.write(bytes(request))
        await writer.drain()
        try:
            reply = await reader.readexactly(4)
        except asyncio.IncompleteReadError as exc:
            writer.close()
            raise UpstreamError("proxy closed the connection during the SOCKS5 handshake") from exc
        if reply[1] != 0:
            writer.close()
            detail = SOCKS5_ERRORS.get(reply[1], "unknown error")
            raise UpstreamError(f"SOCKS5 proxy returned error {reply[1]}: {detail}")
        atyp = reply[3]
        try:
            if atyp == 1:
                await reader.readexactly(4)
                await reader.readexactly(2)  # bound port
            elif atyp == 4:
                await reader.readexactly(16)
                await reader.readexactly(2)  # bound port
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                await reader.readexactly(length)
                await reader.readexactly(2)  # bound port
            else:
                writer.close()
                raise UpstreamError(f"SOCKS5 proxy returned unsupported address type {atyp}")
        except asyncio.IncompleteReadError as exc:
            writer.close()
            raise UpstreamError("truncated SOCKS5 reply") from exc
        return reader, writer

    async def _negotiate_auth(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if self._config.username is not None:
            writer.write(b"\x05\x02\x00\x02")
            await writer.drain()
            try:
                method = await reader.readexactly(2)
            except asyncio.IncompleteReadError as exc:
                writer.close()
                raise UpstreamError("truncated SOCKS5 greeting reply") from exc
            if method[1] != 2:
                writer.close()
                raise UpstreamError(
                    f"proxy does not accept username/password authentication (method {method[1]})"
                )
            user = self._config.username.encode("utf-8")
            password = (self._config.password or "").encode("utf-8")
            if len(user) > 255 or len(password) > 255:
                writer.close()
                raise UpstreamError("SOCKS5 credentials must be at most 255 bytes")
            writer.write(b"\x01" + bytes([len(user)]) + user + bytes([len(password)]) + password)
            await writer.drain()
            try:
                status = await reader.readexactly(2)
            except asyncio.IncompleteReadError as exc:
                writer.close()
                raise UpstreamError("truncated SOCKS5 authentication reply") from exc
            if status[1] != 0:
                writer.close()
                raise UpstreamAuthError("SOCKS5 authentication failed")
            return
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        try:
            method = await reader.readexactly(2)
        except asyncio.IncompleteReadError as exc:
            writer.close()
            raise UpstreamError("truncated SOCKS5 greeting reply") from exc
        if method[1] != 0:
            writer.close()
            detail = SOCKS5_ERRORS.get(method[1], "unknown error")
            raise UpstreamError(f"proxy refused the no-auth method ({detail})")

    @staticmethod
    def _encode_address(host: str, port: int) -> bytes:
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            ip = None
        if ip is not None and ip.version == 4:
            return b"\x01" + ip.packed + struct.pack("!H", port)
        if ip is not None and ip.version == 6:
            return b"\x04" + ip.packed + struct.pack("!H", port)
        try:
            domain = host.encode("idna")
        except UnicodeError as exc:
            raise UpstreamError(f"invalid hostname {host!r}") from exc
        if len(domain) > 255:
            raise UpstreamError("hostname longer than 255 bytes")
        return b"\x03" + bytes([len(domain)]) + domain + struct.pack("!H", port)


class DirectUpstream(Upstream):
    """Plain TCP connection, no proxy (useful for tests and ``--direct``)."""

    def __init__(self) -> None:
        super().__init__(ProxyConfig(kind="http", host="", port=0))

    def describe(self) -> str:
        return "direct connection"

    async def connect(self, host: str, port: int) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        return await asyncio.wait_for(asyncio.open_connection(host, port), timeout=15.0)


def upstream_from_config(config: ProxyConfig) -> Upstream:
    if config.kind == "socks5":
        return Socks5Upstream(config)
    return HttpConnectUpstream(config)


async def test_proxy(config: ProxyConfig, host: str = "1.1.1.1", port: int = 443) -> str | None:
    """Try to reach ``host:port`` through the proxy; return an error string or None."""
    upstream = upstream_from_config(config)
    try:
        reader, writer = await upstream.connect(host, port)
    except UpstreamAuthError as exc:
        return str(exc)
    except UpstreamError as exc:
        return str(exc)
    except (OSError, asyncio.TimeoutError) as exc:
        return f"cannot reach proxy: {exc}"
    writer.close()
    try:
        await writer.wait_closed()
    except Exception:
        pass
    return None
