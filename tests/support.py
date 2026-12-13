"""Shared test helpers: echo/HTTP servers and fake proxies."""

from __future__ import annotations

import asyncio
import base64
import socket
import struct
from typing import Dict, List, Optional, Tuple


async def _pipe(
    first_reader: asyncio.StreamReader,
    first_writer: asyncio.StreamWriter,
    second_reader: asyncio.StreamReader,
    second_writer: asyncio.StreamWriter,
) -> None:
    async def pump(source: asyncio.StreamReader, sink: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await source.read(65536)
                if not data:
                    break
                sink.write(data)
                await sink.drain()
        except (asyncio.CancelledError, ConnectionError):
            pass
        finally:
            try:
                sink.close()
            except Exception:
                pass

    await asyncio.gather(
        pump(first_reader, second_writer),
        pump(second_reader, first_writer),
        return_exceptions=True,
    )


class EchoServer:
    """Loopback TCP server that echoes everything it receives."""

    def __init__(self) -> None:
        self.server: Optional[asyncio.Server] = None
        self.port: Optional[int] = None
        self.received = bytearray()

    async def start(self) -> "EchoServer":
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                self.received.extend(data)
                writer.write(data)
                await writer.drain()
        except (asyncio.CancelledError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None


class HttpOriginServer(EchoServer):
    """Minimal HTTP/1.1 origin server returning ``hello``."""

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            pass
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        try:
            await writer.drain()
        finally:
            writer.close()


class FakeHttpProxy:
    """Tiny HTTP CONNECT proxy used to exercise :class:`HttpConnectUpstream`."""

    def __init__(self, require_auth: Optional[str] = None, status: int = 200) -> None:
        self.require_auth = require_auth
        self.status = status
        self.server: Optional[asyncio.Server] = None
        self.port: Optional[int] = None
        self.connections: List[str] = []

    async def start(self) -> "FakeHttpProxy":
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            request = await reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            writer.close()
            return
        self.connections.append(request.decode("latin-1"))
        if self.require_auth is not None:
            expected = (
                "proxy-authorization: basic "
                + base64.b64encode(self.require_auth.encode("utf-8")).decode("ascii").lower()
            )
            if expected not in request.decode("latin-1").lower():
                writer.write(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
                await writer.drain()
                writer.close()
                return
        if self.status != 200:
            writer.write(f"HTTP/1.1 {self.status} Test Failure\r\nContent-Length: 0\r\n\r\n".encode("latin-1"))
            await writer.drain()
            writer.close()
            return
        first_line = self.connections[-1].split("\r\n", 1)[0]
        target = first_line.split(" ", 2)[1]
        host, port_text = target.rsplit(":", 1)
        try:
            upstream_reader, upstream_writer = await asyncio.open_connection(host, int(port_text))
        except OSError:
            writer.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await writer.drain()
            writer.close()
            return
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await _pipe(reader, writer, upstream_reader, upstream_writer)

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None


class FakeSocks5Proxy:
    """Tiny SOCKS5 proxy (RFC 1928 + RFC 1929) used to exercise Socks5Upstream."""

    def __init__(self, require_auth: Optional[str] = None, reply_code: int = 0) -> None:
        self.require_auth = require_auth
        self.reply_code = reply_code
        self.server: Optional[asyncio.Server] = None
        self.port: Optional[int] = None
        self.connections: List[Dict] = []
        self.auth: List[Tuple[str, str]] = []

    async def start(self) -> "FakeSocks5Proxy":
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            header = await reader.readexactly(2)
            methods = await reader.readexactly(header[1])
            if self.require_auth is not None:
                if b"\x02" not in methods:
                    writer.write(b"\x05\xff")
                    await writer.drain()
                    writer.close()
                    return
                writer.write(b"\x05\x02")
                await writer.drain()
                await reader.readexactly(1)  # version
                username_length = (await reader.readexactly(1))[0]
                username = (await reader.readexactly(username_length)).decode("utf-8")
                password_length = (await reader.readexactly(1))[0]
                password = (await reader.readexactly(password_length)).decode("utf-8")
                self.auth.append((username, password))
                writer.write(b"\x01\x00")
                await writer.drain()
            else:
                writer.write(b"\x05\x00")
                await writer.drain()
            request = await reader.readexactly(4)
            atyp = request[3]
            if atyp == 1:
                host = socket.inet_ntoa(await reader.readexactly(4))
                host_type = 1
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await reader.readexactly(16))
                host_type = 4
            elif atyp == 3:
                length = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(length)).decode("utf-8")
                host_type = 3
            else:
                writer.close()
                return
            port = struct.unpack("!H", await reader.readexactly(2))[0]
            self.connections.append({"host": host, "port": port, "type": host_type})
            if self.reply_code != 0:
                writer.write(b"\x05" + bytes([self.reply_code]) + b"\x00\x01" + b"\x00" * 4)
                await writer.drain()
                writer.close()
                return
            try:
                upstream_reader, upstream_writer = await asyncio.open_connection(host, port)
            except OSError:
                writer.write(b"\x05\x05\x00\x01" + b"\x00" * 4)
                await writer.drain()
                writer.close()
                return
            writer.write(b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00" * 2)
            await writer.drain()
            await _pipe(reader, writer, upstream_reader, upstream_writer)
        except (asyncio.IncompleteReadError, ConnectionError):
            try:
                writer.close()
            except Exception:
                pass

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None


class StaticResolver:
    """Resolver that always returns the same destination."""

    def __init__(self, destination) -> None:
        if isinstance(destination, tuple):
            from c2p.destination import Destination

            destination = Destination(*destination)
        self.destination = destination
        self.forgotten = []

    def resolve(self, sock, peer):
        return self.destination

    def forget(self, peer) -> None:
        self.forgotten.append(peer)


class FailingUpstream:
    """Upstream that always fails with a configurable error."""

    def __init__(self, error: Exception) -> None:
        self.error = error

    def describe(self) -> str:
        return "failing upstream"

    async def connect(self, host, port):
        raise self.error

    async def close(self) -> None:
        return None
