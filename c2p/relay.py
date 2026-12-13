"""The local relay.

The relay is the piece that actually terminates the redirected TCP connections
and opens the upstream connection.  It speaks two families of protocols:

1. *Explicit proxy protocols* — HTTP CONNECT and SOCKS5, used when an
   application is configured to use ``127.0.0.1:<port>`` as its proxy.
2. *Transparent traffic* — raw bytes forwarded unchanged (TLS, SSH, custom
   protocols...).  The destination is recovered from the OS (see
   :mod:`c2p.destination`).

Plain HTTP requests without a proxy handshake are handled in origin-form
(``GET /path``) or absolute-form (``GET http://host/path``) and forwarded
through the upstream proxy.
"""

from __future__ import annotations

import asyncio
import socket
import struct
import time
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlsplit

from .destination import Destination, NullResolver, Resolver
from .log import Log
from .upstream import Upstream, UpstreamAuthError, UpstreamError

HTTP_METHODS = (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS", b"PATCH", b"TRACE")
REASONS = {407: "Proxy Authentication Required", 403: "Forbidden", 502: "Bad Gateway"}


@dataclass
class Negotiated:
    destination: Destination
    protocol: str
    reply: Optional[bytes] = None
    pending: bytes = b""
    forget_on_close: bool = False


class PrefixedReader:
    """``asyncio.StreamReader`` wrapper that replays bytes already consumed."""

    def __init__(self, reader: asyncio.StreamReader, prefix: bytes = b"") -> None:
        self._reader = reader
        self._prefix = bytearray(prefix)

    async def read(self, n: int = -1) -> bytes:
        if n == 0:
            return b""
        if n < 0:
            data = bytes(self._prefix) + await self._reader.read(-1)
            self._prefix.clear()
            return data
        if not self._prefix:
            return await self._reader.read(n)
        take = bytes(self._prefix[:n])
        del self._prefix[:n]
        if len(take) == n:
            return take
        return take + await self._reader.readexactly(n - len(take))

    async def readexactly(self, n: int) -> bytes:
        data = await self.read(n)
        if len(data) < n:
            raise asyncio.IncompleteReadError(data, n)
        return data

    def take_prefix(self) -> bytes:
        """Return and clear bytes buffered ahead of the reader."""
        data = bytes(self._prefix)
        self._prefix.clear()
        return data

    async def read_until(self, delimiter: bytes) -> bytes:
        while True:
            index = self._prefix.find(delimiter)
            if index >= 0:
                end = index + len(delimiter)
                data = bytes(self._prefix[:end])
                del self._prefix[:end]
                return data
            chunk = await self._reader.read(4096)
            if not chunk:
                return bytes(self._prefix)
            self._prefix.extend(chunk)


class RelayServer:
    """Local TCP relay bound to ``127.0.0.1``."""

    def __init__(
        self,
        upstream: Upstream,
        resolver: Optional[Resolver] = None,
        host: str = "127.0.0.1",
        port: int = 10809,
        log: Optional[Log] = None,
        handshake_timeout: float = 15.0,
        max_header_bytes: int = 65536,
    ) -> None:
        self.upstream = upstream
        self.resolver = resolver or NullResolver()
        self.host = host
        self.port = port
        self.log = log or Log()
        self.handshake_timeout = handshake_timeout
        self.max_header_bytes = max_header_bytes
        self._servers: list[asyncio.Server] = []
        self._started_at: Optional[float] = None
        self.connections = 0
        self.bytes_transferred = 0
        self.last_error: Optional[str] = None

    # ------------------------------------------------------------------ API
    async def start(self) -> int:
        servers: list[asyncio.Server] = []
        try:
            servers.append(
                await asyncio.start_server(self._client_connected, self.host, self.port, backlog=128)
            )
        except OSError:
            pass
        # IPv6 loopback: Windows rewrites IPv6 destinations to ::1, and the
        # Linux ip6tables rules redirect to the same port.
        try:
            servers.append(
                await asyncio.start_server(
                    self._client_connected, "::1", self.port, backlog=128, family=socket.AF_INET6
                )
            )
        except OSError:
            pass
        if not servers:
            raise OSError("could not bind the local relay socket")
        self._servers = servers
        self.port = servers[0].sockets[0].getsockname()[1]
        self._started_at = time.time()
        return self.port

    async def stop(self) -> None:
        for server in self._servers:
            server.close()
            try:
                await server.wait_closed()
            except Exception:
                pass
        self._servers = []
        self._started_at = None

    def status(self) -> dict:
        uptime = None
        if self._started_at is not None:
            uptime = round(time.time() - self._started_at, 1)
        return {
            "host": self.host,
            "port": self.port,
            "running": bool(self._servers),
            "connections": self.connections,
            "bytes": self.bytes_transferred,
            "uptime": uptime,
        }

    # ------------------------------------------------------------- internals
    async def _client_connected(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        self.connections += 1
        try:
            negotiated = await self._negotiate(reader, writer, peer)
            if negotiated is None:
                return
            try:
                up_reader, up_writer = await self.upstream.connect(negotiated.destination.host, negotiated.destination.port)
            except UpstreamAuthError as exc:
                if negotiated.forget_on_close:
                    self.resolver.forget(peer)
                await self._reject(writer, negotiated.protocol, 407, str(exc))
                return
            except (UpstreamError, OSError, asyncio.TimeoutError) as exc:
                if negotiated.forget_on_close:
                    self.resolver.forget(peer)
                self.last_error = str(exc)
                self.log.warn(f"upstream failed for {negotiated.destination.authority()}: {exc}")
                await self._reject(writer, negotiated.protocol, 502, str(exc))
                return
            if negotiated.pending:
                up_writer.write(negotiated.pending)
                await up_writer.drain()
            if negotiated.reply:
                writer.write(negotiated.reply)
                await writer.drain()
            try:
                await self._pipe(PrefixedReader(reader), writer, up_reader, up_writer)
            finally:
                if negotiated.forget_on_close:
                    self.resolver.forget(peer)
                for stream in (writer, up_writer):
                    try:
                        stream.close()
                    except Exception:
                        pass
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # pragma: no cover - defensive
            self.last_error = str(exc)
            self.log.debug(f"connection handler error: {exc!r}")
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _negotiate(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, peer) -> Optional[Negotiated]:
        try:
            head = await asyncio.wait_for(reader.read(self.max_header_bytes), timeout=self.handshake_timeout)
        except asyncio.TimeoutError:
            return None
        if not head:
            return None
        pr = PrefixedReader(reader, head)

        if head[:1] == b"\x05" and len(head) > 1 and head[1] in (1, 2, 3):
            return await self._socks5(pr, writer, peer)
        first_line = head.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
        upper = first_line.upper()
        if upper.startswith(b"CONNECT "):
            target, _ = await self._read_header_target(pr, head)
            if target is None:
                return None
            host, port = target
            # The client's CONNECT request is *not* replayed: the upstream
            # object performs its own CONNECT handshake with the proxy.
            return Negotiated(
                Destination(host, port),
                "connect",
                b"HTTP/1.1 200 Connection Established\r\n\r\n",
            )
        if upper.startswith(b"CONNECT") and len(upper) < 8:
            return None  # incomplete first line, wait for more
        if upper.split(b" ", 1)[0] in HTTP_METHODS:
            lowered_line = upper.lower()
            if b"http://" in lowered_line or b"https://" in lowered_line:
                target, raw = await self._read_header_target(pr, head)
                if target is None:
                    return None
                host, port = target
                return Negotiated(Destination(host, port), "http-absolute", pending=raw + pr.take_prefix())
            # Origin-form request: use the Host header.
            target, raw = await self._read_host_header(pr, head)
            if not target:
                self.log.warn("HTTP request without a Host header was dropped")
                return None
            host, port = target
            return Negotiated(Destination(host, port), "http-origin", pending=raw + pr.take_prefix())
        # Nothing that looks like a proxy handshake: treat as transparent traffic.
        destination = self.resolver.resolve(writer.get_extra_info("socket"), peer)
        if destination is None:
            self.log.debug("transparent connection without a known destination was dropped")
            return None
        # Bytes already consumed while sniffing the protocol belong to the
        # application stream and must be replayed to the upstream server.
        return Negotiated(destination, "transparent", pending=head, forget_on_close=True)

    async def _request_bytes(self, pr: PrefixedReader, head: bytes) -> bytes:
        if b"\r\n\r\n" not in head and b"\n\n" not in head:
            return head + await pr.read_until(b"\r\n\r\n")
        return head

    async def _read_header_target(self, pr: PrefixedReader, head: bytes):
        raw = await self._request_bytes(pr, head)
        first_line = raw.split(b"\r\n", 1)[0].split(b"\n", 1)[0]
        parts = first_line.split(b" ")
        if len(parts) < 3:
            return None, raw
        target = parts[1].decode("latin-1", "replace")
        if target.lower().startswith("http://") or target.lower().startswith("https://"):
            parsed = urlsplit(target)
            host = parsed.hostname
            try:
                port = parsed.port
            except ValueError:
                return None
            if port is None:
                port = 443 if target.lower().startswith("https://") else 80
            if not host or not (0 < port < 65536):
                return None, raw
            return (host, port), raw
        if target.startswith("["):
            # [ipv6]:port
            end = target.find("]")
            if end < 0 or end + 1 >= len(target) or target[end + 1] != ":":
                return None, raw
            host = target[1:end]
            port_text = target[end + 2:]
        elif ":" in target:
            host, port_text = target.rsplit(":", 1)
        else:
            host, port_text = target, "80"
        try:
            port = int(port_text)
        except ValueError:
            return None, raw
        if not (0 < port < 65536):
            return None, raw
        return (host, port), raw

    async def _read_host_header(self, pr: PrefixedReader, head: bytes):
        raw = await self._request_bytes(pr, head)
        for line in raw.split(b"\r\n"):
            if line.lower().startswith(b"host:"):
                value = line.split(b":", 1)[1].strip().decode("latin-1", "replace")
                if value.lower() == "proxy-connection":
                    continue
                if value.startswith("["):
                    end = value.find("]")
                    if end < 0 or end + 1 >= len(value) or value[end + 1] != ":":
                        return None, raw
                    host, port_text = value[1:end], value[end + 2:]
                elif ":" in value:
                    host, port_text = value.rsplit(":", 1)
                else:
                    host, port_text = value, "80"
                try:
                    port = int(port_text)
                except ValueError:
                    return None, raw
                if host and 0 < port < 65536:
                    return (host, port), raw
        return None, raw

    async def _socks5(self, pr: PrefixedReader, writer: asyncio.StreamWriter, peer) -> Optional[Negotiated]:
        header = await pr.readexactly(2)
        if header[0] != 5:
            return None
        methods = await pr.readexactly(header[1])
        if b"\x00" not in methods:
            writer.write(b"\x05\xff")
            await writer.drain()
            self.log.debug("SOCKS5 client did not offer the no-auth method")
            return None
        writer.write(b"\x05\x00")
        await writer.drain()
        request = await pr.readexactly(4)
        if request[0] != 5 or request[1] != 1:
            await self._socks_reply(writer, 7)
            return None
        atyp = request[3]
        try:
            if atyp == 1:
                host = socket.inet_ntoa(await pr.readexactly(4))
            elif atyp == 4:
                host = socket.inet_ntop(socket.AF_INET6, await pr.readexactly(16))
            elif atyp == 3:
                length = (await pr.readexactly(1))[0]
                host = (await pr.readexactly(length)).decode("utf-8", "replace")
            else:
                await self._socks_reply(writer, 8)
                return None
            port = struct.unpack("!H", await pr.readexactly(2))[0]
        except asyncio.IncompleteReadError:
            await self._socks_reply(writer, 1)
            return None
        reply = b"\x05\x00\x00\x01" + b"\x00" * 4 + b"\x00" * 2
        # The upstream performs its own SOCKS5 handshake; do not forward the
        # client's greeting/request bytes to it.
        return Negotiated(Destination(host, port), "socks5", reply)

    @staticmethod
    async def _socks_reply(writer: asyncio.StreamWriter, code: int) -> None:
        writer.write(b"\x05" + bytes([code]) + b"\x00\x01" + b"\x00" * 4 + b"\x00" * 2)
        await writer.drain()

    async def _reject(self, writer: asyncio.StreamWriter, protocol: str, code: int, message: str) -> None:
        try:
            if protocol == "connect":
                reason = REASONS.get(code, "Error")
                writer.write(
                    f"HTTP/1.1 {code} {reason}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".encode("latin-1")
                )
                await writer.drain()
            elif protocol == "socks5":
                await self._socks_reply(writer, 1)
        except (ConnectionError, OSError):
            pass
        if message:
            self.log.debug(f"rejected {protocol} connection: {message}")

    async def _pipe(
        self,
        client_reader: PrefixedReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        async def client_to_upstream() -> None:
            while True:
                data = await client_reader.read(65536)
                if not data:
                    break
                self.bytes_transferred += len(data)
                upstream_writer.write(data)
                await upstream_writer.drain()
            try:
                upstream_writer.close()
            except Exception:
                pass

        async def upstream_to_client() -> None:
            while True:
                data = await upstream_reader.read(65536)
                if not data:
                    break
                self.bytes_transferred += len(data)
                client_writer.write(data)
                await client_writer.drain()
            try:
                client_writer.close()
            except Exception:
                pass

        await asyncio.gather(client_to_upstream(), upstream_to_client(), return_exceptions=True)
