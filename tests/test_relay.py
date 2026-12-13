"""End-to-end tests for the local relay: CONNECT, SOCKS5, HTTP and transparent traffic."""

from __future__ import annotations

import asyncio
import socket
import struct
import unittest

from c2p.destination import Destination
from c2p.config import ProxyConfig
from c2p.relay import RelayServer
from c2p.upstream import DirectUpstream, HttpConnectUpstream, Socks5Upstream, UpstreamError

from .support import EchoServer, FakeHttpProxy, FakeSocks5Proxy, HttpOriginServer, StaticResolver, FailingUpstream


class RelayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.echo = await EchoServer().start()
        self.addAsyncCleanup(self.echo.stop)

    async def _start_relay(self, upstream=None, resolver=None, port: int = 0):
        relay = RelayServer(upstream or DirectUpstream(), resolver=resolver, port=port)
        await relay.start()
        self.addAsyncCleanup(relay.stop)
        return relay

    async def test_http_connect_tunnel(self):
        relay = await self._start_relay()
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(
            f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{self.echo.port}\r\n\r\n".encode()
        )
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"200", response.split(b"\r\n")[0])
        payload = b"hello over connect"
        writer.write(payload)
        await writer.drain()
        self.assertEqual(await reader.readexactly(len(payload)), payload)
        self.assertEqual(bytes(self.echo.received), payload)
        writer.close()
        await writer.wait_closed()

    async def test_socks5_client_tunnel(self):
        relay = await self._start_relay()
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(b"\x05\x01\x00")
        await writer.drain()
        self.assertEqual(await reader.readexactly(2), b"\x05\x00")
        writer.write(
            b"\x05\x01\x00\x01"
            + socket.inet_aton("127.0.0.1")
            + struct.pack("!H", self.echo.port)
        )
        await writer.drain()
        reply = await reader.readexactly(10)
        self.assertEqual(reply[0], 5)
        self.assertEqual(reply[1], 0)
        writer.write(b"ping")
        await writer.drain()
        self.assertEqual(await reader.readexactly(4), b"ping")
        writer.close()
        await writer.wait_closed()

    async def test_socks5_client_rejected_without_no_auth(self):
        relay = await self._start_relay()
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(b"\x05\x01\x02")
        await writer.drain()
        self.assertEqual(await reader.readexactly(2), b"\x05\xff")
        writer.close()
        await writer.wait_closed()

    async def test_absolute_form_http_request(self):
        origin = await HttpOriginServer().start()
        self.addAsyncCleanup(origin.stop)
        relay = await self._start_relay()
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(
            f"GET http://127.0.0.1:{origin.port}/hello HTTP/1.1\r\nHost: 127.0.0.1:{origin.port}\r\n\r\n".encode()
        )
        await writer.drain()
        data = await reader.read(1024)
        self.assertIn(b"200 OK", data)
        self.assertIn(b"hello", data)
        writer.close()
        await writer.wait_closed()

    async def test_transparent_raw_traffic(self):
        resolver = StaticResolver(Destination("127.0.0.1", self.echo.port))
        relay = await self._start_relay(resolver=resolver)
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        payload = b"\x16\x03\x01\x00\x2f\x01\x00" + b"tls-ish-bytes"
        writer.write(payload)
        await writer.drain()
        self.assertEqual(await reader.readexactly(len(payload)), payload)
        self.assertEqual(bytes(self.echo.received), payload)
        writer.close()
        await writer.wait_closed()

    async def test_transparent_without_resolver_is_dropped(self):
        relay = await self._start_relay()
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(b"raw")
        await writer.drain()
        data = await asyncio.wait_for(reader.read(100), timeout=2)
        self.assertEqual(data, b"")
        writer.close()
        await writer.wait_closed()

    async def test_upstream_failure_returns_502(self):
        relay = await self._start_relay(FailingUpstream(UpstreamError("boom")))
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"502", response.split(b"\r\n")[0])
        writer.close()
        await writer.wait_closed()

    async def test_http_upstream_auth_failure_returns_407(self):
        proxy = await FakeHttpProxy(require_auth="user:pass").start()
        self.addAsyncCleanup(proxy.stop)
        upstream = HttpConnectUpstream(ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port))
        relay = await self._start_relay(upstream)
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(b"CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"407", response.split(b"\r\n")[0])
        writer.close()
        await writer.wait_closed()

    async def test_socks5_upstream(self):
        proxy = await FakeSocks5Proxy().start()
        self.addAsyncCleanup(proxy.stop)
        upstream = Socks5Upstream(ProxyConfig(kind="socks5", host="127.0.0.1", port=proxy.port))
        relay = await self._start_relay(upstream)
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{self.echo.port}\r\n\r\n".encode())
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"200", response.split(b"\r\n")[0])
        writer.write(b"via socks")
        await writer.drain()
        self.assertEqual(await reader.readexactly(len(b"via socks")), b"via socks")
        self.assertEqual(proxy.connections[-1]["host"], "127.0.0.1")
        self.assertEqual(proxy.connections[-1]["port"], self.echo.port)
        writer.close()
        await writer.wait_closed()

    async def test_http_upstream(self):
        proxy = await FakeHttpProxy().start()
        self.addAsyncCleanup(proxy.stop)
        upstream = HttpConnectUpstream(ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port))
        relay = await self._start_relay(upstream)
        reader, writer = await asyncio.open_connection("127.0.0.1", relay.port)
        writer.write(f"CONNECT 127.0.0.1:{self.echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{self.echo.port}\r\n\r\n".encode())
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"200", response.split(b"\r\n")[0])
        writer.write(b"relayed")
        await writer.drain()
        self.assertEqual(await reader.readexactly(len(b"relayed")), b"relayed")
        writer.close()
        await writer.wait_closed()

    async def test_relay_status(self):
        relay = await self._start_relay()
        status = relay.status()
        self.assertTrue(status["running"])
        self.assertEqual(status["port"], relay.port)
        self.assertIn("connections", status)


if __name__ == "__main__":
    unittest.main()
