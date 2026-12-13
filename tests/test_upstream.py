"""Tests for proxy configuration parsing and upstream handshakes."""

from __future__ import annotations

import unittest

from c2p.config import ProxyConfig
from c2p.upstream import (
    DirectUpstream,
    HttpConnectUpstream,
    Socks5Upstream,
    UpstreamAuthError,
    UpstreamError,
    test_proxy,
)

from .support import EchoServer, FakeHttpProxy, FakeSocks5Proxy


class ProxyConfigTests(unittest.TestCase):
    def test_http_url(self):
        config = ProxyConfig.from_url("http://127.0.0.1:8080")
        self.assertEqual(config.kind, "http")
        self.assertEqual((config.host, config.port), ("127.0.0.1", 8080))
        self.assertFalse(config.use_tls)

    def test_https_url_uses_tls(self):
        config = ProxyConfig.from_url("https://proxy.example:8443")
        self.assertEqual(config.kind, "http")
        self.assertTrue(config.use_tls)
        self.assertEqual(config.port, 8443)

    def test_socks5_url_with_credentials(self):
        config = ProxyConfig.from_url("socks5://user:p%40ss@127.0.0.1:1080")
        self.assertEqual(config.kind, "socks5")
        self.assertEqual(config.username, "user")
        self.assertEqual(config.password, "p@ss")

    def test_bare_host_uses_default_kind(self):
        config = ProxyConfig.from_url("127.0.0.1:1080", default_kind="socks5")
        self.assertEqual(config.kind, "socks5")
        self.assertEqual(config.port, 1080)

    def test_unsupported_scheme(self):
        with self.assertRaises(ValueError):
            ProxyConfig.from_url("socks4://127.0.0.1:1080")

    def test_redacted_hides_password(self):
        config = ProxyConfig.from_url("socks5://user:secret@127.0.0.1:1080")
        self.assertNotIn("secret", config.redacted())
        self.assertIn("auth", config.redacted())


class UpstreamHandshakeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.echo = await EchoServer().start()
        self.addAsyncCleanup(self.echo.stop)

    async def test_http_connect(self):
        proxy = await FakeHttpProxy().start()
        self.addAsyncCleanup(proxy.stop)
        upstream = HttpConnectUpstream(ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port))
        reader, writer = await upstream.connect("127.0.0.1", self.echo.port)
        self.assertTrue(proxy.connections[0].startswith(f"CONNECT 127.0.0.1:{self.echo.port}"))
        writer.write(b"hello")
        await writer.drain()
        self.assertEqual(await reader.readexactly(5), b"hello")
        writer.close()
        await writer.wait_closed()

    async def test_http_connect_requires_auth(self):
        proxy = await FakeHttpProxy(require_auth="user:pass").start()
        self.addAsyncCleanup(proxy.stop)
        upstream = HttpConnectUpstream(ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port))
        with self.assertRaises(UpstreamAuthError):
            await upstream.connect("127.0.0.1", self.echo.port)

    async def test_http_connect_sends_credentials(self):
        proxy = await FakeHttpProxy(require_auth="user:pass").start()
        self.addAsyncCleanup(proxy.stop)
        config = ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port, username="user", password="pass")
        upstream = HttpConnectUpstream(config)
        reader, writer = await upstream.connect("127.0.0.1", self.echo.port)
        self.assertIn("proxy-authorization: basic", proxy.connections[0].lower())
        writer.close()
        await writer.wait_closed()

    async def test_http_connect_refused(self):
        proxy = await FakeHttpProxy(status=403).start()
        self.addAsyncCleanup(proxy.stop)
        upstream = HttpConnectUpstream(ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port))
        with self.assertRaises(UpstreamError) as ctx:
            await upstream.connect("127.0.0.1", self.echo.port)
        self.assertIn("403", str(ctx.exception))

    async def test_socks5_no_auth(self):
        proxy = await FakeSocks5Proxy().start()
        self.addAsyncCleanup(proxy.stop)
        upstream = Socks5Upstream(ProxyConfig(kind="socks5", host="127.0.0.1", port=proxy.port))
        reader, writer = await upstream.connect("127.0.0.1", self.echo.port)
        self.assertEqual(proxy.connections[-1]["host"], "127.0.0.1")
        self.assertEqual(proxy.connections[-1]["port"], self.echo.port)
        self.assertEqual(proxy.connections[-1]["type"], 1)
        writer.write(b"ping")
        await writer.drain()
        self.assertEqual(await reader.readexactly(4), b"ping")
        writer.close()
        await writer.wait_closed()

    async def test_socks5_domain_address(self):
        proxy = await FakeSocks5Proxy().start()
        self.addAsyncCleanup(proxy.stop)
        upstream = Socks5Upstream(ProxyConfig(kind="socks5", host="127.0.0.1", port=proxy.port))
        with self.assertRaises(UpstreamError):
            await upstream.connect("example.invalid", 443)
        self.assertEqual(proxy.connections[-1]["type"], 3)
        self.assertEqual(proxy.connections[-1]["host"], "example.invalid")

    async def test_socks5_username_password(self):
        proxy = await FakeSocks5Proxy(require_auth="user:pass").start()
        self.addAsyncCleanup(proxy.stop)
        config = ProxyConfig(kind="socks5", host="127.0.0.1", port=proxy.port, username="user", password="pass")
        upstream = Socks5Upstream(config)
        reader, writer = await upstream.connect("127.0.0.1", self.echo.port)
        self.assertEqual(proxy.auth, [("user", "pass")])
        writer.close()
        await writer.wait_closed()

    async def test_socks5_auth_rejected(self):
        proxy = await FakeSocks5Proxy(require_auth="user:pass").start()
        self.addAsyncCleanup(proxy.stop)
        upstream = Socks5Upstream(ProxyConfig(kind="socks5", host="127.0.0.1", port=proxy.port))
        with self.assertRaises(UpstreamError):
            await upstream.connect("127.0.0.1", self.echo.port)

    async def test_socks5_error_code(self):
        proxy = await FakeSocks5Proxy(reply_code=5).start()
        self.addAsyncCleanup(proxy.stop)
        upstream = Socks5Upstream(ProxyConfig(kind="socks5", host="127.0.0.1", port=proxy.port))
        with self.assertRaises(UpstreamError) as ctx:
            await upstream.connect("127.0.0.1", self.echo.port)
        self.assertIn("connection refused", str(ctx.exception))

    async def test_direct_upstream(self):
        upstream = DirectUpstream()
        reader, writer = await upstream.connect("127.0.0.1", self.echo.port)
        writer.write(b"direct")
        await writer.drain()
        self.assertEqual(await reader.readexactly(6), b"direct")
        writer.close()
        await writer.wait_closed()

    async def test_probe_proxy(self):
        proxy = await FakeHttpProxy().start()
        self.addAsyncCleanup(proxy.stop)
        config = ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port)
        self.assertIsNone(await test_proxy(config, host="127.0.0.1", port=self.echo.port))

    async def test_probe_proxy_failure(self):
        proxy = await FakeHttpProxy(status=403).start()
        self.addAsyncCleanup(proxy.stop)
        config = ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port)
        error = await test_proxy(config, host="127.0.0.1", port=self.echo.port)
        self.assertIsNotNone(error)
        self.assertIn("403", error)


if __name__ == "__main__":
    unittest.main()
