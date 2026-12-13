"""Tests for ``c2p run`` helpers."""

from __future__ import annotations

import os
import sys
import unittest

from c2p.config import EngineOptions, ProxyConfig
from c2p.log import Log
from c2p.run import build_env, proxy_url, run
from c2p.router import Router

from .support import FakeHttpProxy


class FakeRouter(Router):
    def __init__(self) -> None:
        self.installed = []

    def available(self) -> bool:
        return True

    def install(self, pid: int, port: int, block_quic: bool = False) -> None:
        self.installed.append(pid)

    def uninstall(self, pid: int) -> None:
        pass

    def describe(self) -> str:
        return "fake router"


class RunTests(unittest.TestCase):
    def test_proxy_url(self):
        self.assertEqual(proxy_url(ProxyConfig(kind="http", host="1.2.3.4", port=8080)), "http://1.2.3.4:8080")
        self.assertEqual(proxy_url(ProxyConfig(kind="socks5", host="1.2.3.4", port=1080)), "socks5h://1.2.3.4:1080")
        self.assertEqual(
            proxy_url(ProxyConfig(kind="socks5", host="1.2.3.4", port=1080, username="u", password="p@ss")),
            "socks5h://u:p%40ss@1.2.3.4:1080",
        )

    def test_env(self):
        config = ProxyConfig(kind="socks5", host="1.2.3.4", port=1080)
        env = build_env(config)
        self.assertEqual(env["http_proxy"], "socks5h://1.2.3.4:1080")
        self.assertEqual(env["ALL_PROXY"], "socks5h://1.2.3.4:1080")
        self.assertIn("localhost", env["NO_PROXY"])
        self.assertIn("127.0.0.1", env["NO_PROXY"])

    def test_run_returns_exit_code(self):
        import asyncio

        proxy = asyncio.run(FakeHttpProxy().start())
        try:
            router = FakeRouter()
            code = run(
                [sys.executable, "-c", "print('ok')"],
                ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port),
                EngineOptions(),
                Log(),
                router=router,
            )
            self.assertEqual(code, 0)
        finally:
            asyncio.run(proxy.stop())


if __name__ == "__main__":
    unittest.main()
