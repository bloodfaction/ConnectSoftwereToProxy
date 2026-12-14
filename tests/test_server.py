"""Dashboard API tests (stdlib HTTP server on loopback)."""

from __future__ import annotations

import json
import os
import socketserver
import subprocess
import sys
import threading
import unittest

from c2p.config import ProxyConfig
from c2p.engine import Engine, EngineOptions
from c2p.log import Log
from c2p.server import Dashboard
from c2p.router import Router

from .support import FakeHttpProxy


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            while True:
                data = self.request.recv(65536)
                if not data:
                    break
                self.request.sendall(data)
        except OSError:
            pass


class ThreadedEchoServer:
    """Tiny echo server on its own thread (the dashboard runs its own loop)."""

    def __init__(self) -> None:
        self.httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _EchoHandler)
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self.thread = None

    def start(self) -> "ThreadedEchoServer":
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


class RecordingRouter(Router):
    def __init__(self) -> None:
        self.installed = []
        self.uninstalled = []

    def available(self) -> bool:
        return True

    def install(self, pid: int, port: int, block_quic: bool = False) -> None:
        self.installed.append((pid, port, block_quic))

    def uninstall(self, pid: int) -> None:
        self.uninstalled.append(pid)

    def describe(self) -> str:
        return "recording router"


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.proxy = None
        self.dashboard = None

    def tearDown(self):
        if self.dashboard is not None:
            self.dashboard.stop()
        if self.proxy is not None:
            import asyncio

            asyncio.run(self.proxy.stop())

    def _start(self):
        router = RecordingRouter()
        engine = Engine(log=Log(), options=EngineOptions(), router=router)
        self.dashboard = Dashboard(engine, log=Log(), port=0)
        port = self.dashboard.start()
        # The fake proxy must live on the dashboard's event loop.
        self.proxy = self.dashboard.runner.submit(FakeHttpProxy().start())
        self.base = f"http://127.0.0.1:{port}"
        self.router = router

    def _get(self, path: str) -> tuple[int, str, dict]:
        import urllib.error
        import urllib.request

        try:
            with urllib.request.urlopen(self.base + path, timeout=10) as response:
                return response.status, response.headers.get("Content-Type", ""), json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get("Content-Type", ""), json.loads(exc.read().decode("utf-8"))

    def _post(self, path: str, payload: dict) -> tuple[int, dict]:
        import urllib.request

        request = urllib.request.Request(
            self.base + path,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return response.status, json.loads(response.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_static_files_and_health(self):
        self._start()
        import urllib.request

        with urllib.request.urlopen(self.base + "/", timeout=10) as response:
            html = response.read().decode("utf-8")
        self.assertIn("c2p", html)
        status, content_type, _ = self._get("/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(content_type.startswith("application/json"))
        with urllib.request.urlopen(self.base + "/static/style.css", timeout=10) as response:
            self.assertIn(b"--accent", response.read())
        # path traversal attempt
        status, _, payload = self._get("/static/%2e%2e/server.py")
        self.assertEqual(status, 404)
        self.assertIn("error", payload)

    def test_state_find_and_start_stop(self):
        self._start()
        import asyncio

        echo = ThreadedEchoServer().start()
        self.addCleanup(echo.stop)
        status, _, payload = self._get("/api/state")
        self.assertEqual(status, 200)
        self.assertFalse(payload["running"])
        status, _, payload = self._get("/api/find?name=python3")
        self.assertTrue(any(item["pid"] == os.getpid() for item in payload["matches"]))
        status, payload = self._post(
            "/api/test-proxy",
            {
                "proxy": {"kind": "http", "host": "127.0.0.1", "port": self.proxy.port},
                "host": "127.0.0.1",
                "port": echo.port,
            },
        )
        self.assertTrue(payload["ok"], payload)
        status, payload = self._post(
            "/api/start",
            {
                "pid": os.getpid(),
                "proxy": {"kind": "http", "host": "127.0.0.1", "port": self.proxy.port},
                "port": 0,
            },
        )
        self.assertTrue(payload["ok"], payload)
        self.assertEqual(payload["pids"], [os.getpid()])
        self.assertEqual(self.router.installed[0][0], os.getpid())
        # A second start while connected is rejected with a clear message.
        status, payload = self._post(
            "/api/start",
            {
                "pid": os.getpid(),
                "proxy": {"kind": "http", "host": "127.0.0.1", "port": self.proxy.port},
                "port": 0,
            },
        )
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        self.assertIn("already", payload["error"])
        status, _, payload = self._get("/api/state")
        self.assertTrue(payload["running"])
        self.assertEqual(payload["local_port"], self.router.installed[0][1])
        status, payload = self._post("/api/stop", {})
        self.assertTrue(payload["ok"])
        self.assertEqual(self.router.uninstalled, [os.getpid()])
        status, _, payload = self._get("/api/state")
        self.assertFalse(payload["running"])

    def test_start_with_multiple_pids(self):
        self._start()
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
        self.addCleanup(child.wait)
        self.addCleanup(child.terminate)
        status, payload = self._post(
            "/api/start",
            {
                "pids": [os.getpid(), child.pid],
                "proxy": {"kind": "http", "host": "127.0.0.1", "port": self.proxy.port},
                "port": 0,
            },
        )
        self.assertTrue(payload["ok"], payload)
        self.assertEqual(set(payload["pids"]), {os.getpid(), child.pid})
        self.assertEqual({pid for pid, _, _ in self.router.installed}, {os.getpid(), child.pid})
        status, payload = self._post("/api/stop", {})
        self.assertTrue(payload["ok"])
        self.assertEqual(set(self.router.uninstalled), {os.getpid(), child.pid})

    def test_test_proxy_failure(self):
        self._start()
        status, payload = self._post(
            "/api/test-proxy",
            {
                "proxy": {"kind": "http", "host": "127.0.0.1", "port": self.proxy.port},
                "host": "127.0.0.1",
                "port": 1,
            },
        )
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["error"])

    def test_log_endpoint(self):
        self._start()
        status, _, payload = self._get("/api/log?n=50")
        self.assertEqual(status, 200)
        self.assertIsInstance(payload["lines"], list)
        status, payload = self._post("/api/log/clear", {})
        self.assertTrue(payload["ok"])

    def test_invalid_proxy(self):
        self._start()
        status, payload = self._post("/api/start", {"pid": os.getpid(), "proxy": {"kind": "http", "host": "", "port": 1}})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])


if __name__ == "__main__":
    unittest.main()
