"""Engine tests with a recording router (no real iptables/WinDivert needed)."""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from c2p.config import EngineOptions, ProxyConfig
from c2p.engine import Engine, Target, TargetNotFound
from c2p.log import Log
from c2p.router import Router, RouterUnavailable

from .support import EchoServer, FakeHttpProxy


class RecordingRouter(Router):
    def __init__(self, available: bool = True) -> None:
        self.available_flag = available
        self.installed: list = []
        self.uninstalled: list = []
        self.text = "recording router"

    def available(self) -> bool:
        return self.available_flag

    def install(self, pid: int, port: int, block_quic: bool = False) -> None:
        self.installed.append((pid, port, block_quic))

    def uninstall(self, pid: int) -> None:
        self.uninstalled.append(pid)

    def uninstall_all(self) -> None:
        self.uninstalled.extend(pid for pid, _, _ in self.installed)

    def describe(self) -> str:
        return self.text


class EngineTests(unittest.IsolatedAsyncioTestCase):
    async def test_start_and_stop(self):
        proxy = await FakeHttpProxy().start()
        self.addAsyncCleanup(proxy.stop)
        router = RecordingRouter()
        engine = Engine(log=Log(), options=EngineOptions(local_port=0), router=router)
        result = await engine.start(
            Target(pid=os.getpid()),
            ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port),
        )
        self.assertEqual(result.pids, [os.getpid()])
        self.assertEqual(router.installed, [(os.getpid(), result.local_port, False)])
        status = await engine.status()
        self.assertTrue(status["running"])
        self.assertEqual(status["local_port"], result.local_port)
        self.assertEqual(status["pids"], [os.getpid()])
        await engine.stop()
        self.assertEqual(router.uninstalled, [os.getpid()])
        self.assertFalse((await engine.status())["running"])

    async def test_start_with_multiple_pids(self):
        proxy = await FakeHttpProxy().start()
        self.addAsyncCleanup(proxy.stop)
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"])
        self.addCleanup(child.wait)
        self.addCleanup(child.terminate)
        router = RecordingRouter()
        engine = Engine(log=Log(), options=EngineOptions(local_port=0), router=router)
        result = await engine.start(
            Target(pids=[os.getpid(), child.pid]),
            ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port),
        )
        self.assertEqual(set(result.pids), {os.getpid(), child.pid})
        self.assertEqual({pid for pid, _, _ in router.installed}, {os.getpid(), child.pid})
        await engine.stop()
        self.assertEqual(set(router.uninstalled), {os.getpid(), child.pid})

    async def test_block_quic_is_forwarded(self):
        proxy = await FakeHttpProxy().start()
        self.addAsyncCleanup(proxy.stop)
        router = RecordingRouter()
        engine = Engine(log=Log(), options=EngineOptions(local_port=0, block_quic=True), router=router)
        await engine.start(Target(pid=os.getpid()), ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port))
        self.assertEqual(router.installed[0][2], True)
        await engine.stop()

    async def test_unknown_process(self):
        router = RecordingRouter()
        engine = Engine(log=Log(), options=EngineOptions(), router=router)
        with self.assertRaises(TargetNotFound):
            await engine.start(Target(name="c2p-no-such-process-xyz"), ProxyConfig(kind="http", host="127.0.0.1", port=1))

    async def test_router_unavailable(self):
        router = RecordingRouter(available=False)
        engine = Engine(log=Log(), options=EngineOptions(), router=router)
        with self.assertRaises(RouterUnavailable):
            await engine.start(Target(pid=os.getpid()), ProxyConfig(kind="http", host="127.0.0.1", port=1))

    async def test_find_and_wait(self):
        engine = Engine(log=Log(), options=EngineOptions(), router=RecordingRouter())
        matches = engine.find("python3")
        self.assertIn(os.getpid(), [item["pid"] for item in matches])
        with tempfile.TemporaryDirectory() as tmp:
            script = Path(tmp) / "c2p_wait_probe.py"
            script.write_text("import time\n\ntime.sleep(30)\n", encoding="utf-8")
            process = subprocess.Popen([sys.executable, str(script)])
            self.addCleanup(process.wait)
            self.addCleanup(process.terminate)
            deadline = time.time() + 5
            while time.time() < deadline and not engine._resolver_obj.find(str(script)):
                time.sleep(0.1)
            target = Target(name=str(script), wait=True, timeout=5)
            self.assertEqual(engine._resolve_pids(target), [process.pid])

    async def test_relay_accepts_connections(self):
        proxy = await FakeHttpProxy().start()
        self.addAsyncCleanup(proxy.stop)
        echo = await EchoServer().start()
        self.addAsyncCleanup(echo.stop)
        router = RecordingRouter()
        engine = Engine(log=Log(), options=EngineOptions(local_port=0), router=router)
        result = await engine.start(Target(pid=os.getpid()), ProxyConfig(kind="http", host="127.0.0.1", port=proxy.port))
        reader, writer = await asyncio.open_connection("127.0.0.1", result.local_port)
        writer.write(f"CONNECT 127.0.0.1:{echo.port} HTTP/1.1\r\nHost: 127.0.0.1:{echo.port}\r\n\r\n".encode())
        await writer.drain()
        response = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"200", response.split(b"\r\n")[0])
        writer.write(b"engine")
        await writer.drain()
        self.assertEqual(await reader.readexactly(6), b"engine")
        writer.close()
        await writer.wait_closed()
        await engine.stop()


if __name__ == "__main__":
    unittest.main()
