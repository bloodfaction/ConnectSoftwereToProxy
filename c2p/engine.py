"""The engine: ties process resolution, the relay and the router together."""

from __future__ import annotations

import asyncio
import sys
import threading
import time
from dataclasses import dataclass
from typing import List, Optional

from .config import EngineOptions, ProxyConfig
from .destination import NullResolver, RouterMappingResolver, Resolver, SoOriginalDstResolver
from .log import Log
from .processes import ProcessResolver, pid_exists
from .relay import RelayServer
from .router import Router, RouterUnavailable, get_router
from .upstream import DirectUpstream, Upstream, upstream_from_config


@dataclass
class Target:
    name: Optional[str] = None
    pid: Optional[int] = None
    partial: bool = False
    wait: bool = False
    timeout: float = 30.0
    pids: Optional[List[int]] = None


@dataclass
class StartResult:
    pids: List[int]
    local_port: int
    router: str
    proxy: str


class TargetNotFound(RuntimeError):
    pass


class Engine:
    def __init__(
        self,
        log: Optional[Log] = None,
        options: Optional[EngineOptions] = None,
        router: Optional[Router] = None,
        resolver: Optional[Resolver] = None,
    ) -> None:
        self.log = log or Log()
        self.options = options or EngineOptions()
        self._router_backend = router
        self._resolver = resolver
        self._relay: Optional[RelayServer] = None
        self._upstream: Optional[Upstream] = None
        self._pids: List[int] = []
        self._target: Optional[Target] = None
        self._local_port: Optional[int] = None
        self._started_at: Optional[float] = None
        self._resolver_obj = ProcessResolver()

    # ------------------------------------------------------------------ router
    @property
    def router(self) -> Router:
        if self._router_backend is None:
            self._router_backend = get_router(self.log, self.options)
        return self._router_backend

    def _ensure_resolver(self) -> Resolver:
        if self._resolver is not None:
            return self._resolver
        if self._router_backend is None:
            self._router_backend = get_router(self.log, self.options)
        if hasattr(self._router_backend, "take_destination"):
            self._resolver = RouterMappingResolver(self._router_backend)
        elif sys.platform.startswith("linux"):
            self._resolver = SoOriginalDstResolver()
        else:
            self._resolver = NullResolver()
        return self._resolver

    # ------------------------------------------------------------------- relay
    async def start_relay(self, proxy: ProxyConfig) -> int:
        if self._relay is not None:
            raise RuntimeError("the relay is already running")
        upstream = upstream_from_config(proxy)
        self._upstream = upstream
        self._relay = RelayServer(
            upstream,
            resolver=self._ensure_resolver(),
            host=self.options.local_host,
            port=self.options.local_port,
            log=self.log,
            handshake_timeout=self.options.handshake_timeout,
            max_header_bytes=self.options.max_header_bytes,
        )
        port = await self._relay.start()
        self._local_port = port
        self._started_at = time.time()
        self.log.info(f"relay listening on 127.0.0.1:{port}")
        return port

    async def stop_relay(self) -> None:
        if self._relay is not None:
            await self._relay.stop()
            self._relay = None
        self._local_port = None
        self._started_at = None
        self._upstream = None

    # ------------------------------------------------------------------ rules
    def install_rules(self, pids: List[int]) -> None:
        for pid in pids:
            self.router.install(pid, int(self._local_port or self.options.local_port), block_quic=self.options.block_quic)

    def uninstall_rules(self, pids: Optional[List[int]] = None) -> None:
        targets = list(pids) if pids is not None else list(self._pids)
        for pid in targets:
            try:
                self.router.uninstall(pid)
            except Exception as exc:  # pragma: no cover - best effort cleanup
                self.log.warn(f"could not remove rules for pid {pid}: {exc}")

    # ---------------------------------------------------------------- process
    def find(self, name: str, partial: bool = False) -> List[dict]:
        """Search running processes (used by the dashboard)."""
        return [
            {"pid": info.pid, "name": info.name, "path": info.path, "display": info.display()}
            for info in self._resolver_obj.find(name, partial=partial)
        ]

    def process_info(self, pid: int) -> dict:
        info = self._resolver_obj.get(pid)
        if info is None:
            return {"pid": pid, "name": None, "path": None}
        return {"pid": info.pid, "name": info.name, "path": info.path}

    def _resolve_pids(self, target: Target) -> List[int]:
        if target.pids:
            missing = [pid for pid in target.pids if not pid_exists(pid)]
            if missing:
                raise TargetNotFound(
                    "processes with PID(s) no longer exist: " + ", ".join(str(pid) for pid in missing)
                )
            return list(target.pids)
        if target.pid is not None:
            if pid_exists(target.pid):
                return [target.pid]
            raise TargetNotFound(f"process with PID {target.pid} does not exist")
        if not target.name:
            raise TargetNotFound("either a process name or a PID is required")
        deadline = time.time() + (target.timeout if target.wait else 0)
        while True:
            matches = self._resolver_obj.find(target.name, partial=target.partial)
            if matches:
                return [info.pid for info in matches]
            if not target.wait or time.time() >= deadline:
                raise TargetNotFound(
                    f"no running process matches {target.name!r}. "
                    "Try 'c2p find <name>' to list candidates."
                )
            time.sleep(0.5)

    # -------------------------------------------------------------------- API
    async def start(self, target: Target, proxy: ProxyConfig) -> StartResult:
        pids = self._resolve_pids(target)
        if not self.router.available():
            detail = getattr(self.router, "_last_error", None)
            message = f"{self.router.describe()} is not usable on this system."
            if detail:
                message += f" Details: {detail}"
            message += (
                " Per-process redirection needs root/administrator privileges "
                "and the platform-specific backend (see README)."
            )
            raise RouterUnavailable(message)
        port = await self.start_relay(proxy)
        try:
            self.install_rules(pids)
        except Exception:
            self.uninstall_rules(pids)
            await self.stop_relay()
            raise
        self._pids = pids
        self._target = target
        if target.name:
            label = target.name
        elif target.pids:
            label = ", ".join(str(pid) for pid in target.pids)
        else:
            label = str(target.pid)
        self.log.info(f"routing {label} -> {proxy.redacted()} (local port {port})")
        return StartResult(pids=pids, local_port=port, router=self.router.describe(), proxy=proxy.redacted())

    async def stop(self) -> None:
        self.uninstall_rules()
        await self.stop_relay()
        self._pids = []
        self._target = None
        self.log.info("routing stopped")

    async def status(self) -> dict:
        relay_status = self._relay.status() if self._relay is not None else None
        return {
            "running": self._relay is not None and bool(self._pids),
            "pids": list(self._pids),
            "target": (
                self._target.name
                if self._target and self._target.name
                else (", ".join(str(pid) for pid in self._target.pids) if self._target and self._target.pids else (self._target.pid if self._target else None))
            ),
            "local_port": self._local_port,
            "proxy": self._upstream.describe() if self._upstream is not None else None,
            "router": self.router.describe(),
            "relay": relay_status,
            "platform": sys.platform,
        }


class EngineRunner:
    """Runs the asyncio engine on a dedicated thread."""

    def __init__(self, engine: Engine) -> None:
        self.engine = engine
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run, name="c2p-engine", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def submit(self, coroutine, timeout: float = 180.0):
        future = asyncio.run_coroutine_threadsafe(coroutine, self._loop)
        return future.result(timeout=timeout)

    def shutdown(self) -> None:
        try:
            self._loop.call_soon_threadsafe(self._loop.stop)
        except RuntimeError:  # pragma: no cover
            pass
        self._thread.join(timeout=5)
        try:
            self._loop.close()
        except RuntimeError:  # pragma: no cover
            pass


def build_engine(log: Optional[Log] = None, options: Optional[EngineOptions] = None) -> Engine:
    return Engine(log=log, options=options)
