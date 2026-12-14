"""Local web dashboard (stdlib only).

The dashboard is deliberately bound to 127.0.0.1: it controls a program's
network traffic, so it must never be reachable from the network.  It exposes a
small JSON API used by the single-page UI in ``c2p/web``.
"""

from __future__ import annotations

import json
import mimetypes
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import parse_qs, urlsplit

from .config import ProxyConfig
from .engine import Engine, EngineRunner, Target
from .log import Log
from .upstream import test_proxy as probe_proxy


class ApiError(RuntimeError):
    pass


WEB_DIR = Path(__file__).resolve().parent / "web"


class Dashboard:
    def __init__(self, engine: Engine, log: Optional[Log] = None, host: str = "127.0.0.1", port: int = 8765) -> None:
        self.engine = engine
        self.log = log or Log()
        self.host = host
        self.port = port
        self.runner = EngineRunner(engine)
        self._httpd: Optional[ThreadingHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> int:
        handler = type("BoundHandler", (_Handler,), {"dashboard": self})
        self._httpd = ThreadingHTTPServer((self.host, self.port), handler)
        self._httpd.daemon_threads = True
        self._httpd.allow_reuse_address = True
        self._thread = threading.Thread(target=self._httpd.serve_forever, name="c2p-dashboard", daemon=True)
        self._thread.start()
        return self._httpd.server_address[1]

    def stop(self) -> None:
        try:
            self.submit(self.engine.stop(), timeout=10)
        except Exception:
            pass
        if self._httpd is not None:
            try:
                self._httpd.shutdown()
                self._httpd.server_close()
            except Exception:  # pragma: no cover
                pass
            self._httpd = None
        self.runner.shutdown()

    def submit(self, coroutine, timeout: float = 180.0):
        return self.runner.submit(coroutine, timeout=timeout)

    def state(self) -> dict:
        try:
            status = self.runner.submit(self.engine.status())
        except Exception as exc:  # pragma: no cover - defensive
            status = {"running": False, "error": str(exc)}
        return status


# --------------------------------------------------------------------------- HTTP
class _Handler(BaseHTTPRequestHandler):
    dashboard: Dashboard

    def log_message(self, fmt, *args) -> None:  # silence default stderr logging
        return

    # ------------------------------------------------------------------ helpers
    def _json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):  # pragma: no cover
            pass

    def _read_body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ApiError("invalid JSON body") from exc
        if not isinstance(data, dict):
            raise ApiError("JSON body must be an object")
        return data

    def _serve_file(self, relative: str) -> None:
        target = (WEB_DIR / relative).resolve()
        try:
            target.relative_to(WEB_DIR.resolve())
        except ValueError:
            self._json({"error": "invalid path"}, 404)
            return
        if not target.is_file():
            self._json({"error": "not found"}, 404)
            return
        data = target.read_bytes()
        content_type = mimetypes.guess_type(str(target))[0] or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):  # pragma: no cover
            pass

    # --------------------------------------------------------------------- GET
    def do_GET(self) -> None:
        path = urlsplit(self.path).path
        try:
            if path == "/api/state":
                self._json(self.dashboard.state())
            elif path == "/api/log":
                count = int(parse_qs(urlsplit(self.path).query).get("n", ["300"])[0])
                self._json({"lines": self.dashboard.log.tail(max(0, count))})
            elif path == "/api/find":
                query = parse_qs(urlsplit(self.path).query).get("name", [""])[0]
                self._json({"matches": self.dashboard.engine.find(query, partial=False)})
            elif path == "/api/health":
                self._json({"ok": True})
            elif path in ("/", "/index.html"):
                self._serve_file("index.html")
            elif path.startswith("/static/"):
                self._serve_file(path[len("/static/") :])
            elif path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
            else:
                self._json({"error": "not found"}, 404)
        except Exception as exc:  # pragma: no cover - defensive
            self._json({"error": str(exc)}, 500)

    # --------------------------------------------------------------------- POST
    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        try:
            body = self._read_body()
        except ApiError as exc:
            self._json({"ok": False, "error": str(exc)}, 400)
            return
        try:
            if path == "/api/find":
                name = str(body.get("name", ""))
                partial = bool(body.get("partial", False))
                self._json({"matches": self.dashboard.engine.find(name, partial=partial)})
            elif path == "/api/start":
                self._json(self.dashboard.start_session(body))
            elif path == "/api/stop":
                self._json(self.dashboard.stop_session())
            elif path == "/api/test-proxy":
                self._json(self.dashboard.test_session_proxy(body))
            elif path == "/api/log/clear":
                self.dashboard.log.clear()
                self._json({"ok": True})
            else:
                self._json({"error": "not found"}, 404)
        except Exception as exc:
            self._json({"ok": False, "error": str(exc)}, 400)


# --------------------------------------------------------------------------- API
def _proxy_from_body(body: dict) -> ProxyConfig:
    proxy = body.get("proxy") or {}
    kind = str(proxy.get("kind") or "http")
    if kind not in ("http", "socks5"):
        raise ApiError("proxy kind must be http or socks5")
    host = str(proxy.get("host") or "").strip()
    if not host:
        raise ApiError("proxy address is empty")
    try:
        port = int(proxy.get("port") or 0)
    except (TypeError, ValueError):
        raise ApiError("invalid proxy port")
    if not 1 <= port <= 65535:
        raise ApiError("proxy port must be between 1 and 65535")
    return ProxyConfig(
        kind=kind,
        host=host,
        port=port,
        username=(str(proxy["username"]) if proxy.get("username") else None),
        password=(str(proxy["password"]) if proxy.get("password") else None),
    )


def _target_from_body(body: dict) -> Target:
    pid = body.get("pid")
    name = body.get("name")
    pids = None
    raw_pids = body.get("pids")
    if isinstance(raw_pids, list):
        parsed = []
        for value in raw_pids:
            try:
                candidate = int(value)
            except (TypeError, ValueError):
                continue
            if candidate > 0 and candidate not in parsed:
                parsed.append(candidate)
        if parsed:
            pids = parsed
    target = Target(
        name=str(name) if name and str(name).strip() else None,
        pid=int(pid) if pid not in (None, "", 0) else None,
        partial=bool(body.get("partial", False)),
        pids=pids,
    )
    if target.name is None and target.pid is None and not target.pids:
        raise ApiError("enter a program name or select at least one PID")
    return target


class DashboardApiMixin:
    def start_session(self, body: dict) -> dict:
        try:
            if self.submit(self.engine.status())["running"]:
                raise ApiError("a connection is already active; stop it first")
        except ApiError:
            raise
        except Exception:
            pass
        with self._lock:
            proxy = _proxy_from_body(body)
            target = _target_from_body(body)
            try:
                local_port = int(body.get("port") or 0)
            except (TypeError, ValueError):
                local_port = 0
            self.engine.options.local_port = local_port
            self.engine.options.block_quic = bool(body.get("block_quic", False))
            result = self.submit(self.engine.start(target, proxy))
        return {"ok": True, "pids": result.pids, "local_port": result.local_port, "proxy": result.proxy, "router": result.router}

    def stop_session(self) -> dict:
        with self._lock:
            self.submit(self.engine.stop())
        return {"ok": True}

    def test_session_proxy(self, body: dict) -> dict:
        proxy = _proxy_from_body(body)
        host = str(body.get("host") or "1.1.1.1")
        try:
            port = int(body.get("port") or 443)
        except (TypeError, ValueError):
            port = 443
        error = self.submit(probe_proxy(proxy, host=host, port=port), timeout=30)
        return {"ok": error is None, "error": error}


# the mixin needs the attributes provided by Dashboard; declared for typing
Dashboard.start_session = DashboardApiMixin.start_session  # type: ignore[attr-defined]
Dashboard.stop_session = DashboardApiMixin.stop_session  # type: ignore[attr-defined]
Dashboard.test_session_proxy = DashboardApiMixin.test_session_proxy  # type: ignore[attr-defined]
