"""``c2p run`` — launch an application through the proxy.

Two modes:

* Linux: the child process installs an iptables rule for its own PID *before*
  ``exec``, so even the first socket it opens is redirected.
* Windows / macOS: the application is launched with ``http_proxy``,
  ``https_proxy`` and ``ALL_PROXY`` environment variables (only applications
  that honour them are tunneled).  On Windows the packet-level backend still
  works for applications that are already running (``c2p start``).
"""

from __future__ import annotations

import asyncio
import os
import subprocess
import sys
from typing import List, Optional
from urllib.parse import quote

from .config import EngineOptions, ProxyConfig
from .engine import Engine
from .log import Log


def proxy_url(proxy: ProxyConfig) -> str:
    scheme = "socks5h" if proxy.kind == "socks5" else "http"
    if proxy.username:
        auth = quote(proxy.username, safe="") + ":" + quote(proxy.password or "", safe="")
        return f"{scheme}://{auth}@{proxy.host}:{proxy.port}"
    return f"{scheme}://{proxy.host}:{proxy.port}"


def build_env(proxy: ProxyConfig, extra: Optional[dict] = None) -> dict:
    env = dict(os.environ)
    url = proxy_url(proxy)
    for key in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "all_proxy"):
        env[key] = url
    existing = env.get("NO_PROXY") or env.get("no_proxy") or ""
    entries = [entry for entry in existing.split(",") if entry]
    entries += ["localhost", "127.0.0.1", "::1"]
    merged = ",".join(dict.fromkeys(entries))
    env["NO_PROXY"] = merged
    env["no_proxy"] = merged
    if extra:
        env.update(extra)
    return env


async def _run_unix(argv: List[str], proxy: ProxyConfig, options: EngineOptions, log: Log, router=None) -> int:
    engine = Engine(log=log, options=options, router=router)
    port = await engine.start_relay(proxy)
    env = build_env(proxy)
    pid = os.fork()
    if pid == 0:  # child
        try:
            engine.install_rules([os.getpid()])
            os.execvpe(argv[0], argv, env)
        except BaseException as exc:  # pragma: no cover - child
            sys.stderr.write(f"c2p: could not launch {argv[0]}: {exc}\n")
            os._exit(127)
    _, status = await asyncio.to_thread(os.waitpid, pid, 0)
    try:
        engine.uninstall_rules([pid])
    finally:
        await engine.stop_relay()
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    if os.WIFSIGNALED(status):
        return 128 + os.WTERMSIG(status)
    return 1


async def _run_env_only(argv: List[str], proxy: ProxyConfig, options: EngineOptions, log: Log, router=None) -> int:
    engine = Engine(log=log, options=options, router=router)
    await engine.start_relay(proxy)
    try:
        completed = subprocess.run(argv, env=build_env(proxy))
        return completed.returncode
    finally:
        await engine.stop_relay()


def run(argv: List[str], proxy: ProxyConfig, options: Optional[EngineOptions] = None, log: Optional[Log] = None, router=None) -> int:
    if not argv:
        raise ValueError("no command given")
    options = options or EngineOptions()
    log = log or Log()
    if os.name == "nt" or sys.platform == "darwin":
        log.info(
            "packet-level redirection is not available here; launching with proxy environment variables"
        )
        return asyncio.run(_run_env_only(argv, proxy, options, log, router))
    return asyncio.run(_run_unix(argv, proxy, options, log, router))
