"""Command-line interface: find / start / stop / serve / run / status."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from typing import List, Optional

from .config import EngineOptions, ProxyConfig
from .engine import Engine, EngineRunner, Target
from .server import Dashboard
from .log import Log
from .processes import ProcessResolver
from .router import RouterUnavailable, get_router
from .run import run as run_command
from .state import RunningState, clear_state, load_state, now_iso, save_state, terminate
from . import __version__


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="c2p",
        description="Route one application's traffic through a proxy (the rest of the system stays direct)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="Show verbose log output")
    sub = parser.add_subparsers(dest="command")

    find = sub.add_parser("find", help="Search for a running program and show its PID")
    find.add_argument("name", help="Program name or full path")
    find.add_argument("--partial", action="store_true", help="Match part of the name")
    find.add_argument("--json", action="store_true", help="Print JSON output")

    start = sub.add_parser("start", help="Route one program through the proxy")
    start.add_argument("--name", help="Program name (for example chrome.exe)")
    start.add_argument("--pid", type=int, help="Exact process ID")
    start.add_argument("--proxy", required=True, help="e.g. http://127.0.0.1:1080 or socks5://user:pass@host:1080")
    start.add_argument("--port", type=int, default=10809, help="Local relay port (default 10809)")
    start.add_argument("--no-quic", action="store_true", help="Block QUIC/UDP for this program")
    start.add_argument("--wait", action="store_true", help="Wait until the program starts")
    start.add_argument("--timeout", type=float, default=30.0, help="Timeout for --wait, in seconds")

    stop = sub.add_parser("stop", help="Disconnect and remove the rules")
    stop.add_argument("--force", action="store_true", help="Kill the process even if it does not respond")

    status = sub.add_parser("status", help="Show the last connection")
    status.add_argument("--json", action="store_true")

    serve = sub.add_parser("serve", help="Open the web dashboard")
    serve.add_argument("--port", type=int, default=8765, help="Dashboard port (default 8765)")
    serve.add_argument("--no-browser", action="store_true", help="Do not open a browser automatically")

    run = sub.add_parser("run", help="Launch a program through the proxy")
    run.add_argument("--proxy", required=True, help="Proxy address")
    run.add_argument("--port", type=int, default=10809)
    run.add_argument("--no-quic", action="store_true")
    run.add_argument("cmd", nargs=argparse.REMAINDER, help="command and arguments (must follow --)")

    sub.add_parser("version", help="Print the version")

    return parser


def _proxy_from_string(value: str) -> ProxyConfig:
    try:
        return ProxyConfig.from_url(value)
    except ValueError as exc:
        raise SystemExit(f"c2p: {exc}")


def _find(args) -> int:
    resolver = ProcessResolver()
    matches = resolver.find(args.name, partial=args.partial)
    if args.json:
        print(json.dumps(
            [{"pid": item.pid, "name": item.name, "path": item.path, "argv": item.argv} for item in matches],
            ensure_ascii=False,
            indent=2,
        ))
        return 0 if matches else 1
    if not matches:
        print(f"No program found matching '{args.name}'.")
        return 1
    width = max(len(str(item.pid)) for item in matches)
    for item in matches:
        path = item.path or (item.argv[0] if item.argv else "")
        print(f"{item.pid:<{width}}  {item.name}")
        if path:
            print(f"{'':<{width}}  {path}")
    print(f"\n{len(matches)} result(s)")
    return 0


def _print_state(state: Optional[RunningState]) -> None:
    if state is None:
        print("No active connection.")
        return
    target = state.target or "program"
    print(f"Active: {target} (PIDs: {', '.join(str(pid) for pid in state.pids)})")
    print(f"Proxy: {state.proxy}")
    print(f"Relay: 127.0.0.1:{state.local_port}")
    print(f"c2p process: PID {state.pid}")

def _stop_state(state: RunningState, force: bool = False) -> None:
    router = None
    try:
        router = get_router(Log())
    except Exception:
        router = None
    for pid in state.pids:
        if router is not None:
            try:
                router.uninstall(pid)
            except Exception as exc:
                print(f"warning: could not remove the rule for PID {pid}: {exc}", file=sys.stderr)
    terminated = terminate(state)
    clear_state()
    print("Connection stopped." if terminated else "Rules removed; the c2p process did not respond.")

def _start(args) -> int:
    if args.name is None and args.pid is None:
        raise SystemExit("c2p: provide either --name or --pid")
    proxy = _proxy_from_string(args.proxy)
    options = EngineOptions(local_port=args.port, block_quic=args.no_quic)
    log = Log(level="debug" if args.verbose else "info")
    engine = Engine(log=log, options=options)
    runner = EngineRunner(engine)
    try:
        result = runner.submit(
            engine.start(Target(name=args.name, pid=args.pid, wait=args.wait, timeout=args.timeout), proxy)
        )
    except RouterUnavailable as exc:
        runner.shutdown()
        raise SystemExit(f"c2p: {exc}")
    except Exception as exc:
        runner.shutdown()
        raise SystemExit(f"c2p: {exc}")
    state = RunningState(
        pid=os.getpid(),
        started_at=now_iso(),
        target=args.name or (str(args.pid) if args.pid is not None else None),
        pids=result.pids,
        local_port=result.local_port,
        proxy=result.proxy,
        router=result.router,
    )
    save_state(state)
    print(f"Routing active: {args.name or args.pid} — PIDs: {', '.join(str(pid) for pid in result.pids)}")
    print(f"Proxy: {result.proxy}  |  Relay: 127.0.0.1:{result.local_port}")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping…")
    finally:
        try:
            runner.submit(engine.stop())
        finally:
            runner.shutdown()
            clear_state()
    return 0

def _serve(args) -> int:
    log = Log(level="debug" if args.verbose else "info")
    engine = Engine(log=log, options=EngineOptions())
    dashboard = Dashboard(engine, log=log, host="127.0.0.1", port=args.port)
    port = dashboard.start()
    print(f"c2p dashboard opened at http://127.0.0.1:{port}.")
    if not args.no_browser:
        try:
            import webbrowser

            webbrowser.open(f"http://127.0.0.1:{port}")
        except Exception:
            pass
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nClosing dashboard…")
    finally:
        dashboard.stop()
    return 0

def _run(args) -> int:
    proxy = _proxy_from_string(args.proxy)
    options = EngineOptions(local_port=args.port, block_quic=args.no_quic)
    command = list(args.cmd)
    if command and command[0] == "--":
        command = command[1:]
    if not command:
        raise SystemExit("c2p run: enter the command after --, e.g. c2p run --proxy ... -- google-chrome")
    return run_command(command, proxy, options, Log(level="debug" if args.verbose else "info"))

def _status(args) -> int:
    state = load_state()
    if args.json:
        print(json.dumps(state.__dict__ if state else None, ensure_ascii=False, indent=2))
        return 0
    if state is None:
        print("No active connection.")
    else:
        _print_state(state)
    return 0

def _version() -> int:
    print(f"c2p {__version__} — {sys.platform}")
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    command = getattr(args, "command", None)
    if not command:
        parser.print_help()
        return 1
    if command == "find":
        return _find(args)
    if command == "start":
        return _start(args)
    if command == "stop":
        state = load_state()
        if state is None:
            print("No active connection.")
            return 0
        _stop_state(state, force=getattr(args, "force", False))
        return 0
    if command == "status":
        return _status(args)
    if command == "serve":
        return _serve(args)
    if command == "run":
        return _run(args)
    if command == "version":
        return _version()
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
