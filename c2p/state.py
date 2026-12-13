"""Persistent record of a running ``c2p start`` session."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional


@dataclass
class RunningState:
    pid: int
    started_at: str
    target: Optional[str]
    pids: List[int]
    local_port: int
    proxy: str
    router: str

    @classmethod
    def from_dict(cls, data: dict) -> "RunningState":
        return cls(
            pid=int(data["pid"]),
            started_at=str(data.get("started_at", "")),
            target=data.get("target"),
            pids=[int(pid) for pid in data.get("pids", [])],
            local_port=int(data.get("local_port", 0)),
            proxy=str(data.get("proxy", "")),
            router=str(data.get("router", "")),
        )


def state_path() -> Path:
    home = os.environ.get("C2P_HOME") or "~/.c2p"
    return Path(home).expanduser() / "state.json"


def save_state(state: RunningState, path: Optional[Path] = None) -> None:
    path = path or state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(asdict(state), indent=2), encoding="utf-8")


def load_state(path: Optional[Path] = None) -> Optional[RunningState]:
    path = path or state_path()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    try:
        return RunningState.from_dict(data)
    except (KeyError, TypeError, ValueError):
        return None


def clear_state(path: Optional[Path] = None) -> None:
    path = path or state_path()
    try:
        path.unlink()
    except OSError:
        pass


def terminate(state: RunningState) -> bool:
    """Ask the recorded process to exit; return True when it is gone."""
    pid = state.pid
    if pid <= 0:
        return False
    if sys.platform.startswith("win"):
        try:
            subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return False
        return not _pid_alive(pid)
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return False
    deadline = time.time() + 3
    while time.time() < deadline:
        if not _pid_alive(pid):
            return True
        time.sleep(0.1)
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        return False
    return not _pid_alive(pid)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform.startswith("win"):
        try:
            result = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"], capture_output=True, timeout=5)
            return str(pid) in result.stdout
        except (OSError, subprocess.SubprocessError):
            return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")
