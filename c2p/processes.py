"""Resolve an application name (or path) to a PID.

Works on Linux (``/proc``), Windows (``tasklist`` + optional CIM query) and
macOS (``ps``).  No third-party dependencies are required.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional


@dataclass
class ProcessInfo:
    pid: int
    name: str
    path: Optional[str] = None
    argv: List[str] = field(default_factory=list)

    def display(self) -> str:
        if self.path:
            return f"{self.name}  ·  {self.path}"
        if self.argv:
            return f"{self.name}  ·  {' '.join(self.argv[:3])}"
        return self.name


SCRIPT_EXTENSIONS = (".py", ".js", ".mjs", ".cjs", ".sh", ".rb", ".pl", ".php", ".jar", ".ps1", ".bat", ".cmd")


def _strip_exe(name: str) -> str:
    """Normalize ``chrome.exe``/``chrome`` comparisons."""
    return name[:-4] if name.endswith(".exe") else name


class ProcessResolver:
    """Enumerate processes and match them against a user-supplied string."""

    def list(self) -> List[ProcessInfo]:
        if sys.platform.startswith("linux"):
            return self._list_linux()
        if sys.platform == "darwin":
            return self._list_darwin()
        if sys.platform.startswith("win"):
            return self._list_windows()
        return []

    # ------------------------------------------------------------------ Linux
    def _list_linux(self) -> List[ProcessInfo]:
        infos: List[ProcessInfo] = []
        proc = Path("/proc")
        try:
            entries = sorted(proc.iterdir(), key=lambda p: p.name)
        except OSError:
            return infos
        for entry in entries:
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            try:
                name = entry.joinpath("comm").read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                name = ""
            try:
                raw = entry.joinpath("cmdline").read_bytes()
                argv = [part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part]
            except OSError:
                argv = []
            try:
                path = os.readlink(entry.joinpath("exe"))
            except OSError:
                path = None
            infos.append(ProcessInfo(pid=pid, name=name, path=path, argv=argv))
        return infos

    # ---------------------------------------------------------------- macOS
    def _list_darwin(self) -> List[ProcessInfo]:
        infos: List[ProcessInfo] = []
        try:
            output = subprocess.run(
                ["ps", "-axo", "pid=,command="],
                capture_output=True,
                text=True,
                timeout=10,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return infos
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            pid_text, _, command = line.partition(" ")
            try:
                pid = int(pid_text)
            except ValueError:
                continue
            argv = command.split()
            name = os.path.basename(argv[0]) if argv else ""
            path = argv[0] if argv and argv[0].startswith("/") else None
            infos.append(ProcessInfo(pid=pid, name=name, path=path, argv=argv))
        return infos

    # ---------------------------------------------------------------- Windows
    def _list_windows(self) -> List[ProcessInfo]:
        infos: List[ProcessInfo] = []
        try:
            output = subprocess.run(
                ["tasklist", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=15,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return infos
        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue
            parts = line.split('","')
            if not parts:
                continue
            name = parts[0].strip('"').strip()
            pid_text = parts[1].strip('"') if len(parts) > 1 else ""
            try:
                pid = int(pid_text)
            except ValueError:
                continue
            infos.append(ProcessInfo(pid=pid, name=name))
        # Executable paths are only available through CIM; fetch them lazily
        # when a path-like query is used (see ``find``).
        return infos

    def _attach_paths(self, infos: List[ProcessInfo]) -> None:
        try:
            output = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-CimInstance Win32_Process | Select-Object ProcessId,ExecutablePath | ConvertTo-Csv -NoTypeInformation",
                ],
                capture_output=True,
                text=True,
                timeout=20,
            ).stdout
        except (OSError, subprocess.SubprocessError):
            return
        paths = {}
        for line in output.splitlines():
            if line.startswith('"ProcessId","ExecutablePath"'):
                continue
            parts = line.split('","')
            if len(parts) < 2:
                continue
            try:
                pid = int(parts[0].strip('"').strip())
            except ValueError:
                continue
            path = parts[1].strip('"').strip()
            if path:
                paths[pid] = path
        for info in infos:
            info.path = paths.get(info.pid)

    # ------------------------------------------------------------------ match
    def find(self, query: str, *, partial: bool = False) -> List[ProcessInfo]:
        query = (query or "").strip().strip('"')
        if not query:
            return []
        lowered = query.lower()
        wants_path = "/" in query or "\\" in query
        infos = self.list()
        if wants_path and sys.platform.startswith("win"):
            self._attach_paths(infos)
        results: List[ProcessInfo] = []
        for info in infos:
            names = {_strip_exe(info.name.lower())}
            if info.argv:
                names.add(_strip_exe(os.path.basename(info.argv[0]).lower()))
            if info.path:
                names.add(_strip_exe(os.path.basename(info.path).lower()))
            if wants_path:
                # Match the executable path, argv[0] and script arguments
                # (e.g. ``python script.py``); not arbitrary arguments, which
                # would match unrelated processes that merely mention a path.
                candidates = [info.path] + (info.argv[:1] if info.argv else [])
                candidates += [
                    argument
                    for argument in info.argv[1:]
                    if argument.lower().endswith(SCRIPT_EXTENSIONS)
                ]
                for candidate in candidates:
                    if not candidate:
                        continue
                    candidate_lower = candidate.lower()
                    if candidate_lower == lowered or candidate_lower.startswith(lowered + os.sep) or candidate_lower.startswith(lowered + "."):
                        results.append(info)
                        break
                else:
                    continue
                continue
            if _strip_exe(lowered) in names:
                results.append(info)
                continue
            script_names = {
                os.path.basename(argument).lower()
                for argument in info.argv[1:]
                if argument.lower().endswith(SCRIPT_EXTENSIONS)
            }
            if lowered in script_names:
                results.append(info)
                continue
            if partial and any(_strip_exe(lowered) in name for name in names if name):
                results.append(info)
        results.sort(key=lambda item: item.pid)
        return results

    def find_pids(self, query: str, *, partial: bool = False) -> List[int]:
        return [info.pid for info in self.find(query, partial=partial)]

    def get(self, pid: int) -> Optional[ProcessInfo]:
        for info in self.list():
            if info.pid == pid:
                return info
        return None


def pid_exists(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform.startswith("win"):
        try:
            result = subprocess.run(
                ["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            return str(pid) in result.stdout
        except (OSError, subprocess.SubprocessError):
            return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True
