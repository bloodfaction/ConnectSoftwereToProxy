"""Small thread-safe logger used by the engine, the dashboard and the CLI."""

from __future__ import annotations

import threading
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Optional


class Log:
    """In-memory ring buffer + optional append-only file.

    Keeping the last N lines in memory lets the web dashboard show the live
    log without having to re-read a file, and the file makes it possible to
    hand a log to a user when something goes wrong.
    """

    def __init__(
        self,
        name: str = "c2p",
        level: str = "info",
        file_path: Optional[str] = None,
        capacity: int = 2000,
    ) -> None:
        self.name = name
        self.level = level
        self._lock = threading.Lock()
        self._lines: deque[str] = deque(maxlen=capacity)
        self._file = None
        if file_path:
            path = Path(file_path).expanduser()
            path.parent.mkdir(parents=True, exist_ok=True)
            self._file = path.open("a", encoding="utf-8", buffering=1)

    def _emit(self, level: str, message: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        line = f"{ts} [{level.upper()}] {message}"
        with self._lock:
            self._lines.append(line)
            if self._file is not None:
                try:
                    self._file.write(line + "\n")
                except OSError:
                    pass

    def debug(self, message: str) -> None:
        if self.level in ("debug", "trace"):
            self._emit("debug", message)

    def info(self, message: str) -> None:
        if self.level not in ("error",):
            self._emit("info", message)

    def warn(self, message: str) -> None:
        self._emit("warn", message)

    def error(self, message: str) -> None:
        self._emit("error", message)

    def tail(self, count: int = 200) -> list[str]:
        with self._lock:
            lines = list(self._lines)
        if count <= 0:
            return []
        return lines[-count:]

    def clear(self) -> None:
        with self._lock:
            self._lines.clear()

    def close(self) -> None:
        with self._lock:
            if self._file is not None:
                try:
                    self._file.close()
                except OSError:
                    pass
                self._file = None

    def __iter__(self) -> Iterable[str]:  # pragma: no cover - convenience
        return iter(self.tail())
