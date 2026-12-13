"""Router selection: pick the OS-specific redirection backend."""

from __future__ import annotations

import sys
from abc import ABC, abstractmethod
from typing import List, Optional

from .config import EngineOptions
from .log import Log


class RouterError(RuntimeError):
    """Raised when a backend cannot install or remove its rules."""


class RouterUnavailable(RouterError):
    """Raised when the platform backend is not usable (missing privileges/driver)."""


class Router(ABC):
    name = "generic"

    def available(self) -> bool:
        return True

    @abstractmethod
    def install(self, pid: int, port: int, block_quic: bool = False) -> None:
        raise NotImplementedError

    def uninstall(self, pid: int) -> None:
        return None

    def uninstall_all(self) -> None:
        return None

    def describe(self) -> str:
        return self.name


class UnsupportedRouter(Router):
    name = "unsupported"

    def __init__(self, message: str) -> None:
        self.message = message

    def available(self) -> bool:
        return False

    def install(self, pid: int, port: int, block_quic: bool = False) -> None:
        raise RouterUnavailable(self.message)


def get_router(log: Optional[Log] = None, options: Optional[EngineOptions] = None) -> Router:
    options = options or EngineOptions()
    log = log or Log()
    if sys.platform.startswith("win"):
        from .platform.win32 import WinDivertRouter

        return WinDivertRouter(log, block_quic=options.block_quic)
    if sys.platform.startswith("linux"):
        from .platform.linux import IptablesRouter

        return IptablesRouter(log)
    if sys.platform == "darwin":
        from .platform.darwin import DarwinRouter

        return DarwinRouter(log)
    return UnsupportedRouter(f"no per-process redirection backend for platform {sys.platform!r}")
