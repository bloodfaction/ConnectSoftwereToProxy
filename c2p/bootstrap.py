"""Start-up checks and dependency bootstrap for c2p.

``python -m c2p.bootstrap`` (or the ``start`` / ``start.cmd`` launchers) does the
boring parts before opening the dashboard:

1. verifies that the running Python is new enough and that the modules c2p needs
   are importable;
2. installs any missing third-party packages with pip (c2p currently depends on
   the standard library only, so this list is empty);
3. installs the ``c2p`` package itself when the console script is not available,
   falling back to ``python -m c2p`` when pip cannot install it (offline,
   read-only environment, missing build tools...);
4. reports missing OS-level components (``iptables`` on Linux, WinDivert on
   Windows) without blocking the dashboard — those are only needed for packet
   level redirection, not for process discovery or proxy testing;
5. launches ``c2p serve`` with the remaining arguments.

The logic is deliberately dependency-free and testable: every external effect
(pip, subprocesses, ``shutil.which``) can be injected.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Callable, List, Optional, Sequence, Tuple

MIN_PYTHON: Tuple[int, int] = (3, 9)

# Standard-library modules imported (directly or indirectly) by the package.
# They ship with Python, so a missing one means a broken interpreter rather
# than a missing package.
REQUIRED_IMPORTS: Tuple[str, ...] = (
    "asyncio",
    "base64",
    "dataclasses",
    "http.server",
    "ipaddress",
    "json",
    "pathlib",
    "socket",
    "ssl",
    "struct",
    "threading",
    "urllib.request",
)

# Third-party distributions that c2p needs at runtime.  Empty on purpose: the
# whole application is standard library only.  Add pip specs here (for example
# ``"cryptography>=42"``) and the launcher will install them automatically.
INSTALLABLE_PACKAGES: Tuple[str, ...] = ()

PROJECT_ROOT = Path(__file__).resolve().parent.parent

Runner = Callable[[Sequence[str]], int]


# --------------------------------------------------------------------------- Python
def _version_tuple(value) -> Tuple[int, ...]:
    if isinstance(value, str):
        parts = re.split(r"[.\s]", value.strip())
        numbers = []
        for part in parts:
            match = re.match(r"\d+", part)
            if not match:
                break
            numbers.append(int(match.group()))
        return tuple(numbers)
    return tuple(value)


def python_version() -> Tuple[int, int, int]:
    return (sys.version_info.major, sys.version_info.minor, sys.version_info.micro)


def python_supported(version: Optional[Sequence[int]] = None) -> bool:
    current = _version_tuple(version) if version is not None else python_version()
    return current[:2] >= MIN_PYTHON


def find_spec(name: str):
    """Indirection so tests can simulate a missing module."""
    return importlib.util.find_spec(name)


def missing_imports(modules: Optional[Sequence[str]] = None) -> List[str]:
    modules = REQUIRED_IMPORTS if modules is None else modules
    missing = []
    for module in modules:
        try:
            available = find_spec(module) is not None
        except (ImportError, ValueError):  # pragma: no cover - broken interpreter
            available = False
        if not available:
            missing.append(module)
    return missing


# ------------------------------------------------------------------------ packages
def package_available(spec: str) -> bool:
    """Return True when the importable part of ``spec`` can be imported.

    ``"requests>=2"`` -> ``"requests"``; ``"python-dotenv"`` -> ``"dotenv"``.
    """
    token = re.split(r"[<>=!~;\[\s]", spec.strip(), maxsplit=1)[0]
    if not token:
        return False
    try:
        return find_spec(token) is not None
    except (ImportError, ValueError):  # pragma: no cover - broken environment
        return False


def missing_packages(packages: Optional[Sequence[str]] = None) -> List[str]:
    packages = INSTALLABLE_PACKAGES if packages is None else packages
    return [spec for spec in packages if not package_available(spec)]


# -------------------------------------------------------------------------- pip
def pip_available(python: str, runner: Runner) -> bool:
    return runner([python, "-m", "pip", "--version"]) == 0


def ensure_pip(python: str, runner: Runner) -> bool:
    """Make sure pip exists, trying ``ensurepip`` when necessary."""
    if pip_available(python, runner):
        return True
    return runner([python, "-m", "ensurepip", "--upgrade"]) == 0


EXTERNALLY_MANAGED_SNIPPET = (
    "import sysconfig, os;"
    "paths=[sysconfig.get_path('stdlib'), sysconfig.get_path('platstdlib')];"
    "print(any(os.path.exists(os.path.join(p, 'EXTERNALLY-MANAGED')) for p in paths if p))"
)


def externally_managed(python: str, runner: Optional[Runner] = None) -> bool:
    """PEP 668 marker: pip is forbidden to modify this interpreter's environment."""
    if runner is not None:
        return False  # injected runner cannot report stdout; tests patch this function
    try:
        result = subprocess.run(
            [python, "-c", EXTERNALLY_MANAGED_SNIPPET],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):  # pragma: no cover - defensive
        return False
    return result.stdout.strip() == "True"


def install_packages(packages: Sequence[str], python: str, runner: Runner) -> int:
    if not packages:
        return 0
    if externally_managed(python):
        return 126
    if not ensure_pip(python, runner):
        print("error: pip is not available and installing it automatically failed.", file=sys.stderr)
        return 127
    return runner([python, "-m", "pip", "install", "--upgrade", *packages])


# ------------------------------------------------------------------ project itself
def project_installed() -> bool:
    try:
        from importlib.metadata import version

        version("c2p")
    except Exception:
        return False
    return True


def install_project(python: str, runner: Runner, root: Path = PROJECT_ROOT) -> int:
    """Install the local checkout so the ``c2p`` console script exists."""
    if externally_managed(python):
        return 126
    base = [python, "-m", "pip", "install"]
    first = runner([*base, "--no-build-isolation", "--no-deps", str(root)])
    if first == 0:
        return 0
    # Fall back to a normal build (may download setuptools in an isolated env).
    return runner([*base, "--no-deps", str(root)])


# ------------------------------------------------------------------------- platform
DEFAULT_TOOL_DIRS = ("/usr/sbin", "/sbin", "/usr/bin", "/bin")


def tool_available(name: str, which=None, search_dirs: Sequence[str] = DEFAULT_TOOL_DIRS) -> bool:
    """``shutil.which`` plus common sbin locations (/usr/sbin is not always on PATH)."""
    which = which or shutil.which
    if which(name):
        return True
    for directory in search_dirs:
        if (Path(directory) / name).is_file():
            return True
    return False


def platform_warnings(
    platform: Optional[str] = None,
    which=None,
    search_dirs: Optional[Sequence[str]] = None,
) -> List[str]:
    """Describe OS-level components that are missing (advisory only)."""
    which = which or shutil.which
    platform = platform or sys.platform
    warnings: List[str] = []
    if platform.startswith("linux"):
        dirs = DEFAULT_TOOL_DIRS if search_dirs is None else search_dirs
        missing = [tool for tool in ("iptables", "ip6tables") if not tool_available(tool, which, dirs)]
        if missing:
            warnings.append(
                "missing system tools: %s; per-process routing on Linux requires them." % ", ".join(missing)
            )
    elif platform.startswith("win"):
        dll = os_env_dll_path()
        candidates = ["WinDivert.dll", "WinDivert64.dll", dll or ""]
        if not any(shutil.which(name) or (Path(name).is_file() if name else False) for name in candidates):
            warnings.append(
                "WinDivert.dll not found; packet rewriting on Windows requires it (place it in the program folder or next to c2p.exe)."
            )
    elif platform == "darwin":
        warnings.append(
            "on macOS, per-process routing relies on proxy environment variables; use 'c2p run'."
        )
    return warnings


def os_env_dll_path() -> Optional[str]:
    return os.environ.get("C2P_WINDIVERT")


# ------------------------------------------------------------------------ launching
def launch_command(python: str, which=None, project_root: Path = PROJECT_ROOT) -> List[str]:
    """Prefer ``python -m c2p`` inside a checkout, then the console script."""
    which = which or shutil.which
    if (Path(project_root) / "c2p" / "__main__.py").is_file():
        return [python, "-m", "c2p"]
    script = which("c2p")
    if script:
        return [script]
    return [python, "-m", "c2p"]


# ------------------------------------------------------------------------------ CLI
def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="c2p-bootstrap",
        description="Check the environment, install what is missing, then launch c2p",
    )
    parser.add_argument("--check", action="store_true", help="Print a status report and exit without launching")
    parser.add_argument("--no-install", action="store_true", help="Fail instead of installing when a dependency is missing")
    parser.add_argument(
        "--no-project-install",
        action="store_true",
        help="Skip installing the c2p package itself (run with python -m c2p)",
    )
    return parser


def parse_args(argv: Optional[Sequence[str]] = None):
    parser = _build_parser()
    args, forwarded = parser.parse_known_args(argv)
    args.forwarded = forwarded
    return args


def _default_runner(command: Sequence[str]) -> int:
    return subprocess.run(list(command)).returncode


# ------------------------------------------------------------------------------- main
def main(
    argv: Optional[Sequence[str]] = None,
    *,
    runner: Optional[Runner] = None,
    which=None,
    python: Optional[str] = None,
    project_root: Optional[Path] = None,
) -> int:
    args = parse_args(argv)
    runner = runner or _default_runner
    which = which or shutil.which
    python = python or sys.executable
    root = Path(project_root) if project_root else PROJECT_ROOT

    print("Checking c2p environment…")

    if not python_supported():
        print(
            "error: Python %d.%d or newer is required (found %d.%d.%d)."
            % (MIN_PYTHON[0], MIN_PYTHON[1], *python_version()),
            file=sys.stderr,
        )
        return 1

    missing_modules = missing_imports()
    if missing_modules:
        print(
            "error: standard-library modules are missing: %s" % ", ".join(missing_modules),
            file=sys.stderr,
        )
        return 1

    missing = missing_packages()
    if missing:
        if args.no_install:
            print("error: the following packages are not installed: %s" % ", ".join(missing), file=sys.stderr)
            return 1
        rc = install_packages(missing, python, runner)
        if rc == 126:
            print(
                "error: this interpreter is managed by the system (PEP 668) and does not allow global installs.\n"
                "create a virtual environment first: python -m venv .venv && .venv/bin/python -m c2p.bootstrap",
                file=sys.stderr,
            )
            return 1
        if rc != 0:
            print("error: installing %s failed." % ", ".join(missing), file=sys.stderr)
            return 1
        print("installed the required packages: %s" % ", ".join(missing))

    installed = project_installed()
    if not installed and not args.no_install and not args.no_project_install:
        rc = install_project(python, runner, root)
        if rc == 0:
            installed = True
            print("c2p installed; the c2p command is now available.")
        elif rc == 126:
            print(
                "this interpreter is managed by the system (PEP 668); installing the package was skipped.\n"
                "if you want the c2p command: pipx install . or install it inside a virtual environment.",
                file=sys.stderr,
            )
        else:
            print("could not install the package; continuing with python -m c2p.", file=sys.stderr)

    for warning in platform_warnings(which=which):
        print("warning: %s" % warning, file=sys.stderr)

    if args.check:
        print("python: %d.%d.%d" % python_version())
        print("third-party packages: %s" % (", ".join(missing) if missing else "none required"))
        print("c2p package: %s" % ("installed" if installed else "run from this checkout"))
        print("launch command: %s" % " ".join([*launch_command(python, which, root), "serve", *args.forwarded]))
        return 0

    command = [*launch_command(python, which, root), "serve", *args.forwarded]
    print("starting: %s" % " ".join(command))
    return runner(command)


if __name__ == "__main__":
    sys.exit(main())
