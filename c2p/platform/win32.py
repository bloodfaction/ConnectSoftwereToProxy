"""Windows backend: WinDivert packet redirection.

WinDivert can filter packets by owning process ID.  For every outbound TCP
packet of the target PID we rewrite the destination address to the local relay
(127.0.0.1 / ::1) and immediately re-inject the packet.  The application's TCP
stack keeps working normally (it completes the handshake with the relay), and
the relay learns the original destination from the mapping recorded here
before the packet is re-injected.

Requires administrator privileges and the WinDivert driver (https://github.com/basil00/WinDivert).
"""

from __future__ import annotations

import ctypes
import ipaddress
import os
import socket
import struct
import threading
from typing import Dict, Optional, Tuple

from ..destination import Destination
from ..log import Log
from ..router import RouterError
from .win32_packets import (
    is_loopback_destination,
    parse_tcp_ports,
    packet_summary,
    rewrite_ipv4_destination,
    rewrite_ipv6_destination,
)

MAX_PACKET_SIZE = 65535
ERROR_NO_MORE_ITEMS = 259
WIN_Divert_LAYER_NETWORK = 0


class WinDivertUnavailable(RouterError):
    pass


class _WIN32_ADDR(ctypes.Structure):
    _fields_ = [
        ("IfIdx", ctypes.c_uint32),
        ("SubIfIdx", ctypes.c_uint32),
        ("Ipv4Addr", ctypes.c_char * 16),
        ("Ipv6Addr", ctypes.c_char * 16),
        ("Loopback", ctypes.c_char),
        ("Sniffer", ctypes.c_char),
        ("Gateway", ctypes.c_char),
        ("Local", ctypes.c_char),
        ("Remote", ctypes.c_char),
    ]


def is_admin() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _normalize_ip(address: str) -> Optional[bytes]:
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return None
    if ip.version == 4:
        return ip.packed
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped.packed
    return ip.packed


def _host_from_bytes(data: bytes) -> str:
    if len(data) == 4:
        return socket.inet_ntoa(data)
    if len(data) == 16 and data[:10] == b"\x00" * 10 and data[10:12] == b"\xff\xff":
        return socket.inet_ntoa(data[12:16])
    return socket.inet_ntop(socket.AF_INET6, data)


class WinDivertRouter:
    """Packet-level per-process redirection on Windows."""

    def __init__(self, log: Optional[Log] = None, dll_path: Optional[str] = None, block_quic: bool = False) -> None:
        self.log = log or Log()
        self._dll_path = dll_path or os.environ.get("C2P_WINDIVERT")
        self._block_quic = block_quic
        self._lock = threading.Lock()
        self._lib = None
        self._handles: Dict[int, ctypes.c_void_p] = {}
        self._threads: Dict[int, threading.Thread] = {}
        self._quic_handles: Dict[int, ctypes.c_void_p] = {}
        self._quic_threads: Dict[int, threading.Thread] = {}
        self._mappings: Dict[Tuple[bytes, int], Tuple[bytes, int]] = {}
        self._pid_keys: Dict[int, set] = {}
        self._last_error: Optional[str] = None
        self._send_buffer = ctypes.create_string_buffer(MAX_PACKET_SIZE)

    # ------------------------------------------------------------------ API
    def available(self) -> bool:
        try:
            self._ensure_library()
        except WinDivertUnavailable:
            return False
        handle = self._lib.WinDivertOpen(b"false", WIN_Divert_LAYER_NETWORK, 0, 0)
        if not handle or handle == ctypes.c_void_p(-1).value:
            self._last_error = "WinDivertOpen failed (administrator privileges required?)"
            return False
        try:
            self._lib.WinDivertClose(handle)
        except Exception:
            pass
        return True

    def install(self, pid: int, port: int, block_quic: bool = False) -> None:
        self._ensure_library()
        if pid in self._handles:
            self.uninstall(pid)
        filter_expression = f"outbound and pid={pid} and tcp".encode("ascii")
        handle = self._lib.WinDivertOpen(filter_expression, WIN_Divert_LAYER_NETWORK, 0, 0)
        if not handle or handle == ctypes.c_void_p(-1).value:
            error = self._lib.WinDivertGetLastError()
            raise RouterError(
                f"WinDivert could not open a filter for pid {pid} (error {error}); "
                "run as administrator and install WinDivert 1.3+"
            )
        thread = threading.Thread(target=self._pump, args=(handle, port, pid), name=f"c2p-win32-{pid}", daemon=True)
        thread.start()
        with self._lock:
            self._handles[pid] = handle
            self._threads[pid] = thread
        self.log.info(f"WinDivert filter installed for pid {pid} -> 127.0.0.1:{port}")
        if block_quic or self._block_quic:
            self._install_quic_block(pid)

    def uninstall(self, pid: int) -> None:
        self._uninstall_quic(pid)
        handle = self._handles.pop(pid, None)
        thread = self._threads.pop(pid, None)
        if handle:
            try:
                self._lib.WinDivertShutdown(handle, 2)
            except Exception:
                pass
            try:
                self._lib.WinDivertClose(handle)
            except Exception:
                pass
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5)
        with self._lock:
            for key in self._pid_keys.pop(pid, set()):
                self._mappings.pop(key, None)
        self.log.info(f"WinDivert filter removed for pid {pid}")

    def uninstall_all(self) -> None:
        for pid in list(self._handles):
            self.uninstall(pid)

    def take_destination(self, address: str, port: int) -> Optional[Destination]:
        key = (_normalize_ip(address), port)
        if key[0] is None:
            return None
        with self._lock:
            entry = self._mappings.get(key)
        if entry is None:
            return None
        return Destination(_host_from_bytes(entry[0]), entry[1])

    def forget_destination(self, address: str, port: int) -> None:
        key = (_normalize_ip(address), port)
        if key[0] is None:
            return None
        with self._lock:
            self._mappings.pop(key, None)

    def describe(self) -> str:
        return "WinDivert (packet-level)"

    # -------------------------------------------------------------- internals
    def _ensure_library(self):
        if self._lib is not None:
            return self._lib
        if os.name != "nt":
            raise WinDivertUnavailable("WinDivert is only available on Windows")
        candidates = [self._dll_path] if self._dll_path else []
        candidates += ["WinDivert64.dll", "WinDivert.dll"]
        last_error: Optional[Exception] = None
        for candidate in candidates:
            try:
                library = ctypes.WinDLL(candidate)
                self._configure(library)
                self._lib = library
                return library
            except (OSError, AttributeError) as exc:
                last_error = exc
        self._last_error = f"WinDivert.dll could not be loaded ({last_error})"
        raise WinDivertUnavailable(self._last_error)

    def _configure(self, library) -> None:
        library.WinDivertOpen.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_uint64]
        library.WinDivertOpen.restype = ctypes.c_void_p
        library.WinDivertRecv.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.POINTER(_WIN32_ADDR),
        ]
        library.WinDivertRecv.restype = ctypes.c_int
        library.WinDivertSend.argtypes = [
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_void_p,
        ]
        library.WinDivertSend.restype = ctypes.c_int
        library.WinDivertShutdown.argtypes = [ctypes.c_void_p, ctypes.c_int]
        library.WinDivertShutdown.restype = ctypes.c_int
        library.WinDivertClose.argtypes = [ctypes.c_void_p]
        library.WinDivertClose.restype = ctypes.c_int
        library.WinDivertGetLastError.argtypes = []
        library.WinDivertGetLastError.restype = ctypes.c_uint32

    def _pump(self, handle, port: int, pid: int) -> None:
        buffer = ctypes.create_string_buffer(MAX_PACKET_SIZE)
        while True:
            received = ctypes.c_uint32(0)
            address = _WIN32_ADDR()
            ok = self._lib.WinDivertRecv(
                handle,
                buffer,
                MAX_PACKET_SIZE,
                ctypes.byref(received),
                ctypes.byref(address),
            )
            if not ok:
                error = self._lib.WinDivertGetLastError()
                if error == ERROR_NO_MORE_ITEMS:
                    return
                self.log.debug(f"WinDivert recv stopped for pid {pid} (error {error})")
                return
            raw = buffer.raw[: received.value]
            if not raw:
                continue
            try:
                self._redirect_packet(handle, raw, port, pid)
            except Exception as exc:  # pragma: no cover - defensive
                self.log.debug(f"packet dropped for pid {pid}: {exc!r} ({packet_summary(raw)})")

    def _redirect_packet(self, handle, raw: bytes, port: int, pid: int) -> None:
        version = raw[0] >> 4
        if version == 4:
            if len(raw) < 20 or raw[9] != 6:
                return
            if is_loopback_destination(raw):
                return
            header_len = (raw[0] & 0x0F) * 4
            ports = parse_tcp_ports(raw, header_len)
            if ports is None:
                return
            src_port, dst_port = ports
            if dst_port == port:
                return
            new_packet = rewrite_ipv4_destination(raw, b"\x7f\x00\x00\x01")
            if new_packet is None:
                return
            src_ip = raw[12:16]
            dst_ip = raw[16:20]
        elif version == 6:
            if len(raw) < 44 or raw[6] != 6:
                return
            if is_loopback_destination(raw):
                return
            src_port, dst_port = struct.unpack("!HH", raw[40:44])
            if dst_port == port:
                return
            new_packet = rewrite_ipv6_destination(raw, b"\x00" * 15 + b"\x01")
            if new_packet is None:
                return
            src_ip = raw[8:24]
            dst_ip = raw[24:40]
        else:
            return

        key = (src_ip, src_port)
        with self._lock:
            self._mappings[key] = (dst_ip, dst_port)
            self._pid_keys.setdefault(pid, set()).add(key)

        if len(new_packet) > MAX_PACKET_SIZE:
            return
        ctypes.memmove(self._send_buffer, new_packet, len(new_packet))
        sent = ctypes.c_uint32(0)
        if not self._lib.WinDivertSend(handle, self._send_buffer, len(new_packet), ctypes.byref(sent), None):
            with self._lock:
                self._mappings.pop(key, None)
                self._pid_keys.get(pid, set()).discard(key)

    def _install_quic_block(self, pid: int) -> None:
        if pid in self._quic_handles:
            return
        expression = f"outbound and pid={pid} and udp and dst port 443".encode("ascii")
        handle = self._lib.WinDivertOpen(expression, WIN_Divert_LAYER_NETWORK, 0, 0)
        if not handle or handle == ctypes.c_void_p(-1).value:
            self.log.warn(f"could not block QUIC for pid {pid}")
            return
        thread = threading.Thread(target=self._drop_pump, args=(handle,), name=f"c2p-quic-{pid}", daemon=True)
        thread.start()
        with self._lock:
            self._quic_handles[pid] = handle
            self._quic_threads[pid] = thread

    def _drop_pump(self, handle) -> None:
        buffer = ctypes.create_string_buffer(MAX_PACKET_SIZE)
        while True:
            received = ctypes.c_uint32(0)
            address = _WIN32_ADDR()
            ok = self._lib.WinDivertRecv(handle, buffer, MAX_PACKET_SIZE, ctypes.byref(received), ctypes.byref(address))
            if not ok:
                return
            # Not re-injected: the packet is dropped, which makes the application
            # fall back to TCP (HTTP/2 and HTTP/1.1 keep working).

    def _uninstall_quic(self, pid: int) -> None:
        handle = self._quic_handles.pop(pid, None)
        thread = self._quic_threads.pop(pid, None)
        if handle:
            try:
                self._lib.WinDivertShutdown(handle, 2)
            except Exception:
                pass
            try:
                self._lib.WinDivertClose(handle)
            except Exception:
                pass
        if thread and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=5)
