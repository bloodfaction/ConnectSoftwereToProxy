"""Pure packet-rewriting helpers used by the Windows (WinDivert) backend.

The functions in this module do not touch WinDivert; they operate on raw
bytes, which makes them unit-testable on any platform.  Only TCP packets are
rewritten: the relay terminates TCP connections, so UDP traffic cannot be
tunneled through this mechanism (QUIC can be blocked separately).
"""

from __future__ import annotations

import struct
from typing import Optional, Tuple


def internet_checksum(data: bytes) -> int:
    """RFC 1071 one's-complement checksum (returns the 16-bit value)."""
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header_length(packet: bytes) -> Optional[int]:
    if len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    length = (packet[0] & 0x0F) * 4
    if length < 20 or len(packet) < length:
        return None
    return length


def ipv4_fragment(packet: bytes) -> bool:
    if len(packet) < 8 or packet[0] >> 4 != 4:
        return False
    flags_offset = struct.unpack("!H", packet[6:8])[0]
    return (flags_offset & 0x1FFF) != 0


def parse_tcp_ports(packet: bytes, offset: int) -> Optional[Tuple[int, int]]:
    if len(packet) < offset + 4:
        return None
    src, dst = struct.unpack("!HH", packet[offset : offset + 4])
    return src, dst


def is_loopback_destination(packet: bytes) -> bool:
    try:
        if packet[0] >> 4 == 4 and len(packet) >= 20:
            return packet[16] == 127
        if packet[0] >> 4 == 6 and len(packet) >= 40:
            return all(byte == 0 for byte in packet[24:39]) and packet[39] == 1
    except IndexError:  # pragma: no cover - defensive
        return False
    return False


def rewrite_ipv4_destination(packet: bytes, new_dst: bytes) -> Optional[bytes]:
    """Return a copy of ``packet`` addressed to ``new_dst``.

    The IPv4 header checksum and (when present) the TCP checksum are
    recomputed.  ``None`` is returned for packets that cannot be rewritten
    safely (truncated, wrong version, invalid header length).
    """
    if len(new_dst) != 4 or len(packet) < 20 or packet[0] >> 4 != 4:
        return None
    header_len = ipv4_header_length(packet)
    if header_len is None:
        return None
    total_len = struct.unpack("!H", packet[2:4])[0]
    if total_len < header_len or len(packet) < total_len:
        return None
    out = bytearray(packet[:total_len])
    out[16:20] = new_dst
    out[10:12] = b"\x00\x00"
    out[10:12] = struct.pack("!H", internet_checksum(bytes(out[:header_len])))
    if out[9] != 6 or ipv4_fragment(out):
        return bytes(out)
    tcp_offset = header_len
    data_offset = (out[tcp_offset + 12] >> 4) * 4
    tcp_len = total_len - tcp_offset
    if data_offset < 20 or tcp_len < data_offset:
        return bytes(out)
    out[tcp_offset + 16 : tcp_offset + 18] = b"\x00\x00"
    pseudo_header = bytes(out[12:16]) + bytes(out[16:20]) + struct.pack("!BBH", 0, 6, tcp_len)
    checksum = internet_checksum(pseudo_header + bytes(out[tcp_offset : tcp_offset + tcp_len]))
    out[tcp_offset + 16 : tcp_offset + 18] = struct.pack("!H", checksum)
    return bytes(out)


def rewrite_ipv6_destination(packet: bytes, new_dst: bytes) -> Optional[bytes]:
    """Return a copy of ``packet`` addressed to ``new_dst`` (16 bytes)."""
    if len(new_dst) != 16 or len(packet) < 40 or packet[0] >> 4 != 6:
        return None
    payload_len = struct.unpack("!H", packet[4:6])[0]
    total_len = 40 + payload_len
    if len(packet) < total_len:
        return None
    out = bytearray(packet[:total_len])
    out[24:40] = new_dst
    if out[6] != 6:  # only TCP can be terminated by the relay
        return bytes(out)
    data_offset = (out[40 + 12] >> 4) * 4
    tcp_len = payload_len
    if data_offset < 20 or tcp_len < data_offset:
        return bytes(out)
    out[40 + 16 : 40 + 18] = b"\x00\x00"
    pseudo_header = (
        bytes(out[8:24]) + bytes(out[24:40]) + struct.pack("!I", tcp_len) + b"\x00\x00\x00\x06"
    )
    checksum = internet_checksum(pseudo_header + bytes(out[40 : 40 + tcp_len]))
    out[40 + 16 : 40 + 18] = struct.pack("!H", checksum)
    return bytes(out)


def packet_summary(packet: bytes) -> str:
    """Human-readable one-line summary used in debug logs."""
    try:
        if packet[0] >> 4 == 4:
            header_len = (packet[0] & 0x0F) * 4
            protocol = {6: "tcp", 17: "udp", 1: "icmp"}.get(packet[9], str(packet[9]))
            src = ".".join(str(byte) for byte in packet[12:16])
            dst = ".".join(str(byte) for byte in packet[16:20])
            if protocol == "tcp" and header_len + 4 <= len(packet):
                src_port, dst_port = struct.unpack("!HH", packet[header_len : header_len + 4])
                return f"IPv4 {src}:{src_port} -> {dst}:{dst_port}"
            return f"IPv4 {src} -> {dst} ({protocol})"
        if packet[0] >> 4 == 6 and len(packet) >= 40:
            protocol = {6: "tcp", 17: "udp"}.get(packet[6], str(packet[6]))
            src = packet[8:24].hex()
            dst = packet[24:40].hex()
            if protocol == "tcp" and len(packet) >= 44:
                src_port, dst_port = struct.unpack("!HH", packet[40:44])
                return f"IPv6 {src}:{src_port} -> {dst}:{dst_port}"
            return f"IPv6 {src} -> {dst} ({protocol})"
    except IndexError:  # pragma: no cover - defensive
        pass
    return "unparseable packet"
