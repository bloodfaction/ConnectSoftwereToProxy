"""Unit tests for the packet-rewriting logic used by the Windows backend."""

from __future__ import annotations

import socket
import struct
import unittest

from c2p.platform.win32_packets import (
    internet_checksum,
    is_loopback_destination,
    ipv4_fragment,
    ipv4_header_length,
    parse_tcp_ports,
    packet_summary,
    rewrite_ipv4_destination,
    rewrite_ipv6_destination,
)


def build_ipv4_tcp(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    seq: int = 1,
    flags: int = 0x02,
    ttl: int = 64,
    options: bytes = b"",
) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    src_bytes = socket.inet_aton(src)
    dst_bytes = socket.inet_aton(dst)
    pseudo_header = src_bytes + dst_bytes + struct.pack("!BBH", 0, 6, len(tcp))
    checksum = internet_checksum(pseudo_header + tcp)
    tcp = tcp[:16] + struct.pack("!H", checksum) + tcp[18:]
    ip_options_length = len(options)
    total_length = 20 + ip_options_length + len(tcp)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x40 | (5 + ip_options_length // 4),
        0,
        total_length,
        0x1234,
        0,
        ttl,
        6,
        0,
        src_bytes,
        dst_bytes,
    )
    header = header[:10] + struct.pack("!H", internet_checksum(header)) + header[12:]
    return header + options + tcp


def build_ipv4_udp(src: str, dst: str, sport: int, dport: int, payload: bytes = b"datagram") -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    src_bytes = socket.inet_aton(src)
    dst_bytes = socket.inet_aton(dst)
    pseudo_header = src_bytes + dst_bytes + struct.pack("!BBH", 0, 17, len(udp))
    checksum = internet_checksum(pseudo_header + udp)
    udp = udp[:6] + struct.pack("!H", checksum) + udp[8:]
    total_length = 20 + len(udp)
    header = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, total_length, 0x0001, 0, 64, 17, 0, src_bytes, dst_bytes
    )
    header = header[:10] + struct.pack("!H", internet_checksum(header)) + header[12:]
    return header + udp


def build_ipv6_tcp(
    src: str,
    dst: str,
    sport: int,
    dport: int,
    payload: bytes = b"",
    seq: int = 1,
    flags: int = 0x02,
) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    src_bytes = socket.inet_pton(socket.AF_INET6, src)
    dst_bytes = socket.inet_pton(socket.AF_INET6, dst)
    pseudo_header = src_bytes + dst_bytes + struct.pack("!I", len(tcp)) + b"\x00\x00\x00\x06"
    checksum = internet_checksum(pseudo_header + tcp)
    tcp = tcp[:16] + struct.pack("!H", checksum) + tcp[18:]
    header = struct.pack("!IHBB16s16s", 0x60000000, len(tcp), 6, 64, src_bytes, dst_bytes)
    return header + tcp


def assert_ipv4_checksum_valid(packet: bytes) -> None:
    assert ipv4_header_length(packet) is not None
    header_length = ipv4_header_length(packet)
    assert internet_checksum(packet[:header_length]) == 0


def assert_tcp_checksum_valid(packet: bytes) -> None:
    header_length = ipv4_header_length(packet)
    tcp = packet[header_length:]
    pseudo_header = packet[12:16] + packet[16:20] + struct.pack("!BBH", 0, 6, len(tcp))
    assert internet_checksum(pseudo_header + tcp) == 0


class RewriteIpv4Tests(unittest.TestCase):
    def test_tcp_destination_rewritten_and_checksums_recomputed(self):
        packet = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 12345, 443, b"hello")
        rewritten = rewrite_ipv4_destination(packet, socket.inet_aton("127.0.0.1"))
        self.assertIsNotNone(rewritten)
        assert rewritten is not None
        self.assertEqual(len(rewritten), len(packet))
        self.assertEqual(rewritten[12:16], socket.inet_aton("10.0.0.1"))
        self.assertEqual(rewritten[16:20], socket.inet_aton("127.0.0.1"))
        self.assertEqual(rewritten[20:24], packet[20:24])
        self.assertEqual(rewritten[28:32], packet[28:32])
        self.assertEqual(rewritten[40:], packet[40:])
        assert_ipv4_checksum_valid(rewritten)
        assert_tcp_checksum_valid(rewritten)

    def test_payload_and_sequence_numbers_untouched(self):
        packet = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 1, 2, b"payload", seq=987654321)
        rewritten = rewrite_ipv4_destination(packet, socket.inet_aton("127.0.0.2"))
        assert rewritten is not None
        self.assertEqual(struct.unpack("!I", rewritten[24:28])[0], 987654321)
        self.assertEqual(rewritten[-len(b"payload"):], b"payload")

    def test_ip_options_preserved(self):
        packet = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 1, 2, options=b"\x01\x01\x00\x00")
        rewritten = rewrite_ipv4_destination(packet, socket.inet_aton("127.0.0.1"))
        assert rewritten is not None
        self.assertEqual(rewritten[20:24], b"\x01\x01\x00\x00")
        self.assertEqual(rewritten[28:32], packet[28:32])
        assert_ipv4_checksum_valid(rewritten)

    def test_fragment_without_tcp_header(self):
        packet = build_ipv4_udp("10.0.0.1", "10.0.0.2", 1, 2, b"x" * 10)
        # Mark the packet as a non-first fragment.
        flags_offset = struct.unpack("!H", packet[6:8])[0]
        packet = packet[:6] + struct.pack("!H", 0x2000 | 1) + packet[8:]
        self.assertTrue(ipv4_fragment(packet))
        rewritten = rewrite_ipv4_destination(packet, socket.inet_aton("127.0.0.1"))
        assert rewritten is not None
        self.assertEqual(rewritten[16:20], socket.inet_aton("127.0.0.1"))
        assert_ipv4_checksum_valid(rewritten)
        self.assertEqual(rewritten[20:], packet[20:])

    def test_udp_packet_is_rewritten(self):
        packet = build_ipv4_udp("10.0.0.1", "10.0.0.2", 53, 53, b"dns")
        rewritten = rewrite_ipv4_destination(packet, socket.inet_aton("127.0.0.1"))
        assert rewritten is not None
        self.assertEqual(rewritten[16:20], socket.inet_aton("127.0.0.1"))
        assert_ipv4_checksum_valid(rewritten)
        self.assertEqual(rewritten[20:], packet[20:])

    def test_truncated_packet_is_rejected(self):
        packet = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 1, 2, b"payload")
        self.assertIsNone(rewrite_ipv4_destination(packet[:25], socket.inet_aton("127.0.0.1")))

    def test_wrong_version_is_rejected(self):
        self.assertIsNone(rewrite_ipv4_destination(b"\x60" + b"\x00" * 20, b"\x7f\x00\x00\x01"))

    def test_source_address_never_changes(self):
        packet = build_ipv4_tcp("192.168.1.7", "8.8.8.8", 1000, 53, b"q")
        rewritten = rewrite_ipv4_destination(packet, socket.inet_aton("127.0.0.1"))
        assert rewritten is not None
        self.assertEqual(rewritten[12:16], socket.inet_aton("192.168.1.7"))


class RewriteIpv6Tests(unittest.TestCase):
    def test_tcp_destination_rewritten(self):
        packet = build_ipv6_tcp("2001:db8::1", "2001:db8::2", 1234, 443, b"hello")
        rewritten = rewrite_ipv6_destination(packet, socket.inet_pton(socket.AF_INET6, "::1"))
        assert rewritten is not None
        self.assertEqual(len(rewritten), len(packet))
        self.assertEqual(rewritten[24:40], socket.inet_pton(socket.AF_INET6, "::1"))
        self.assertEqual(rewritten[8:24], socket.inet_pton(socket.AF_INET6, "2001:db8::1"))
        self.assertEqual(rewritten[60:], packet[60:])
        tcp = rewritten[40:]
        pseudo_header = rewritten[8:24] + rewritten[24:40] + struct.pack("!I", len(tcp)) + b"\x00\x00\x00\x06"
        self.assertEqual(internet_checksum(pseudo_header + tcp), 0)

    def test_non_tcp_ipv6_packet(self):
        packet = build_ipv6_tcp("2001:db8::1", "2001:db8::2", 1, 2, b"x")
        packet = packet[:6] + bytes([17]) + packet[7:]
        rewritten = rewrite_ipv6_destination(packet, socket.inet_pton(socket.AF_INET6, "::1"))
        assert rewritten is not None
        self.assertEqual(rewritten[24:40], socket.inet_pton(socket.AF_INET6, "::1"))
        self.assertEqual(rewritten[60:], packet[60:])

    def test_truncated_ipv6_rejected(self):
        packet = build_ipv6_tcp("2001:db8::1", "2001:db8::2", 1, 2, b"x" * 20)
        self.assertIsNone(rewrite_ipv6_destination(packet[:30], socket.inet_pton(socket.AF_INET6, "::1")))


class HelpersTests(unittest.TestCase):
    def test_loopback_detection(self):
        self.assertTrue(is_loopback_destination(build_ipv4_tcp("1.2.3.4", "127.0.0.1", 1, 2)))
        self.assertFalse(is_loopback_destination(build_ipv4_tcp("1.2.3.4", "10.0.0.2", 1, 2)))
        self.assertTrue(is_loopback_destination(build_ipv6_tcp("2001:db8::1", "::1", 1, 2)))
        self.assertFalse(is_loopback_destination(build_ipv6_tcp("2001:db8::1", "2001:db8::2", 1, 2)))

    def test_tcp_port_parsing(self):
        packet = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 1111, 2222)
        self.assertEqual(parse_tcp_ports(packet, 20), (1111, 2222))
        self.assertIsNone(parse_tcp_ports(packet, 100))

    def test_header_length(self):
        self.assertEqual(ipv4_header_length(build_ipv4_tcp("10.0.0.1", "10.0.0.2", 1, 2)), 20)
        self.assertIsNone(ipv4_header_length(b"\x45\x00"))
        self.assertIsNone(ipv4_header_length(b"\x60" + b"\x00" * 20))

    def test_packet_summary(self):
        summary = packet_summary(build_ipv4_tcp("10.0.0.1", "10.0.0.2", 1234, 443))
        self.assertIn("1234", summary)
        self.assertIn("443", summary)

    def test_checksum_roundtrip(self):
        # A packet whose checksum field is correct sums to 0 (one's complement).
        packet = build_ipv4_tcp("10.0.0.1", "10.0.0.2", 1, 2, b"abc")
        assert_ipv4_checksum_valid(packet)
        assert_tcp_checksum_valid(packet)


if __name__ == "__main__":
    unittest.main()
