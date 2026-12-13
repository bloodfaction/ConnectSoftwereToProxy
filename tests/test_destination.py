"""Tests for original-destination resolution."""

from __future__ import annotations

import socket
import struct
import unittest

from c2p.destination import (
    Destination,
    RouterMappingResolver,
    SoOriginalDstResolver,
    parse_sockaddr,
)


class ParseSockaddrTests(unittest.TestCase):
    def test_ipv4(self):
        raw = struct.pack("!HH4s", socket.AF_INET, 8080, socket.inet_aton("1.2.3.4")) + b"\x00" * 8
        destination = parse_sockaddr(raw)
        self.assertIsNotNone(destination)
        assert destination is not None
        self.assertEqual(destination.host, "1.2.3.4")
        self.assertEqual(destination.port, 8080)

    def test_ipv6(self):
        raw = struct.pack("!HHI", socket.AF_INET6, 443, 0) + socket.inet_pton(socket.AF_INET6, "2001:db8::5") + b"\x00" * 8
        destination = parse_sockaddr(raw)
        self.assertIsNotNone(destination)
        assert destination is not None
        self.assertEqual(destination.host, "2001:db8::5")
        self.assertEqual(destination.port, 443)

    def test_short_and_unknown_family(self):
        self.assertIsNone(parse_sockaddr(b"\x00"))
        self.assertIsNone(parse_sockaddr(struct.pack("!HH", 9999, 80) + b"\x00" * 16))

    def test_authority_brackets_ipv6(self):
        self.assertEqual(Destination("2001:db8::1", 443).authority(), "[2001:db8::1]:443")
        self.assertEqual(Destination("1.2.3.4", 80).authority(), "1.2.3.4:80")


class SoOriginalDstTests(unittest.TestCase):
    def test_returns_none_without_redirect(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            self.assertIsNone(SoOriginalDstResolver().resolve(sock, None))


class RouterMappingResolverTests(unittest.TestCase):
    def test_delegates_to_router(self):
        class FakeRouter:
            def __init__(self):
                self.calls = []

            def take_destination(self, address, port):
                self.calls.append((address, port))
                return Destination("example.test", 443)

            def forget_destination(self, address, port):
                self.calls.append(("forget", address, port))

        router = FakeRouter()
        resolver = RouterMappingResolver(router)
        destination = resolver.resolve(None, ("10.0.0.4", 5555))
        self.assertEqual(destination, Destination("example.test", 443))
        self.assertEqual(router.calls, [("10.0.0.4", 5555)])
        resolver.forget(("10.0.0.4", 5555))
        self.assertEqual(router.calls[-1], ("forget", "10.0.0.4", 5555))

    def test_none_peer(self):
        class FakeRouter:
            def take_destination(self, address, port):
                raise AssertionError("must not be called")

        self.assertIsNone(RouterMappingResolver(FakeRouter()).resolve(None, None))


if __name__ == "__main__":
    unittest.main()
