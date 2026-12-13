#!/usr/bin/env python3
"""A dependency-free demo of the relay.

Starts:
  * an HTTP origin server on 127.0.0.1:9999,
  * a tiny HTTP CONNECT proxy on 127.0.0.1:1080,
  * the c2p relay on 127.0.0.1:10809.

Then run:

    curl -x http://127.0.0.1:10809 --noproxy '' http://127.0.0.1:9999/

The request goes: curl -> c2p relay -> fake CONNECT proxy -> origin server.
This shows the same data path used by ``c2p start`` without the need for
root/administrator privileges.
"""

from __future__ import annotations

import asyncio
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# Allow running the script directly from a source checkout.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from c2p.config import ProxyConfig
from c2p.relay import RelayServer
from c2p.upstream import HttpConnectUpstream

ORIGIN_PORT = 9999
FAKE_PROXY_PORT = 1080
RELAY_PORT = 10809


class OriginHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802 - http.server API
        body = b"hello from c2p demo origin\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args) -> None:  # silence request logging
        return


def start_origin() -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", ORIGIN_PORT), OriginHandler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


async def _pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                upstream_reader: asyncio.StreamReader, upstream_writer: asyncio.StreamWriter) -> None:
    async def pump(source, sink) -> None:
        try:
            while True:
                data = await source.read(65536)
                if not data:
                    break
                sink.write(data)
                await sink.drain()
        except (ConnectionError, asyncio.CancelledError):
            pass
        finally:
            try:
                sink.close()
            except Exception:
                pass

    await asyncio.gather(
        pump(reader, upstream_writer),
        pump(upstream_reader, writer),
        return_exceptions=True,
    )


async def fake_connect_proxy(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        request = await reader.readuntil(b"\r\n\r\n")
        first = request.split(b"\r\n", 1)[0].decode("latin-1")
        target = first.split(" ", 2)[1]
        host, port_text = target.rsplit(":", 1)
        upstream_reader, upstream_writer = await asyncio.open_connection(host, int(port_text))
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await _pipe(reader, writer, upstream_reader, upstream_writer)
    except (asyncio.IncompleteReadError, ConnectionError, OSError):
        try:
            writer.close()
        except Exception:
            pass


async def main() -> None:
    origin = start_origin()
    proxy_server = await asyncio.start_server(fake_connect_proxy, "127.0.0.1", FAKE_PROXY_PORT)
    upstream = HttpConnectUpstream(ProxyConfig(kind="http", host="127.0.0.1", port=FAKE_PROXY_PORT))
    relay = RelayServer(upstream, port=RELAY_PORT)
    await relay.start()
    print(f"origin:      http://127.0.0.1:{ORIGIN_PORT}/")
    print(f"fake proxy:  127.0.0.1:{FAKE_PROXY_PORT}")
    print(f"c2p relay:   127.0.0.1:{RELAY_PORT}")
    print("\nTry:  curl -x http://127.0.0.1:10809 --noproxy '' http://127.0.0.1:9999/")
    print("Press Ctrl+C to stop.")
    try:
        while True:
            await asyncio.sleep(1)
    finally:
        await relay.stop()
        proxy_server.close()
        await proxy_server.wait_closed()
        origin.shutdown()


if __name__ == "__main__":
    asyncio.run(main())
