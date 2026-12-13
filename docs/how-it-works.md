# How c2p works

This document describes the runtime flow in detail. It is intentionally
implementation-oriented: the same logic is used by the CLI and by the web
dashboard.

## Startup sequence

1. **Resolve** — `ProcessResolver.find(name)` returns every matching PID.
   On Linux `/proc/<pid>/comm`, `/proc/<pid>/cmdline` and `/proc/<pid>/exe`
   are read; on Windows `tasklist` is used (and PowerShell CIM only when
   paths are needed); on macOS `ps -axo pid=,command=` is parsed.
2. **Relay** — `RelayServer.start()` binds `127.0.0.1:<port>` and, when
   available, `::1:<port>`. The relay is created with the upstream proxy
   object (`HttpConnectUpstream` or `Socks5Upstream`).
3. **Redirect rules** — the platform router installs rules for each PID:
   - Linux: `iptables` (and `ip6tables`) `owner`/`REDIRECT` rules, plus a
     per-PID `RETURN` rule for loopback destinations so local services are
     not accidentally redirected.
   - Windows: a WinDivert handle filtered with
     `outbound and pid=<pid> and tcp`; an optional second handle drops
     outbound UDP/443 when QUIC blocking is requested.
4. **Ready** — the CLI prints the PIDs, proxy and local port and waits for
   Ctrl+C; the dashboard keeps running and exposes the API.

## Linux data path

```text
app socket()
   └─> netfilter nat OUTPUT
         -m owner --pid-owner <pid> -p tcp
         -j REDIRECT --to-ports 10809
             └─> relay accept()
                 └─> getsockopt(SO_ORIGINAL_DST) -> real (ip, port)
                     └─> upstream.connect(host, port)
                         └─> CONNECT (HTTP proxy) or SOCKS5 handshake
                             └─> bidirectional pipe
```

`SO_ORIGINAL_DST` is available on the accepted socket because the kernel
saved the pre-`REDIRECT` destination. The relay therefore does not need to
parse DNS or guess the destination. Loopback destinations are excluded by a
`RETURN` rule installed before the redirect rule, so local services keep
working.

## Windows data path

```text
WinDivert handle (outbound, pid=X, tcp)
   └─> WinDivertRecv()
       ├─> parse IPv4/IPv6 + TCP header
       ├─> record (src_ip, src_port) -> (dst_ip, dst_port)
       ├─> rewrite destination to 127.0.0.1 / ::1 : relay_port
       └─> recompute IP/TCP checksums
           └─> WinDivertSend()  (packet re-injected)
                 └─> relay accept() on 127.0.0.1:<port>
                     └─> mapping lookup -> real destination
                         └─> upstream.connect()
                             └─> bidirectional pipe
```

The mapping is recorded **before** the packet is re-injected, so by the time
the relay accepts the connection the destination is known. The rewrite
helpers live in `platform/win32_packets.py` and are unit-tested on any
platform; the WinDivert calls themselves are Windows-only.

## Relay protocol handling

The first bytes of each accepted connection determine the mode:

| First bytes | Mode | Destination |
| --- | --- | --- |
| `05 01/02/03 …` | SOCKS5 client | address in the SOCKS5 request |
| `CONNECT host:port HTTP/1.1` | HTTP CONNECT client | authority in the CONNECT line |
| `GET http://host/path …` | absolute-form HTTP | URL in the request line |
| `GET /path …` + `Host:` | origin-form HTTP | `Host` header |
| anything else (TLS, SSH, …) | transparent | `SO_ORIGINAL_DST` (Linux) or the WinDivert mapping (Windows) |

For HTTP requests the bytes consumed while inspecting the headers are replayed
to the upstream server (`Negotiated.pending`), otherwise the request would be
truncated. The same replay mechanism is used for transparent traffic: the
first bytes sniffed for protocol detection are forwarded unchanged.

## Shutdown

`Engine.stop()` removes the router rules first, then closes the relay and the
upstream connections. If `c2p start` is interrupted with Ctrl+C (or the
process receives SIGTERM on Unix), the CLI's `finally` block performs the same
cleanup. `c2p stop` reads `~/.c2p/state.json`, removes the rules recorded
there and terminates the running process.

## DNS note

The relay deliberately does not implement DNS tunneling. Applications resolve
names through the system resolver before the connection is created; the
redirect then applies to the resulting TCP connection. This means DNS queries
can leave the machine outside the proxy. Options:

- use applications that support DoH/DoT and configure them directly;
- use an upstream SOCKS5 proxy and let the application speak SOCKS5 itself;
- accept that name resolution is local while payload traffic is proxied.

`--no-quic` / the “block QUIC” checkbox drops outbound UDP/443 for the PID so
that QUIC-capable applications fall back to TCP, which c2p can tunnel.
