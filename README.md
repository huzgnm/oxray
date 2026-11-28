# oxray

A VPN/proxy server node written in Rust that reads Xray-core `config.json` files and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) connect without changes.

The goal is a single static binary with predictable memory use and no garbage-collector pauses, aimed at running many users per node behind panels such as 3x-ui, Marzban and XrayR.

> Status: early development. Tested locally against the official Xray-core 26.11.9 client (chrome fingerprint): REALITY + Vision, TLS + Vision, WebSocket + TLS, UDP over XUDP, TCP over Mux and fallbacks all work, including 32 MB transfers and parallel connections. Trojan (TCP and UDP) and Shadowsocks 2022 TCP, single- and multi-user, also pass against the same client, with live per-user stats over gRPC. It has not been load-tested on real networks, tried with sing-box or other clients, or audited, so do not rely on it for production traffic yet.

## What works today

| Area | Supported |
| --- | --- |
| Inbound | VLESS (no encryption), Trojan, Shadowsocks 2022 (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, TCP) |
| Users | VLESS UUIDs, Trojan passwords, Shadowsocks 2022 per-user keys (identity headers, as 3x-ui and Marzban configure them) |
| Flow | `xtls-rprx-vision` with raw TCP copy after the inner TLS 1.3 handshake |
| Mux | Mux.Cool with XUDP (how Xray clients send UDP by default and always under Vision), full-cone UDP, TCP sessions when `mux` is enabled in the client |
| UDP | VLESS UDP, XUDP, Trojan UDP with a destination per packet; routing is checked for every packet |
| Fallbacks | VLESS and Trojan, matched by SNI and ALPN, PROXY protocol v1 (`xver: 1`) |
| Transport | TCP (`tcp` / `raw`), WebSocket (`ws`, path/Host check, `?ed=` early data) |
| Security | TLS 1.2 / 1.3 via rustls, PEM file or inline certs, ALPN; REALITY (`serverNames`, `shortIds`, `maxTimeDiff`, client version bounds, unauthenticated traffic forwarded to `dest`) |
| Sniffing | TLS SNI and HTTP `Host` (`destOverride`, `routeOnly`); not applied to Vision connections |
| Outbounds | `freedom` (domainStrategy, redirect), `blackhole` |
| Routing | `inboundTag`, `domain` (plain, `full:`, `domain:`, `keyword:`, `regexp:`, `geosite:private`), `ip` (IP, CIDR, `geoip:private`), `protocol` (`http`, `tls`), `port`, `network` |
| Stats and API | Xray counter names (`user>>>email>>>traffic>>>uplink`, ...), counted live as bytes flow; gRPC `StatsService` (`GetStats`, `QueryStats`, `GetSysStats`); REST `/api/v1/...` to list, add and remove users without a restart |
| Timeouts | 4s handshake, 300s idle for TCP, 60s idle for UDP (Xray defaults) |
| Config | JSON with `//`, `/* */` and `#` comments |

Anything oxray cannot handle yet (for example external `geoip:cn` / `geosite:cn` `.dat` databases, VMess, gRPC/XHTTP transports) is rejected by `oxray test` with a clear error instead of being silently ignored.

## Not yet supported

- gRPC, HTTPUpgrade and XHTTP transports
- REALITY handshake mimicry: the TLS 1.3 handshake comes from rustls rather than copying the `dest` server's, so a passive observer comparing the two could tell them apart
- XTLS Vision over WebSocket or other non-raw transports (Xray does not support this either)
- VMess; Shadowsocks 2022 UDP and `2022-blake3-chacha20-poly1305`
- gRPC `HandlerService` (panels that add users through it, such as Marzban, cannot manage users yet)
- `geoip.dat` / `geosite.dat` databases and BitTorrent sniffing
- XUDP session reuse across connections (global ID is read but not used)
- Multiple certificates selected by SNI (the first certificate is used)

## Build

Requires a recent stable Rust toolchain.

```bash
cargo build --release
```

The binary is written to `target/release/oxray`.

## Usage

```bash
oxray uuid                                  # generate a client UUID
oxray x25519                                # generate an X25519 keypair for REALITY
oxray test -c config.json                   # validate a config without binding ports
oxray run -c config.json                    # start the node
oxray api statsquery -s 127.0.0.1:10085     # query live traffic stats
oxray version
```

`oxray -c config.json` is a shorthand for `oxray run`. Log verbosity follows `log.loglevel` in the config and can be overridden with `RUST_LOG`, for example `RUST_LOG=oxray=debug`.

Example configs:

- [config.example.json](config.example.json): VLESS + TLS with a fallback to a local web server and private networks blocked
- [config.reality.example.json](config.reality.example.json): VLESS + REALITY + Vision (fill in `privateKey` from `oxray x25519` first)

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Integration tests start a real node and drive it like a client would:

- `tests/vless_tls_e2e.rs`: TLS, TCP and UDP relay, fallback, blackhole routing
- `tests/phase2_e2e.rs`: WebSocket with early data; Vision over TLS and over REALITY, where the test client switches both directions to raw TCP the way Xray does and advertises the same signature algorithms as Chrome; REALITY forwarding of unauthenticated probes to `dest`
- `tests/phase3_e2e.rs`: Trojan TCP/UDP/fallback, Shadowsocks 2022, sniffing with regexp routing, user add/remove through the API, gRPC `StatsService`
- `tests/phase3_fixes_e2e.rs`: Shadowsocks 2022 multi-user, replay rejection and 60 KB chunks; stats visible while a connection is open; Trojan UDP to several destinations

## Roadmap

1. Core node: VLESS, TCP/TLS, freedom/blackhole, basic routing (done)
2. Anti-censorship: REALITY, XTLS Vision, WebSocket (done); gRPC, XHTTP, REALITY handshake mimicry
3. Operations: Trojan, Shadowsocks 2022, sniffing, live stats, gRPC `StatsService`, user management API (done); VMess, `HandlerService`, GeoIP/GeoSite databases

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
