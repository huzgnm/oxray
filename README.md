# oxray

A VPN/proxy server node written in Rust that reads Xray-core `config.json` files and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) connect without changes.

The goal is a single static binary with predictable memory use and no garbage-collector pauses, aimed at running many users per node behind panels such as 3x-ui, Marzban and XrayR.

> Status: active development (`v0.3.0`). Phases 1–3 core features are implemented and covered by unit and end-to-end tests. Not yet load-tested or formally audited for high-risk production deployments.

## What works today

| Area | Supported |
| --- | --- |
| Inbounds | **VLESS** (TCP/UDP, UUID auth, XTLS-Vision), **Trojan** (SHA-224 auth, TCP/UDP), **Shadowsocks 2022** (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, anti-replay) |
| Flow Control | `xtls-rprx-vision` and `xtls-rprx-vision-udp443` (padding/unpadding + direct passthrough + UDP/443 QUIC guard) |
| Fallbacks | VLESS & Trojan fallbacks matched by SNI/ALPN, PROXY protocol v1 (`xver: 1`) |
| Transport | TCP (`tcp` / `raw`), **WebSocket** (`ws` / `websocket`, path/Host check, `?ed=...` early data via `Sec-WebSocket-Protocol`) |
| Security | **TLS 1.2 / 1.3** via rustls (file or inline PEM certs, ALPN), **REALITY** (X25519 + HKDF-SHA256 + AES-GCM/ChaCha20 SessionId auth, ephemeral HMAC-SHA512 Ed25519 cert, seamless `dest` mirroring) |
| Sniffing | TLS SNI and HTTP `Host` peeking (`sniffing.enabled`, `destOverride`, `routeOnly`) |
| Outbounds | `freedom` (`domainStrategy`, `redirect`), `blackhole` |
| Routing | `inboundTag`, `domain` (plain, `full:`, `domain:`, `keyword:`, `regexp:`, `geosite:private`), `ip` (IP, CIDR, `geoip:private`), `protocol` (`http`, `tls`), `port`, `network` |
| Stats & API | Lock-free atomic user/inbound/outbound traffic counters, live add/remove users without restart, HTTP/2 **Xray gRPC `StatsService`** (`GetStats`, `QueryStats`, `GetSysStats`) and JSON REST `/api/v1/...` |
| Timeouts | 4s handshake, 300s idle for TCP, 60s idle for UDP (Xray defaults) |
| Config | JSON with `//`, `/* */` and `#` comments |

Anything oxray cannot handle yet (for example external `geoip:cn` / `geosite:cn` `.dat` databases, VMess, gRPC/XHTTP transports) is rejected by `oxray test` with a clear error instead of being silently ignored.

## Not yet supported

- gRPC, HTTPUpgrade and XHTTP (SplitHTTP) transports
- VMess inbound protocol
- External `geoip.dat` / `geosite.dat` protobuf databases
- VLESS Mux (`0x03`) and gRPC `HandlerService` (currently live user CRUD is exposed via `/api/v1/inbounds/{tag}/users`)
- Multiple TLS certificates selected by SNI (the primary encipherment certificate is used)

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

See [config.example.json](config.example.json) (VLESS + TLS + Fallback) and [config.reality.example.json](config.reality.example.json) (VLESS + REALITY + XTLS-Vision).

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

Integration test suites:
- `tests/vless_tls_e2e.rs`: VLESS + TLS TCP/UDP relay, fallback, blackhole routing
- `tests/phase2_e2e.rs`: REALITY (full RFC 8446 TLS 1.3 client + camouflage mirroring), XTLS-Vision, WebSocket with `?ed=2048`
- `tests/phase3_e2e.rs`: Trojan TCP/UDP/fallback, Shadowsocks 2022 + anti-replay, HTTP sniffing + regex routing, live dynamic user CRUD, atomic stats & HTTP/2 gRPC `StatsService`

## Roadmap

1. **Core node**: VLESS, TCP/TLS, freedom/blackhole, timeouts, basic routing (done)
2. **Anti-censorship & transports**: REALITY, XTLS-Vision, WebSocket (done); gRPC & XHTTP (planned)
3. **Operations & ecosystem**: Trojan, Shadowsocks 2022, TLS/HTTP sniffing, regex routing, atomic traffic stats, live user management, gRPC `StatsService` (done); VMess, `geoip.dat`/`geosite.dat`, full `HandlerService` gRPC (planned)

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
