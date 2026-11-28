# oxray

A VPN/proxy server node written in Rust that reads Xray-core `config.json` files and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) connect without changes.

The goal is a single static binary with predictable memory use and no garbage-collector pauses, aimed at running many users per node behind panels such as 3x-ui, Marzban and XrayR.

> Status: early development. Tested locally against the official Xray-core 26.11.9 client (chrome fingerprint): REALITY + Vision, TLS + Vision, WebSocket + TLS, UDP over XUDP, TCP over Mux and fallbacks all work, including 32 MB transfers and parallel connections. It has not been load-tested on real networks, tried with sing-box or other clients, or audited, so do not rely on it for production traffic yet.

## What works today

| Area | Supported |
| --- | --- |
| Inbound | VLESS (no encryption), UUID auth, TCP and UDP relay |
| Flow | `xtls-rprx-vision` with raw TCP copy after the inner TLS 1.3 handshake |
| Mux | Mux.Cool with XUDP (how Xray clients send UDP by default and always under Vision), full-cone UDP, TCP sessions when `mux` is enabled in the client |
| Fallbacks | Match by SNI and ALPN, PROXY protocol v1 (`xver: 1`) |
| Transport | TCP (`tcp` / `raw`), WebSocket (`ws`, path/Host check, `?ed=` early data) |
| Security | TLS 1.2 / 1.3 via rustls, PEM file or inline certs, ALPN; REALITY (`serverNames`, `shortIds`, `maxTimeDiff`, client version bounds, unauthenticated traffic forwarded to `dest`) |
| Outbounds | `freedom` (domainStrategy, redirect), `blackhole` |
| Routing | `inboundTag`, `domain` (plain, `full:`, `domain:`, `keyword:`), `ip` (IP, CIDR, `geoip:private`), `port`, `network` |
| Timeouts | 4s handshake, 300s idle for TCP, 60s idle for UDP (Xray defaults) |
| Config | JSON with `//`, `/* */` and `#` comments |

Anything oxray cannot handle yet (for example `geosite:`, `regexp:`, `geoip:cn`, other protocols or transports) is rejected by `oxray test` with a clear error instead of being silently ignored.

## Not yet supported

- gRPC, HTTPUpgrade and XHTTP transports
- REALITY handshake mimicry: the TLS 1.3 handshake comes from rustls rather than copying the `dest` server's, so a passive observer comparing the two could tell them apart
- XTLS Vision over WebSocket or other non-raw transports (Xray does not support this either)
- VMess, Trojan, Shadowsocks
- GeoIP/GeoSite databases, sniffing
- XUDP session reuse across connections (global ID is read but not used)
- Traffic statistics and the gRPC API used by panels
- Multiple certificates selected by SNI (the first certificate is used)

## Build

Requires a recent stable Rust toolchain.

```bash
cargo build --release
```

The binary is written to `target/release/oxray`.

## Usage

```bash
oxray uuid                         # generate a client UUID
oxray x25519                       # generate a REALITY key pair
oxray test -c config.json          # validate a config without binding ports
oxray run -c config.json           # start the node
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

## Roadmap

1. Core node: VLESS, TCP/TLS, freedom/blackhole, basic routing (done)
2. Anti-censorship: REALITY, XTLS Vision, WebSocket (done); gRPC, XHTTP, REALITY handshake mimicry
3. Operations: VMess, Trojan, Shadowsocks 2022, GeoIP/GeoSite routing, traffic stats and the Xray gRPC API for panel integration

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
