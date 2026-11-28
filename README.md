# oxray

A VPN/proxy server node written in Rust that reads Xray-core `config.json` files and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) connect without changes.

The goal is a single static binary with predictable memory use and no garbage-collector pauses, aimed at running many users per node behind panels such as 3x-ui, Marzban and XrayR.

> Status: early development. The server side of VLESS over TCP/TLS works and is covered by tests. It has not been load-tested or audited yet, so do not rely on it for production traffic.

## What works today

| Area | Supported |
| --- | --- |
| Inbound | VLESS (no encryption), UUID auth, TCP and UDP relay |
| Fallbacks | Match by SNI and ALPN, PROXY protocol v1 (`xver: 1`) |
| Transport | TCP (`tcp` / `raw`) |
| Security | TLS 1.2 / 1.3 via rustls, PEM file or inline certs, ALPN |
| Outbounds | `freedom` (domainStrategy, redirect), `blackhole` |
| Routing | `inboundTag`, `domain` (plain, `full:`, `domain:`, `keyword:`), `ip` (IP, CIDR, `geoip:private`), `port`, `network` |
| Timeouts | 4s handshake, 300s idle for TCP, 60s idle for UDP (Xray defaults) |
| Config | JSON with `//`, `/* */` and `#` comments |

Anything oxray cannot handle yet (for example `geosite:`, `regexp:`, `geoip:cn`, other protocols or transports) is rejected by `oxray test` with a clear error instead of being silently ignored.

## Not yet supported

- REALITY and XTLS Vision (`flow: xtls-rprx-vision` is accepted but falls back to a plain stream)
- WebSocket, gRPC, HTTPUpgrade and XHTTP transports
- VMess, Trojan, Shadowsocks
- Mux, GeoIP/GeoSite databases, sniffing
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
oxray test -c config.json          # validate a config without binding ports
oxray run -c config.json           # start the node
oxray version
```

`oxray -c config.json` is a shorthand for `oxray run`. Log verbosity follows `log.loglevel` in the config and can be overridden with `RUST_LOG`, for example `RUST_LOG=oxray=debug`.

See [config.example.json](config.example.json) for a VLESS + TLS node with a fallback to a local web server and private networks blocked.

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

The integration test in `tests/vless_tls_e2e.rs` starts a real node with a self-signed certificate and checks TCP relay, UDP relay, fallback and blackhole routing end to end.

## Roadmap

1. Core node: VLESS, TCP/TLS, freedom/blackhole, basic routing (done)
2. Anti-censorship: REALITY, XTLS Vision, WebSocket, gRPC, XHTTP
3. Operations: VMess, Trojan, Shadowsocks 2022, GeoIP/GeoSite routing, traffic stats and the Xray gRPC API for panel integration

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
