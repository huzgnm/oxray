# oxray

**oxray** is a high-performance, memory-safe **Xray-core compatible VPN/proxy server node** written in Rust.

Designed for low memory overhead, zero GC pauses, and drop-in compatibility with standard Xray `config.json` files and existing clients (Xray, v2rayN, Shadowrocket, Sing-box, Clash, etc.).

## Roadmap

### Phase 1 — Core Server Node (MVP)
- [ ] Xray-compatible `config.json` parser (including JSON comments `//` & `/* */`)
- [ ] CLI compatible with Xray (`oxray run -c config.json`, `oxray test -c config.json`, `oxray uuid`, `oxray version`)
- [ ] **VLESS** inbound protocol (v0, UUID auth, TCP & UDP relay, Fallbacks)
- [ ] **TCP + TLS** transport powered by `tokio` and `rustls` (SNI multi-cert, ALPN, TLS version bounds)
- [ ] **Freedom** & **Blackhole** outbounds
- [ ] End-to-end integration test suite (TCP, UDP, TLS, fallback)

### Phase 2 — Anti-Censorship & Transports
- [ ] **REALITY** security layer
- [ ] **XTLS-Vision** (`xtls-rprx-vision`) flow control
- [ ] **WebSocket**, **gRPC**, and **XHTTP (SplitHTTP)** transports

### Phase 3 — Ecosystem & Production Operations
- [ ] Additional protocols: **Trojan**, **Shadowsocks 2022**, **VMess**
- [ ] Routing engine (GeoIP, GeoSite, domain/IP/port rules, sniffing)
- [ ] Traffic statistics & **gRPC Management API** (compatibility with panels such as 3x-ui, Marzban, XrayR)

## Quick Start

> **Status:** Early development — initial scaffolding in progress.

```bash
# Build release binary
cargo build --release

# Validate config
./target/release/oxray test -c config.json

# Run server node
./target/release/oxray run -c config.json
```

## License

Licensed under the [Mozilla Public License 2.0 (MPL-2.0)](LICENSE), consistent with the upstream Xray-core ecosystem.
