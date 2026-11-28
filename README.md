# oxray

A VPN/proxy server node written in Rust that reads Xray-core `config.json` files and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) connect without changes.

The goal is a single static binary with predictable memory use and no garbage-collector pauses, aimed at running many users per node behind panels such as 3x-ui, Marzban and XrayR.

> Status: early development. Tested locally against the official Xray-core 26.11.9 client (chrome fingerprint): REALITY + Vision, TLS + Vision, WebSocket, gRPC (including multi mode), HTTPUpgrade (including early data), XHTTP (`auto`, `packet-up`, `stream-up`, `stream-one`), VMess AEAD (every `security` value, TCP and UDP), Trojan, Shadowsocks 2022 TCP and UDP single- and multi-user, `chacha20-poly1305` TCP, UDP over XUDP, TCP over Mux, fallbacks, chaining through VLESS + TLS, SOCKS5 or HTTP upstreams and through Trojan, Shadowsocks 2022 (single- and multi-user) and VMess outbounds to real Xray servers, and the WireGuard outbound against Xray's WireGuard inbound (TCP, UDP over XUDP, transfers across the 2-minute rekey), including 32 MB transfers and parallel connections. Users can be added and removed through the official `xray api` tool, and per-user stats are live over gRPC. It has not been load-tested on real networks, tried with sing-box or other clients, or audited, so do not rely on it for production traffic yet.

## What works today

| Area | Supported |
| --- | --- |
| Inbound | VLESS (no encryption), VMess AEAD (`alterId: 0`; AES-128-GCM, ChaCha20-Poly1305, none/zero; chunk masking and global padding; AuthID replay check), Trojan, Shadowsocks 2022 (`2022-blake3-aes-128-gcm` and `-aes-256-gcm` TCP and UDP; `2022-blake3-chacha20-poly1305` TCP, single user) |
| Users | VLESS and VMess UUIDs, Trojan passwords, Shadowsocks 2022 per-user keys (identity headers, as 3x-ui and Marzban configure them) |
| Flow | `xtls-rprx-vision` with raw TCP copy after the inner TLS 1.3 handshake |
| Mux | Mux.Cool with XUDP (how Xray clients send UDP by default and always under Vision), full-cone UDP, TCP sessions when `mux` is enabled in the client |
| UDP | VLESS UDP, XUDP (also under VMess), VMess UDP, Trojan UDP, Shadowsocks 2022 UDP (replay window, multi-user), all with a destination per packet; routing is checked for every packet |
| Fallbacks | VLESS and Trojan, matched by SNI and ALPN; PROXY protocol v1/v2 to the fallback (`xver`) |
| Transport | TCP (`tcp` / `raw`), WebSocket (`ws`, `?ed=` early data), HTTPUpgrade (`httpupgrade`), gRPC (`grpc`, `Tun` and `TunMulti` over HTTP/2), XHTTP (`xhttp` / `splithttp`: `stream-one`, `stream-up`, `packet-up`); `acceptProxyProtocol` v1/v2 |
| Security | TLS 1.2 / 1.3 via rustls, several certificates picked by SNI (exact and wildcard), PEM file or inline, ALPN; reloaded on `SIGHUP` without restarting; REALITY (`serverNames`, `shortIds`, `maxTimeDiff`, client version bounds, unauthenticated traffic forwarded to `dest`) |
| Sniffing | TLS SNI, HTTP `Host`, BitTorrent (`destOverride`, `routeOnly`); not applied to Vision connections |
| DNS | Built-in resolver: `hosts`, UDP, DoH, TTL cache; used by `domainStrategy` `IPIfNonMatch` / `IPOnDemand` and by `freedom` `UseIP*` |
| Outbounds | `freedom` (domainStrategy, redirect, `sendThrough`), `blackhole`, `wireguard` (userspace WireGuard, WARP `reserved` bytes, TCP and UDP), `vless`, `trojan`, `shadowsocks` (2022, single- and multi-user) and `vmess` over TCP/TLS, `socks` (SOCKS5 with user/pass) and `http` (CONNECT with basic auth) for chaining; these proxy outbounds carry TCP only |
| Routing | balancers via `balancerTag` (`random`, `roundRobin`, `leastPing` with `observatory` probes and failover; `leastLoad` currently behaves like `leastPing`); `domainStrategy` (`AsIs`, `IPIfNonMatch`, `IPOnDemand`), `inboundTag`, `domain` (plain, `full:`, `domain:`, `keyword:`, `regexp:`, `geosite:*`, `geosite:*@attr`, `ext:`), `ip` (IP, CIDR, `geoip:*`, `ext:`), `protocol` (`http`, `tls`, `bittorrent`), `port`, `network`. Rules are compiled to hash sets and sorted ranges: a decision takes well under a microsecond even with `geosite:cn` and `geoip:cn` |
| Logs, stats and API | `log.access` in Xray's format; Xray counter names (`user>>>email>>>traffic>>>uplink`, ...), counted live as bytes flow, online counts; gRPC `StatsService` (`GetStats`, `QueryStats`, `GetSysStats`, `GetStatsOnline`) and `HandlerService` (`AlterInbound` add/remove for VLESS, Trojan, Shadowsocks 2022, `GetInboundUsers`, `GetInboundUsersCount`); REST `/api/v1/...` |
| Operations | Prometheus `/metrics` and `/healthz` on the API port; reload with `SIGHUP` or `POST /api/v1/reload`: routing, outbounds, DNS, TLS certificates and inbound users apply live, while added, removed or reshaped inbounds are reported under `restart_required` |
| Limits | `policy.levels.<n>.maxConnections` and `maxIps` per user (an oxray extension; Xray-core has no such fields), online IP lists over gRPC |
| Timeouts and ports | `policy.levels.0.handshake` / `connIdle` (defaults 4s handshake, 300s TCP idle, 60s UDP idle); `sockopt` (`tcpNoDelay`, keep-alive, `reusePort`); port ranges (`"10000-10010"`, `"8443,9443"`) |
| Config | JSON with `//`, `/* */` and `#` comments |
| Deploy | [Dockerfile](Dockerfile), systemd unit [deploy/oxray.service](deploy/oxray.service) |

Anything oxray cannot handle yet is rejected by `oxray test` with a clear error instead of being silently ignored.

## Not yet supported

- REALITY handshake mimicry: the TLS 1.3 handshake comes from rustls rather than copying the `dest` server's, so a passive observer comparing the two could tell them apart
- XTLS Vision over WebSocket, gRPC or other non-raw transports (Xray does not support this either)
- VMess `AuthenticatedLength` option and legacy (non-AEAD, `alterId` > 0) VMess; Shadowsocks 2022 UDP and multi-user for `2022-blake3-chacha20-poly1305`
- XUDP session reuse across connections (global ID is read but not used)
- DNS over TLS and DNS routing rules; `IPIfNonMatch` is applied to TCP connections, not per UDP packet; UDP through proxy outbounds (`vless`, `trojan`, `shadowsocks`, `vmess`, `socks`, `http`); inbound changes other than users need a restart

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
oxray ss2022-key -l 32                      # generate a Shadowsocks 2022 key (16 or 32 bytes)
oxray test -c config.json                   # validate a config without binding ports
oxray run -c config.json                    # start the node (SIGHUP reloads TLS certificates)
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
- `tests/phase4_e2e.rs`: gRPC and HTTPUpgrade transports, PROXY protocol v2, multi-certificate SNI, BitTorrent blocking, geodata routing, `HandlerService` for VLESS and Shadowsocks 2022
- `tests/phase8_e2e.rs`: Trojan, Shadowsocks 2022 and VMess outbounds, observatory `leastPing` failover, Prometheus metrics, reload including user sync and restart reporting
- `tests/phase7_e2e.rs`: WireGuard outbound against a mock WARP peer (TCP, UDP, XUDP), Shadowsocks 2022 multi-user cross-checked with an independent client encoder, connection and IP limits, balancers, HTTP outbound
- `tests/phase6_e2e.rs`: VMess AEAD including the options real clients send, AuthID replay, access log, DNS `IPIfNonMatch`, TLS hot reload
- `tests/phase5_e2e.rs` and `tests/phase5_fixes_e2e.rs`: XHTTP (including POST-before-GET and stream-up), Mux, chaining through VLESS + TLS and SOCKS5, Shadowsocks 2022 chacha20 and UDP with replay rejection

## Roadmap

1. Core node: VLESS, TCP/TLS, freedom/blackhole, basic routing (done)
2. Anti-censorship: REALITY, XTLS Vision, WebSocket, gRPC, HTTPUpgrade, XHTTP (done); REALITY handshake mimicry
3. Operations: proxy outbounds, observatory, metrics, live reload, WireGuard/WARP outbound, balancers, per-user limits, VMess, Trojan, Shadowsocks 2022, built-in DNS, access log, TLS hot reload, sniffing, live stats, gRPC `StatsService` and `HandlerService`, GeoIP/GeoSite (done)

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
