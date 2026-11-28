# oxray

A VPN/proxy server node written in Rust that reads Xray-core `config.json` files and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) connect without changes.

The goal is a single static binary with predictable memory use and no garbage-collector pauses, aimed at running many users per node behind panels such as 3x-ui, Marzban and XrayR.

> Status: active development (`v0.4.0`). Core protocols, anti-censorship transports, `geoip.dat`/`geosite.dat` routing, BitTorrent blocking, and panel gRPC APIs (`StatsService` + `HandlerService`) are implemented and covered by unit and end-to-end tests.

## What works today

| Area | Supported |
| --- | --- |
| Inbounds | **VLESS** (TCP/UDP, UUID auth, XTLS-Vision), **Trojan** (SHA-224 auth, TCP/UDP), **Shadowsocks 2022** (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, anti-replay) |
| Flow Control | `xtls-rprx-vision` and `xtls-rprx-vision-udp443` (padding/unpadding + direct passthrough + UDP/443 QUIC guard) |
| Fallbacks & Proxy Proto | VLESS & Trojan fallbacks matched by SNI/ALPN; incoming `acceptProxyProtocol` (v1 & v2) and outgoing `xver: 1 / 2` |
| Transport | TCP (`tcp` / `raw`), **WebSocket** (`ws`, `?ed=...` early data), **HTTPUpgrade** (`httpupgrade`), **gRPC** (`grpc` `Tun` / `TunMulti` over HTTP/2) |
| Security | **TLS 1.2 / 1.3** via rustls (multi-cert SNI selection with exact & wildcard SANs, file/inline PEM, ALPN), **REALITY** (X25519 + HKDF-SHA256 + AES-GCM/ChaCha20 SessionId auth, ephemeral HMAC-SHA512 Ed25519 cert, seamless `dest` mirroring) |
| Sniffing | TLS SNI, HTTP `Host`, and **BitTorrent** peer/tracker detection (`sniffing.enabled`, `destOverride`, `routeOnly`) |
| Outbounds | `freedom` (`domainStrategy`, `redirect`, `sendThrough`), `blackhole` |
| Routing | `inboundTag`, `domain` (`full:`, `domain:`, `keyword:`, `regexp:`, `geosite:*`, `geosite:*@attr`, `ext:*`), `ip` (IP, CIDR, `geoip:*`, `ext:*`), `protocol` (`http`, `tls`, `bittorrent`), `port`, `network` |
| Stats & Panel API | Lock-free atomic traffic counters, live online connection counts, HTTP/2 **Xray gRPC `StatsService`** (`GetStats`, `QueryStats`, `GetSysStats`, `GetStatsOnline`), **Xray gRPC `HandlerService`** (`AlterInbound` Add/Remove VLESS & Trojan users, `GetInboundUsers`, `GetInboundUsersCount`), and JSON REST `/api/v1/...` |
| Policy & Timeouts | `policy.levels.0.{handshake, connIdle}` (defaults: 4s handshake, 300s TCP idle, 60s UDP idle) |
| Deploy | [Dockerfile](Dockerfile) and hardened systemd unit [deploy/oxray.service](deploy/oxray.service) |

Anything oxray cannot handle yet is rejected by `oxray test` with a clear error instead of being silently ignored.

## Not yet supported

- XHTTP (SplitHTTP) transport
- VMess inbound protocol, Shadowsocks 2022 UDP/multi-user EIH, VLESS Mux/XUDP (`0x03`)
- WireGuard / proxy chaining outbounds
- Built-in DoH/DoT DNS engine and hot TLS cert reload

## Build & Run

```bash
cargo build --release

./target/release/oxray uuid                                  # generate a client UUID
./target/release/oxray x25519                                # generate an X25519 keypair for REALITY
./target/release/oxray test -c config.example.json           # validate a config
./target/release/oxray run -c config.json                    # start the node
./target/release/oxray api statsquery -s 127.0.0.1:10085     # query live traffic stats
```

See [config.example.json](config.example.json) (VLESS + TLS + Fallback) and [config.reality.example.json](config.reality.example.json) (VLESS + REALITY + XTLS-Vision).

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
