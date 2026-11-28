# oxray

A VPN/proxy server node written in Rust that reads Xray-core `config.json` files and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) connect without changes.

The goal is a single static binary with predictable memory use and no garbage-collector pauses, aimed at running many users per node behind panels such as 3x-ui, Marzban and XrayR.

> Status: active development (`v0.6.0`). Full multi-protocol VPN server node: VLESS (+ Vision & Mux/XUDP), VMess AEAD, Trojan, Shadowsocks 2022 (TCP + SIP022 UDP), TLS (multi-cert SNI + `SIGHUP` hot-reload), REALITY, WebSocket, HTTPUpgrade, gRPC, XHTTP, built-in DNS (UDP/DoH/hosts) + `IPIfNonMatch`, `geoip.dat`/`geosite.dat`, BitTorrent blocking, access log file, relay outbounds, and panel gRPC APIs.

## What works today

| Area | Supported |
| --- | --- |
| Inbounds | **VLESS** (TCP/UDP, UUID auth, XTLS-Vision, Mux/XUDP `0x03`), **VMess AEAD** (`alterId: 0`, AES-128-GCM / ChaCha20-Poly1305 / None, SHAKE128 chunk masking, anti-replay), **Trojan** (SHA-224 auth, TCP/UDP), **Shadowsocks 2022** (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm` TCP+SIP022 UDP, `2022-blake3-chacha20-poly1305` TCP) |
| Flow Control | `xtls-rprx-vision` and `xtls-rprx-vision-udp443` |
| Fallbacks & Proxy Proto | VLESS & Trojan fallbacks matched by SNI/ALPN; incoming `acceptProxyProtocol` (v1 & v2) and outgoing `xver: 1 / 2` |
| Transport | TCP (`tcp` / `raw`), **WebSocket** (`ws`, `?ed=...`), **HTTPUpgrade** (`httpupgrade`), **gRPC** (`grpc` `Tun`/`TunMulti`), **XHTTP / SplitHTTP** (`xhttp`/`splithttp`, `stream-one` & `packet-up`) |
| Security | **TLS 1.2 / 1.3** via rustls (multi-cert SNI, **`SIGHUP` zero-downtime cert hot-reload**, file/inline PEM, ALPN), **REALITY** (X25519 + HKDF-SHA256 + AEAD SessionId auth, ephemeral HMAC-SHA512 Ed25519 cert, seamless `dest` mirroring) |
| Sniffing & DNS | TLS SNI, HTTP `Host`, and **BitTorrent** detection; built-in **DNS** (`hosts`, UDP RFC 1035, DoH, TTL cache, `UseIP`/`UseIPv4`/`UseIPv6`) |
| Outbounds | `freedom` (`domainStrategy`, `redirect`, `sendThrough`), `blackhole`, `vless` (TCP+TLS relay chaining), `socks` (SOCKS5 with optional user/pass) |
| Routing | `domainStrategy` (`AsIs`, **`IPIfNonMatch`**, **`IPOnDemand`**), `inboundTag`, `domain` (`full:`, `domain:`, `keyword:`, `regexp:`, `geosite:*`, `geosite:*@attr`, `ext:*`), `ip` (IP, CIDR, `geoip:*`, `ext:*`), `protocol` (`http`, `tls`, `bittorrent`), `port`, `network` |
| Stats, Logs & Panel API | Atomic traffic counters, live online counts, async Xray-format **`log.access`** file, HTTP/2 **Xray gRPC `StatsService`** (`GetStats`, `QueryStats`, `GetSysStats`, `GetStatsOnline`), **Xray gRPC `HandlerService`** (`AlterInbound` Add/Remove VLESS, VMess & Trojan users, `GetInboundUsers`, `GetInboundUsersCount`), and REST `/api/v1/...` |
| Policy & Ports | `policy.levels.0.{handshake, connIdle}`, port ranges (`"10000-10010"`, `"8443,9443"`) |
| Deploy | [Dockerfile](Dockerfile) and hardened systemd unit [deploy/oxray.service](deploy/oxray.service) |

## Build & Usage

```bash
cargo build --release

./target/release/oxray uuid                                  # generate a client UUID
./target/release/oxray x25519                                # generate an X25519 keypair for REALITY
./target/release/oxray ss2022-key -l 32                      # generate a Shadowsocks 2022 PSK
./target/release/oxray test -c config.example.json           # validate a config
./target/release/oxray run -c config.json                    # start the node (send SIGHUP to reload TLS certs)
./target/release/oxray api statsquery -s 127.0.0.1:10085     # query live traffic stats
```

## Development

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
```

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
