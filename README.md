# oxray

A high-performance Xray-core compatible VPN/proxy server node written in pure Rust. `oxray` reads standard Xray `config.json` files (including JSONC comments) and speaks the same wire protocols, so existing clients (Xray, v2rayN, v2rayNG, Shadowrocket, sing-box, Clash Meta) and panels (3x-ui, Marzban, XrayR) connect out of the box.

The goal is a single zero-C-dependency binary with predictable low memory usage and no garbage-collector pauses, built for multi-user VPS nodes and relay clusters.

> Status: **`v0.10.0`** — Complete Xray-compatible server node: 4 inbounds, 9 outbounds (including userspace WireGuard/WARP, REALITY/WS client chaining, and VLESS/Trojan UDP relay), Full-Cone UDP NAT, 5 transports, TLS + REALITY + XTLS-Vision, Split-DNS + DoT/DoH, Observatory `leastPing` failover, Prometheus `/metrics`, live `AddInbound`/`RemoveInbound` + zero-downtime `SIGHUP`/API hot-reload, uniform per-user rate & quota enforcement across all protocols, and Xray gRPC panel APIs.

## Feature Matrix

| Area | Supported |
| --- | --- |
| Inbounds | **VLESS** (TCP/UDP, UUID auth, XTLS-Vision, Mux/XUDP `0x03`), **VMess AEAD** (`alterId: 0`, AES-128-GCM / ChaCha20-Poly1305 / None, SHAKE128 chunk masking, anti-replay), **Trojan** (SHA-224 auth, TCP/UDP), **Shadowsocks 2022** (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm` TCP+UDP & **Multi-User EIH**, `2022-blake3-chacha20-poly1305` TCP) |
| Flow Control | `xtls-rprx-vision` and `xtls-rprx-vision-udp443` |
| Fallbacks & Proxy Proto | VLESS & Trojan fallbacks matched by SNI/ALPN; incoming `acceptProxyProtocol` (v1 & v2) and outgoing `xver: 1 / 2` |
| Transports | TCP (`tcp`/`raw`), **WebSocket** (`ws`, `?ed=...`), **HTTPUpgrade** (`httpupgrade`), **gRPC** (`grpc` `Tun`/`TunMulti`), **XHTTP / SplitHTTP** (`xhttp`/`splithttp`, `stream-one` & `packet-up`) |
| Security | **TLS 1.2 / 1.3** via rustls (multi-cert SNI, `SIGHUP` zero-downtime hot-reload, file/inline PEM, ALPN), **REALITY** server & client (X25519 + HKDF-SHA256 + AEAD SessionId auth, ephemeral HMAC-SHA512 Ed25519 cert, seamless `dest` mirroring) |
| Outbounds | `freedom` (`domainStrategy`, `redirect`, `sendThrough`, **Full-Cone UDP NAT**), `blackhole`, **`wireguard`** (pure-Rust `boringtun` + `smoltcp` userspace TCP & UDP + Cloudflare WARP `reserved` bytes), `vless` (TCP/TLS/**WS**/**REALITY** + **UDP relay**), `trojan` (TCP/TLS/**WS** + **UDP relay**), `shadowsocks` (SS2022 & EIH), `vmess` (AEAD TCP/TLS/**WS**), `socks` (SOCKS5), `http` (HTTP `CONNECT` + Basic Auth + TLS) |
| Routing & Balancers | `domainStrategy` (`AsIs`, `IPIfNonMatch`, `IPOnDemand`), `inboundTag`, `domain` (`full:`, `domain:`, `keyword:`, `regexp:`, `geosite:*`, `geosite:*@attr`, `ext:*`), `ip` (IP, CIDR, `geoip:*`, `ext:*`), `protocol` (`http`, `tls`, `bittorrent`), `port`, `network`, **`routing.balancers`** (`random`, `roundRobin`, **`leastPing`** auto-failover with `fallbackTag`) |
| Observatory | Active health probing (`observatory` & `burstObservatory`) feeding live RTT & up/down state into balancers, `/api/v1/observatory`, and Prometheus |
| Sniffing & DNS | TLS SNI, HTTP `Host`, and **BitTorrent** detection; built-in **Split-DNS** (`hosts`, `servers[].domains`, UDP RFC 1035, **DoT** `tls://`, **DoH** `https://`, TTL cache, `UseIP`/`UseIPv4`/`UseIPv6`) |
| Policy & Limits | `policy.levels.<n>`: `handshake`, `connIdle`, `maxConnections`, `maxIps`, **`uplinkRateLimit`**, **`downlinkRateLimit`** (shared per-user token bucket), **`trafficQuota`** enforced uniformly across VLESS, Vision, Trojan, VMess & SS2022; `sockopt` (`tcpNoDelay`, `tcpKeepAliveInterval`, `tcpKeepAliveIdle`, `reusePort`, Linux `mark`/`interface`); port ranges (`"10000-10010"`, `"8443,9443"`) |
| API, Stats & Monitoring | Xray gRPC **`StatsService`** (`GetStats`, `QueryStats`, `GetSysStats`, `GetStatsOnline`, `GetStatsOnlineIpList`), Xray gRPC **`HandlerService`** (`AlterInbound` Add/Remove VLESS, VMess, Trojan & SS2022 EIH users, `GetInboundUsers`, `GetInboundUsersCount`, **`RemoveInbound`**, **`ListInbounds`**), **Prometheus `/metrics`**, `/healthz`, async `log.access`, REST `/api/v1/...` (live **`POST/DELETE /api/v1/inbounds`**, users, stats, online IPs, quota, observatory, `POST /api/v1/reload`) |
| Hot Reload & Deploy | Zero-downtime `SIGHUP` / `POST /api/v1/reload` (TLS certs, routing rules, outbounds, balancers, DNS), [Dockerfile](Dockerfile), [deploy/oxray.service](deploy/oxray.service), one-line VPS installer [deploy/install.sh](deploy/install.sh), and GitHub Release CI |

## Quick Install (Linux VPS)

```bash
curl -fsSL https://raw.githubusercontent.com/huzgnm/oxray/main/deploy/install.sh | sudo bash
```

## Build & CLI Usage

```bash
cargo build --release

./target/release/oxray uuid                                  # generate a client UUID
./target/release/oxray x25519                                # generate an X25519 keypair for REALITY
./target/release/oxray ss2022-key -l 32                      # generate a Shadowsocks 2022 PSK
./target/release/oxray wg-key                                # generate a WireGuard Curve25519 keypair
./target/release/oxray test -c config.example.json           # validate a config
./target/release/oxray run -c config.json                    # start the node (send SIGHUP for hot-reload)
./target/release/oxray bench -m 32                           # run local throughput benchmark
./target/release/oxray api statsquery -s 127.0.0.1:10085     # query live traffic stats
```

## Development & Interop Testing

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets

# Optional: cross-interop verification against an installed official `xray` binary
bash scripts/interop_xray.sh
```

## License

[MPL-2.0](LICENSE), the same license as Xray-core.
