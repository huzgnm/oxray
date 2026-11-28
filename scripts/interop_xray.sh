#!/usr/bin/env bash
# Real Xray-core <-> oxray cross-interop verification harness.
# Requires `xray` (official XTLS/Xray-core binary) on PATH and `cargo` / built `oxray` binary.
# Tests an official Xray client connecting through an oxray server node over:
#   1. VLESS TCP
#   2. Trojan TCP
#   3. Shadowsocks 2022 (2022-blake3-aes-128-gcm)
#   4. VMess AEAD (alterId: 0)

set -euo pipefail

XRAY_BIN="${XRAY_BIN:-xray}"
OXRAY_BIN="${OXRAY_BIN:-./target/release/oxray}"

if ! command -v "$XRAY_BIN" >/dev/null 2>&1; then
  echo "error: official 'xray' binary not found on PATH (set XRAY_BIN=/path/to/xray)" >&2
  exit 1
fi

if [ ! -x "$OXRAY_BIN" ]; then
  echo "Building oxray release binary..."
  cargo build --release
fi

TMPDIR="$(mktemp -d)"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do
    kill "$p" 2>/dev/null || true
  done
  rm -rf "$TMPDIR"
}
trap cleanup EXIT

UUID="$("$OXRAY_BIN" uuid)"
SS_PSK="$("$OXRAY_BIN" ss2022-key -l 16)"

# Start local HTTP echo target on 127.0.0.1:18999
python3 -c '
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OXRAY_XRAY_INTEROP_OK")
    def log_message(self, *args): pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(("127.0.0.1", 18999), H).serve_forever()
' &
PIDS+=($!)

cat > "${TMPDIR}/oxray_server.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    { "tag": "vless",  "listen": "127.0.0.1", "port": 18401, "protocol": "vless",
      "settings": { "clients": [{ "id": "${UUID}" }], "decryption": "none" } },
    { "tag": "trojan", "listen": "127.0.0.1", "port": 18402, "protocol": "trojan",
      "settings": { "clients": [{ "password": "interop-trojan-pass" }] } },
    { "tag": "ss2022", "listen": "127.0.0.1", "port": 18403, "protocol": "shadowsocks",
      "settings": { "method": "2022-blake3-aes-128-gcm", "password": "${SS_PSK}" } },
    { "tag": "vmess",  "listen": "127.0.0.1", "port": 18404, "protocol": "vmess",
      "settings": { "clients": [{ "id": "${UUID}", "alterId": 0 }] } }
  ],
  "outbounds": [{ "tag": "direct", "protocol": "freedom" }]
}
EOF

"$OXRAY_BIN" run -c "${TMPDIR}/oxray_server.json" &
PIDS+=($!)
sleep 0.5

cat > "${TMPDIR}/xray_client.json" <<EOF
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    { "tag": "socks-vless",  "listen": "127.0.0.1", "port": 19401, "protocol": "socks" },
    { "tag": "socks-trojan", "listen": "127.0.0.1", "port": 19402, "protocol": "socks" },
    { "tag": "socks-ss2022", "listen": "127.0.0.1", "port": 19403, "protocol": "socks" },
    { "tag": "socks-vmess",  "listen": "127.0.0.1", "port": 19404, "protocol": "socks" }
  ],
  "outbounds": [
    { "tag": "out-vless",  "protocol": "vless",
      "settings": { "vnext": [{ "address": "127.0.0.1", "port": 18401, "users": [{ "id": "${UUID}", "encryption": "none" }] }] } },
    { "tag": "out-trojan", "protocol": "trojan",
      "settings": { "servers": [{ "address": "127.0.0.1", "port": 18402, "password": "interop-trojan-pass" }] } },
    { "tag": "out-ss2022", "protocol": "shadowsocks",
      "settings": { "servers": [{ "address": "127.0.0.1", "port": 18403, "method": "2022-blake3-aes-128-gcm", "password": "${SS_PSK}" }] } },
    { "tag": "out-vmess",  "protocol": "vmess",
      "settings": { "vnext": [{ "address": "127.0.0.1", "port": 18404, "users": [{ "id": "${UUID}", "security": "aes-128-gcm" }] }] } }
  ],
  "routing": {
    "rules": [
      { "type": "field", "inboundTag": ["socks-vless"],  "outboundTag": "out-vless" },
      { "type": "field", "inboundTag": ["socks-trojan"], "outboundTag": "out-trojan" },
      { "type": "field", "inboundTag": ["socks-ss2022"], "outboundTag": "out-ss2022" },
      { "type": "field", "inboundTag": ["socks-vmess"],  "outboundTag": "out-vmess" }
    ]
  }
}
EOF

"$XRAY_BIN" run -c "${TMPDIR}/xray_client.json" &
PIDS+=($!)
sleep 0.5

for pair in "VLESS:19401" "Trojan:19402" "SS2022:19403" "VMess-AEAD:19404"; do
  name="${pair%%:*}"
  port="${pair##*:}"
  body="$(curl -fsS --socks5-hostname "127.0.0.1:${port}" http://127.0.0.1:18999/)"
  if [ "$body" != "OXRAY_XRAY_INTEROP_OK" ]; then
    echo "FAIL [$name]: unexpected body '$body'" >&2
    exit 1
  fi
  echo "PASS [$name]: official xray-core client -> oxray server verified!"
done
