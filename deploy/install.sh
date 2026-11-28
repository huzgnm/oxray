#!/usr/bin/env bash
# One-line Linux VPS installer for oxray (Ubuntu/Debian/CentOS/Alpine systemd)
# Usage: curl -fsSL https://raw.githubusercontent.com/huzgnm/oxray/main/deploy/install.sh | sudo bash

set -euo pipefail

REPO="${OXRAY_REPO:-huzgnm/oxray}"
VERSION="${OXRAY_VERSION:-latest}"
BIN_PATH="/usr/local/bin/oxray"
CONF_DIR="/etc/oxray"
ASSET_DIR="/usr/local/share/oxray"
SERVICE_PATH="/etc/systemd/system/oxray.service"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run as root (e.g. sudo bash install.sh)" >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ASSET="oxray-linux-x86_64-musl.tar.gz" ;;
  aarch64|arm64) ASSET="oxray-linux-aarch64.tar.gz" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

if [ "$VERSION" = "latest" ]; then
  URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
else
  URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
fi

TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

echo "[1/5] Downloading oxray (${ASSET})..."
curl -fL "$URL" -o "${TMPDIR}/${ASSET}"
tar -xzf "${TMPDIR}/${ASSET}" -C "$TMPDIR"
install -m 0755 "${TMPDIR}/oxray" "$BIN_PATH"

echo "[2/5] Creating oxray user and directories..."
id -u oxray >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin oxray
install -d -o oxray -g oxray -m 0755 "$CONF_DIR" "$ASSET_DIR" /var/log/oxray

if [ ! -f "${ASSET_DIR}/geoip.dat" ]; then
  echo "[3/5] Downloading geoip.dat and geosite.dat..."
  curl -fsSL "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat" -o "${ASSET_DIR}/geoip.dat" || true
  curl -fsSL "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat" -o "${ASSET_DIR}/geosite.dat" || true
fi

if [ ! -f "${CONF_DIR}/config.json" ]; then
  echo "[4/5] Generating starter VLESS config at ${CONF_DIR}/config.json..."
  UUID="$("$BIN_PATH" uuid)"
  cat > "${CONF_DIR}/config.json" <<EOF
{
  "log": { "loglevel": "info", "access": "/var/log/oxray/access.log" },
  "stats": {},
  "api": { "tag": "api", "listen": "127.0.0.1:10085", "services": ["StatsService", "HandlerService"] },
  "inbounds": [
    {
      "tag": "vless-in",
      "listen": "0.0.0.0",
      "port": 443,
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${UUID}", "email": "default@oxray" }],
        "decryption": "none"
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls"] }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "block", "protocol": "blackhole" }
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      { "protocol": ["bittorrent"], "outboundTag": "block" },
      { "ip": ["geoip:private"], "outboundTag": "block" }
    ]
  }
}
EOF
  chown oxray:oxray "${CONF_DIR}/config.json"
  echo "    Generated starter UUID: ${UUID}"
fi

echo "[5/5] Installing systemd unit (${SERVICE_PATH})..."
cat > "$SERVICE_PATH" <<EOF
[Unit]
Description=oxray VPN/Proxy Server Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=oxray
Group=oxray
Environment=XRAY_LOCATION_ASSET=${ASSET_DIR}
ExecStart=${BIN_PATH} run -c ${CONF_DIR}/config.json
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable oxray
systemctl restart oxray
echo "oxray installed and running! Version: $("$BIN_PATH" version)"
