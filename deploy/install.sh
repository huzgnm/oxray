#!/usr/bin/env bash
# Linux VPS installer for oxray (systemd distributions: Debian, Ubuntu, RHEL family).
#
#   curl -fsSL https://raw.githubusercontent.com/huzgnm/oxray/main/deploy/install.sh | sudo bash
#
# Environment overrides:
#   OXRAY_VERSION  release tag to install (default: latest)
#   OXRAY_REPO     GitHub repository (default: huzgnm/oxray)
#   OXRAY_SNI      REALITY target site for the starter config (default: www.microsoft.com)
#   OXRAY_PORT     listen port for the starter config (default: 443)

set -euo pipefail

REPO="${OXRAY_REPO:-huzgnm/oxray}"
VERSION="${OXRAY_VERSION:-latest}"
SNI="${OXRAY_SNI:-www.microsoft.com}"
PORT="${OXRAY_PORT:-443}"
BIN_PATH="/usr/local/bin/oxray"
CONF_DIR="/etc/oxray"
CONF_PATH="${CONF_DIR}/config.json"
ASSET_DIR="/usr/local/share/oxray"
LOG_DIR="/var/log/oxray"
SERVICE_PATH="/etc/systemd/system/oxray.service"
GEO_BASE="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download"

die() { echo "error: $*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "please run as root (e.g. sudo bash install.sh)"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"
for tool in curl tar sha256sum install; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

case "$(uname -m)" in
  x86_64|amd64) ASSET="oxray-linux-x86_64-musl.tar.gz" ;;
  aarch64|arm64) ASSET="oxray-linux-aarch64.tar.gz" ;;
  *) die "unsupported architecture: $(uname -m)" ;;
esac

if [ "$VERSION" = "latest" ]; then
  BASE_URL="https://github.com/${REPO}/releases/latest/download"
else
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

echo "[1/5] Downloading ${ASSET} and verifying its checksum..."
curl -fsSL "${BASE_URL}/${ASSET}" -o "${WORK}/${ASSET}"
curl -fsSL "${BASE_URL}/SHA256SUMS.txt" -o "${WORK}/SHA256SUMS.txt"
grep -E "[[:space:]]\*?${ASSET}\$" "${WORK}/SHA256SUMS.txt" > "${WORK}/expected" \
  || die "${ASSET} is not listed in SHA256SUMS.txt"
(cd "$WORK" && sha256sum -c expected >/dev/null) || die "checksum mismatch for ${ASSET}"
tar -xzf "${WORK}/${ASSET}" -C "$WORK" oxray
install -m 0755 "${WORK}/oxray" "$BIN_PATH"

echo "[2/5] Creating the oxray user and directories..."
id -u oxray >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin oxray
install -d -o root -g oxray -m 0750 "$CONF_DIR"
install -d -o root -g root -m 0755 "$ASSET_DIR"
install -d -o oxray -g oxray -m 0750 "$LOG_DIR"

echo "[3/5] Fetching geoip.dat and geosite.dat..."
for f in geoip.dat geosite.dat; do
  if [ -f "${ASSET_DIR}/${f}" ]; then
    continue
  fi
  if curl -fsSL "${GEO_BASE}/${f}" -o "${WORK}/${f}" \
    && curl -fsSL "${GEO_BASE}/${f}.sha256sum" -o "${WORK}/${f}.sha256sum" \
    && (cd "$WORK" && sha256sum -c "${f}.sha256sum" >/dev/null); then
    install -m 0644 "${WORK}/${f}" "${ASSET_DIR}/${f}"
  else
    echo "    warning: could not fetch or verify ${f}; geoip:/geosite: rules will be unavailable" >&2
  fi
done

if [ ! -f "$CONF_PATH" ]; then
  echo "[4/5] Writing a VLESS + REALITY + Vision starter config to ${CONF_PATH}..."
  UUID="$("$BIN_PATH" uuid)"
  KEYS="$("$BIN_PATH" x25519)"
  PRIVATE_KEY="$(printf '%s\n' "$KEYS" | sed -n 's/^Private key: //p')"
  PUBLIC_KEY="$(printf '%s\n' "$KEYS" | sed -n 's/^Public key: //p')"
  SHORT_ID="$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"
  [ -n "$PRIVATE_KEY" ] && [ -n "$PUBLIC_KEY" ] || die "could not generate a REALITY keypair"

  umask 077
  cat > "$CONF_PATH" <<EOF
{
  "log": { "loglevel": "warning", "access": "${LOG_DIR}/access.log" },
  "stats": {},
  "api": { "tag": "api", "listen": "127.0.0.1:10085", "services": ["StatsService", "HandlerService"] },
  "policy": {
    "levels": { "0": { "statsUserUplink": true, "statsUserDownlink": true } }
  },
  "inbounds": [
    {
      "tag": "vless-reality",
      "listen": "0.0.0.0",
      "port": ${PORT},
      "protocol": "vless",
      "settings": {
        "clients": [{ "id": "${UUID}", "email": "default@oxray", "flow": "xtls-rprx-vision" }],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "tcp",
        "security": "reality",
        "realitySettings": {
          "target": "${SNI}:443",
          "serverNames": ["${SNI}"],
          "privateKey": "${PRIVATE_KEY}",
          "shortIds": ["${SHORT_ID}"]
        }
      },
      "sniffing": { "enabled": true, "destOverride": ["http", "tls", "quic"] }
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
  umask 022
  chown root:oxray "$CONF_PATH"
  chmod 0640 "$CONF_PATH"
  "$BIN_PATH" test -c "$CONF_PATH" >/dev/null || die "generated config failed validation"

  SERVER_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -n1 || true)"
  SHARE_LINK="vless://${UUID}@${SERVER_IP:-<server-ip>}:${PORT}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=${SNI}&fp=chrome&pbk=${PUBLIC_KEY}&sid=${SHORT_ID}&type=tcp#oxray"
  printf '%s\n' "$SHARE_LINK" > "${CONF_DIR}/client-link.txt"
  chmod 0600 "${CONF_DIR}/client-link.txt"
else
  echo "[4/5] Keeping the existing ${CONF_PATH}"
fi

echo "[5/5] Installing the systemd unit..."
cat > "$SERVICE_PATH" <<EOF
[Unit]
Description=oxray proxy server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=oxray
Group=oxray
Environment=XRAY_LOCATION_ASSET=${ASSET_DIR}
ExecStart=${BIN_PATH} run -c ${CONF_PATH}
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3s
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=${LOG_DIR}

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable oxray >/dev/null
systemctl restart oxray
echo "oxray $("$BIN_PATH" version) is running."
if [ -f "${CONF_DIR}/client-link.txt" ]; then
  echo "Client link (also saved to ${CONF_DIR}/client-link.txt):"
  cat "${CONF_DIR}/client-link.txt"
fi
