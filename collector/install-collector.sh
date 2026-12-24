#!/bin/bash
# Install or update the server-audit-kit collector (fleet dashboard and checks) on one server.
#   sudo collector/install-collector.sh
# Safe to re-run: the existing collector.conf (with its tokens) is kept.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run as root (sudo collector/install-collector.sh)" >&2; exit 1; }
command -v python3 >/dev/null || { echo "python3 is required (apt install python3)" >&2; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "Python 3.8+ is required" >&2; exit 1; }
python3 -m py_compile security-collector.py

LIB=/usr/local/lib/server-audit-kit
CONF_DIR=/etc/security-collector
CONF=$CONF_DIR/collector.conf

id security-collector >/dev/null 2>&1 ||
  useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin security-collector
install -d -o root -g root -m 755 "$LIB"
install -o root -g root -m 644 security-collector.py "$LIB/security-collector.py"
install -o root -g root -m 644 security-collector.service /etc/systemd/system/security-collector.service
install -d -o root -g security-collector -m 750 "$CONF_DIR"

if [ -f "$CONF" ]; then
  echo "==> Keeping existing $CONF"
else
  ingest=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')
  dash=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')
  sed -e "s|^INGEST_TOKEN=.*|INGEST_TOKEN=$ingest|" -e "s|^DASHBOARD_TOKEN=.*|DASHBOARD_TOKEN=$dash|" \
    collector.conf.example > "$CONF"
  # Reuse this server's Telegram settings when it runs the audit kit too.
  if [ -r /etc/security-audit/telegram.env ]; then
    # shellcheck disable=SC1091
    . /etc/security-audit/telegram.env
    sed -i -e "s|^TELEGRAM_BOT_TOKEN=.*|TELEGRAM_BOT_TOKEN=${TELEGRAM_BOT_TOKEN:-}|" \
           -e "s|^TELEGRAM_CHAT_ID=.*|TELEGRAM_CHAT_ID=${TELEGRAM_CHAT_ID:-}|" "$CONF"
  fi
  echo "==> Created $CONF with new tokens"
  echo "    Dashboard password: $dash"
  echo "    On each server, add to /etc/security-audit/notify.env:"
  echo "      COLLECTOR_URL=http://<this-server>:8765     (https:// when TLS is set up)"
  echo "      COLLECTOR_TOKEN=$ingest"
fi
chown root:security-collector "$CONF"; chmod 640 "$CONF"

systemctl daemon-reload
systemctl enable --quiet security-collector.service
systemctl restart security-collector.service
sleep 1
if systemctl is-active --quiet security-collector.service; then
  echo "==> Collector running: $(grep '^LISTEN=' "$CONF" | cut -d= -f2) (edit $CONF, then: sudo systemctl restart security-collector)"
else
  journalctl -u security-collector --no-pager -n 20 >&2; exit 1
fi
