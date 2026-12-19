#!/bin/bash
# Remove server-audit-kit.
#   sudo ./uninstall.sh           remove program, timer and login alerts; keep config, reports and baseline
#   sudo ./uninstall.sh --purge   also delete config (incl. Telegram token), reports and baseline
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }

systemctl disable --now security-audit.timer 2>/dev/null || true
systemctl disable --now security-login-alert.service 2>/dev/null || true
rm -f /etc/systemd/system/security-audit.service /etc/systemd/system/security-audit.timer \
      /etc/systemd/system/security-login-alert.service /usr/local/sbin/security-login-alert \
      /usr/local/sbin/security-audit /etc/update-motd.d/99-security-audit
systemctl daemon-reload

if [ "${1:-}" = --purge ]; then
  rm -rf /etc/security-audit /var/lib/security-audit /var/log/security-audit
  echo "Removed everything including config and reports."
else
  echo "Removed. Kept /etc/security-audit, /var/lib/security-audit, /var/log/security-audit (use --purge to delete)."
fi
