#!/bin/bash
# Remove server-audit-kit (installed with install.sh).
#   sudo ./uninstall.sh           remove programs, timer, alerts and file watch; keep config, reports and baseline
#   sudo ./uninstall.sh --purge   also delete config (incl. secrets), reports and baseline
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "Run as root" >&2; exit 1; }

for u in security-audit.timer security-login-alert.service security-file-watch.path; do
  systemctl disable --now "$u" 2>/dev/null || true
done
for u in security-audit.service security-audit.timer security-login-alert.service \
         security-file-watch.path security-file-watch.service; do
  rm -f "/etc/systemd/system/$u"
done
rm -rf /etc/systemd/system/security-file-watch.path.d /usr/local/lib/server-audit-kit
rm -f /usr/local/sbin/security-audit /usr/local/sbin/security-login-alert /etc/update-motd.d/99-security-audit
systemctl daemon-reload

if [ "${1:-}" = --purge ]; then
  rm -rf /etc/security-audit /var/lib/security-audit /var/log/security-audit /var/lib/security-login-alert
  echo "Removed everything including config, secrets and reports."
else
  echo "Removed. Kept /etc/security-audit, /var/lib/security-audit, /var/log/security-audit (use --purge to delete)."
fi
