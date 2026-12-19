#!/bin/bash
# Install or update server-audit-kit on an Ubuntu/Debian server.
#   sudo ./install.sh              install/update, ask for Telegram details if missing, run a baseline
#   sudo ./install.sh --dry-run    show what would happen, change nothing
#   sudo ./install.sh --no-baseline   skip the immediate first run
# Safe to re-run: per-server config and the Telegram secret are never overwritten.
set -euo pipefail
cd "$(dirname "$0")"

DRY=0; BASELINE=1
for a in "$@"; do case "$a" in
  --dry-run) DRY=1;; --no-baseline) BASELINE=0;;
  -h|--help) sed -n '2,6p' "$0"; exit 0;;
  *) echo "unknown option: $a" >&2; exit 2;; esac; done

run() { if [ $DRY = 1 ]; then echo "  would run: $*"; else "$@"; fi; }
say() { echo "==> $*"; }

[ "$(id -u)" = 0 ] || { echo "Run as root (sudo ./install.sh)" >&2; exit 1; }
[ -f /etc/debian_version ] || { echo "Only Ubuntu/Debian is supported" >&2; exit 1; }
for c in systemctl journalctl sshd ssh-keygen ss curl apt flock findmnt; do
  command -v "$c" >/dev/null || { echo "Missing required command: $c" >&2; exit 1; }
done
bash -n src/security-audit
bash -n src/security-login-alert

[ $DRY = 1 ] && say "DRY RUN: nothing will be changed"

say "Installing files"
run install -o root -g root -m 700 src/security-audit /usr/local/sbin/security-audit
run install -o root -g root -m 700 src/security-login-alert /usr/local/sbin/security-login-alert
run install -o root -g root -m 644 src/security-audit.service src/security-audit.timer \
  src/security-login-alert.service /etc/systemd/system/
run install -o root -g root -m 755 src/99-security-audit /etc/update-motd.d/99-security-audit
run install -d -o root -g root -m 700 /etc/security-audit

if [ -f /etc/security-audit/audit.conf ]; then
  say "Keeping existing /etc/security-audit/audit.conf"
else
  run install -o root -g root -m 600 src/audit.conf.example /etc/security-audit/audit.conf
  say "Created /etc/security-audit/audit.conf (edit it for per-server settings)"
fi

TG=/etc/security-audit/telegram.env
if [ -f "$TG" ]; then
  say "Keeping existing Telegram config"
  run chmod 600 "$TG"; run chown root:root "$TG"
elif [ $DRY = 0 ] && [ -t 0 ]; then
  echo "Telegram config not found. Enter it now, or press Enter to skip (reports are still written locally)."
  read -r -s -p "  Bot token (hidden): " TOKEN; echo
  if [ -n "$TOKEN" ]; then
    read -r -p "  Chat ID: " CHAT
    [[ "$TOKEN" =~ ^[0-9]+:[A-Za-z0-9_-]{30,}$ ]] || { echo "That doesn't look like a bot token" >&2; exit 1; }
    [[ "$CHAT" =~ ^-?[0-9]+$ ]] || { echo "Chat ID must be a number" >&2; exit 1; }
    ( umask 077; printf 'TELEGRAM_BOT_TOKEN=%s\nTELEGRAM_CHAT_ID=%s\n' "$TOKEN" "$CHAT" > "$TG" )
    unset TOKEN
    say "Saved $TG (root only)"
  else
    say "Skipped Telegram. Add $TG later, then re-run this installer."
  fi
else
  say "No Telegram config at $TG (add it later, then re-run the installer)"
fi

say "Enabling daily timer"
run systemctl daemon-reload
run systemctl enable --now security-audit.timer

# SSH login alerts follow LOGIN_ALERTS in audit.conf (default: off).
LOGIN_ALERTS=$( [ -r /etc/security-audit/audit.conf ] && . /etc/security-audit/audit.conf >/dev/null 2>&1; echo "${LOGIN_ALERTS:-no}" )
if [ "$LOGIN_ALERTS" = yes ]; then
  if [ -f "$TG" ] || [ $DRY = 1 ]; then
    say "Enabling SSH login alerts"
    run systemctl enable security-login-alert.service
    run systemctl restart security-login-alert.service   # restart picks up an updated script
  else
    say "LOGIN_ALERTS=yes but no Telegram config; login alerts not started"
  fi
elif systemctl is-enabled --quiet security-login-alert.service 2>/dev/null; then
  say "Disabling SSH login alerts (LOGIN_ALERTS is not yes)"
  run systemctl disable --now security-login-alert.service
fi

if [ $BASELINE = 1 ]; then
  if [ -f /var/lib/security-audit/last.state ]; then
    say "Existing baseline kept; running a check now"
  else
    say "Recording baseline (about 20 seconds)"
  fi
  # The unit exits non-zero when Telegram is unreachable; report that instead of aborting here.
  run systemctl start security-audit.service || true
  if [ $DRY = 0 ]; then
    cat /var/lib/security-audit/status 2>/dev/null || true
    if systemctl is-failed --quiet security-audit.service; then
      journalctl -u security-audit.service --since "-5 min" --no-pager -o cat | tail -n 5 >&2 || true
      echo "Audit run FAILED. Check: journalctl -u security-audit.service" >&2; exit 1
    fi
  fi
fi

[ $DRY = 1 ] || { say "Done. Next run:"; systemctl list-timers security-audit.timer --no-legend; }
