#!/bin/bash
# Install or update server-audit-kit on an Ubuntu/Debian server.
#   sudo ./install.sh                 install/update, ask for Telegram details if missing, run the audit
#   sudo ./install.sh --dry-run       show what would happen, change nothing
#   sudo ./install.sh --no-baseline   skip the immediate audit run
#   sudo ./install.sh --config NAME   use configs/NAME.conf from the repo (default: this server's short hostname)
# Safe to re-run: the Telegram secret, the baseline and (unless the repo manages it) audit.conf are kept.
set -euo pipefail
cd "$(dirname "$0")"

DRY=0; BASELINE=1; CONF_NAME=$(hostname -s)
while [ $# -gt 0 ]; do case "$1" in
  --dry-run) DRY=1;; --no-baseline) BASELINE=0;;
  --config) CONF_NAME=${2:?--config needs a name}; shift;;
  -h|--help) sed -n '2,7p' "$0"; exit 0;;
  *) echo "unknown option: $1" >&2; exit 2;; esac; shift; done

run() { if [ $DRY = 1 ]; then echo "  would run: $*"; else "$@"; fi; }
say() { echo "==> $*"; }

[ "$(id -u)" = 0 ] || { echo "Run as root (sudo ./install.sh)" >&2; exit 1; }
[ -f /etc/debian_version ] || { echo "Only Ubuntu/Debian is supported" >&2; exit 1; }
for c in systemctl journalctl sshd ssh-keygen ss curl apt flock findmnt sha256sum; do
  command -v "$c" >/dev/null || { echo "Missing required command: $c" >&2; exit 1; }
done
if [[ $(dpkg-query -W -f='${Status}' server-audit-kit 2>/dev/null) == *'ok installed'* ]]; then
  echo "server-audit-kit is installed as a .deb package; update it with apt/dpkg instead of install.sh" >&2; exit 1
fi
for f in src/security-audit src/security-login-alert src/lib/common.sh; do bash -n "$f"; done

LIB=/usr/local/lib/server-audit-kit
ETC=/etc/security-audit
STATE=/var/lib/security-audit
UNITS="security-audit.service security-audit.timer security-login-alert.service security-file-watch.path security-file-watch.service"
VERSION="$(cat VERSION 2>/dev/null || echo 0)"
REV=$(git -c safe.directory="$PWD" rev-parse --short HEAD 2>/dev/null || true)
[ -n "$REV" ] && VERSION="$VERSION+g$REV"
OLD_VERSION=$(cat "$LIB/VERSION" 2>/dev/null || true)

[ $DRY = 1 ] && say "DRY RUN: nothing will be changed"

say "Installing server-audit-kit $VERSION${OLD_VERSION:+ (was $OLD_VERSION)}"
run install -d -o root -g root -m 755 "$LIB"
run install -o root -g root -m 644 src/lib/common.sh "$LIB/common.sh"
run install -o root -g root -m 700 src/security-audit /usr/local/sbin/security-audit
run install -o root -g root -m 700 src/security-login-alert /usr/local/sbin/security-login-alert
for u in $UNITS; do run install -o root -g root -m 644 "src/$u" /etc/systemd/system/; done
run install -o root -g root -m 755 src/99-security-audit /etc/update-motd.d/99-security-audit
run install -d -o root -g root -m 700 "$ETC"
if [ $DRY = 0 ]; then
  echo "$VERSION" > "$LIB/VERSION"
  # Manifest of the installed files: the audit warns if any of them changes outside this installer.
  files=("$LIB/common.sh" "$LIB/VERSION" /usr/local/sbin/security-audit /usr/local/sbin/security-login-alert
         /etc/update-motd.d/99-security-audit)
  for u in $UNITS; do files+=("/etc/systemd/system/$u"); done
  sha256sum "${files[@]}" > "$LIB/MANIFEST"
  chmod 644 "$LIB/MANIFEST"
fi

# ---------- audit.conf: managed from the repo (configs/NAME.conf) or kept per server ----------
if [ -f "configs/$CONF_NAME.conf" ]; then
  TMP=$(mktemp)
  {
    echo "# MANAGED by server-audit-kit from configs/$CONF_NAME.conf$([ -f configs/common.conf ] && echo " and configs/common.conf")."
    echo "# Do not edit here: change the file in the repo, then run install.sh again."
    [ -f configs/common.conf ] && { echo; echo "# ----- configs/common.conf -----"; cat configs/common.conf; }
    echo; echo "# ----- configs/$CONF_NAME.conf -----"; cat "configs/$CONF_NAME.conf"
  } > "$TMP"
  bash -n "$TMP" || { echo "configs/$CONF_NAME.conf (or common.conf) is not valid shell syntax" >&2; rm -f "$TMP"; exit 1; }
  if [ -f "$ETC/audit.conf" ] && cmp -s "$TMP" "$ETC/audit.conf"; then
    say "audit.conf is up to date with configs/$CONF_NAME.conf"
  else
    [ -f "$ETC/audit.conf" ] && run cp -p "$ETC/audit.conf" "$ETC/audit.conf.bak"
    run install -o root -g root -m 600 "$TMP" "$ETC/audit.conf"
    say "Installed audit.conf from configs/$CONF_NAME.conf (any previous copy is kept as audit.conf.bak)"
  fi
  rm -f "$TMP"
elif [ -f "$ETC/audit.conf" ]; then
  say "Keeping existing $ETC/audit.conf (no configs/$CONF_NAME.conf in the repo)"
else
  run install -o root -g root -m 600 src/audit.conf.example "$ETC/audit.conf"
  say "Created $ETC/audit.conf (edit it on this server, or manage it from configs/$CONF_NAME.conf)"
fi

# ---------- Telegram ----------
TG=$ETC/telegram.env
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
    say "Skipped Telegram. Add $TG (or other channels in $ETC/notify.env) later, then re-run this installer."
  fi
else
  say "No Telegram config at $TG (add it later, then re-run the installer)"
fi
[ -f "$ETC/notify.env" ] && { run chmod 600 "$ETC/notify.env"; run chown root:root "$ETC/notify.env"; }

say "Enabling daily timer"
run systemctl daemon-reload
run systemctl enable --now security-audit.timer
# Login alerts and the file watcher follow audit.conf.
run /usr/local/sbin/security-audit apply

if [ $BASELINE = 1 ]; then
  if [ -f "$STATE/last.state" ]; then
    say "Existing baseline kept; running a check now"
    # After an upgrade, sections this version adds are accepted instead of reported as changes.
    [ "$OLD_VERSION" != "$VERSION" ] && [ $DRY = 0 ] && touch "$STATE/ack-new-sections"
  else
    say "Recording baseline (a minute or two: package verification reads every installed file)"
  fi
  # The unit exits non-zero when notifications fail; report that instead of aborting here.
  run systemctl start security-audit.service || true
  if [ $DRY = 0 ]; then
    cat "$STATE/status" 2>/dev/null || true
    if systemctl is-failed --quiet security-audit.service; then
      journalctl -u security-audit.service --since "-10 min" --no-pager -o cat | tail -n 5 >&2 || true
      echo "Audit run FAILED. Check: journalctl -u security-audit.service" >&2; exit 1
    fi
  fi
fi

[ $DRY = 1 ] || { say "Done. Next run:"; systemctl list-timers security-audit.timer --no-legend; }
