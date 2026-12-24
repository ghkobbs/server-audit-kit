#!/bin/bash
# Build dist/server-audit-kit_<version>_all.deb (needs dpkg-deb 1.19+, e.g. any Ubuntu/Debian).
#   packaging/build-deb.sh [VERSION]      default: the VERSION file
# The package installs to /usr/sbin and /usr/lib/server-audit-kit (install.sh uses /usr/local).
# Use one method per server: the package refuses to install over install.sh and vice versa.
set -euo pipefail
cd "$(dirname "$0")/.."
VERSION=${1:-$(cat VERSION)}
REV=$(git -c safe.directory="$PWD" rev-parse --short HEAD 2>/dev/null || true)
FULL=$VERSION${REV:++g$REV}
UNITS="security-audit.service security-audit.timer security-login-alert.service security-file-watch.path security-file-watch.service"

WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT
P=$WORK/pkg
install -d "$P/DEBIAN" "$P/usr/sbin" "$P/usr/lib/server-audit-kit" "$P/lib/systemd/system" \
  "$P/etc/update-motd.d" "$P/etc/security-audit" "$P/usr/share/doc/server-audit-kit"
install -m 700 src/security-audit src/security-login-alert "$P/usr/sbin/"
install -m 644 src/lib/common.sh "$P/usr/lib/server-audit-kit/"
echo "$FULL" > "$P/usr/lib/server-audit-kit/VERSION"
for u in $UNITS; do sed 's|/usr/local/sbin/|/usr/sbin/|g' "src/$u" > "$P/lib/systemd/system/$u"; done
chmod 644 "$P"/lib/systemd/system/* "$P/usr/lib/server-audit-kit/VERSION"
install -m 755 src/99-security-audit "$P/etc/update-motd.d/"
install -m 600 src/audit.conf.example "$P/etc/security-audit/audit.conf"
chmod 700 "$P/etc/security-audit"
install -m 644 README.md src/audit.conf.example "$P/usr/share/doc/server-audit-kit/"
# Manifest for the kit's self-check (absolute paths of the installed, non-config files).
( cd "$P" && sha256sum usr/sbin/security-audit usr/sbin/security-login-alert usr/lib/server-audit-kit/common.sh \
    usr/lib/server-audit-kit/VERSION etc/update-motd.d/99-security-audit lib/systemd/system/* ) |
  sed 's|  |  /|' > "$P/usr/lib/server-audit-kit/MANIFEST"
chmod 644 "$P/usr/lib/server-audit-kit/MANIFEST"

cat > "$P/DEBIAN/control" <<EOF
Package: server-audit-kit
Version: $VERSION
Architecture: all
Maintainer: server-audit-kit <root@localhost>
Section: admin
Priority: optional
Depends: bash (>= 4.4), coreutils, util-linux, iproute2, openssh-server, curl, systemd, dpkg, diffutils, findutils, gawk | mawk, procps
Recommends: ufw, fail2ban, unattended-upgrades, openssl
Suggests: lynis, rkhunter, chkrootkit, debsecan, python3
Description: Daily security audit and real-time alerts for Ubuntu/Debian servers
 Checks a server every day against an acknowledged baseline (SSH, firewall, ports, users,
 sudo, keys, cron, systemd, SUID, package integrity, persistence, kernel, Docker, TLS) and
 sends a short summary to Telegram, ntfy, Slack, Discord, Pushover, email or a webhook.
 Optional real-time alerts cover SSH logins, sudo, account changes and critical files.
EOF
echo /etc/security-audit/audit.conf > "$P/DEBIAN/conffiles"

cat > "$P/DEBIAN/preinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = install ] && [ -e /usr/local/sbin/security-audit ]; then
  echo "server-audit-kit is already installed with install.sh; run its uninstall.sh first" >&2
  exit 1
fi
EOF
cat > "$P/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
[ "$1" = configure ] || exit 0
install -d -m 700 /var/lib/security-audit /var/log/security-audit
# After an upgrade, sections the new version adds are accepted instead of reported as changes.
[ -n "$2" ] && [ -f /var/lib/security-audit/last.state ] && touch /var/lib/security-audit/ack-new-sections
if [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  systemctl enable --now security-audit.timer >/dev/null
  /usr/sbin/security-audit apply || true
fi
if [ ! -f /etc/security-audit/telegram.env ] && [ ! -f /etc/security-audit/notify.env ]; then
  echo "server-audit-kit: add notification secrets to /etc/security-audit/telegram.env or notify.env"
  echo "  (see /usr/share/doc/server-audit-kit/README.md), then run: sudo systemctl start security-audit"
fi
EOF
cat > "$P/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
  for u in security-audit.timer security-login-alert.service security-file-watch.path; do
    systemctl disable --now "$u" >/dev/null 2>&1 || true
  done
fi
EOF
cat > "$P/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = purge ]; then
  rm -rf /etc/security-audit /var/lib/security-audit /var/log/security-audit /var/lib/security-login-alert \
         /etc/systemd/system/security-file-watch.path.d
fi
[ -d /run/systemd/system ] && systemctl daemon-reload || true
EOF
chmod 755 "$P"/DEBIAN/preinst "$P"/DEBIAN/postinst "$P"/DEBIAN/prerm "$P"/DEBIAN/postrm

mkdir -p dist
dpkg-deb --root-owner-group -Zxz --build "$P" "dist/server-audit-kit_${VERSION}_all.deb" >/dev/null
echo "dist/server-audit-kit_${VERSION}_all.deb ($FULL)"
