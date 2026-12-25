#!/bin/bash
# End-to-end tests for server-audit-kit. Runs as root inside a throwaway Ubuntu/Debian container:
#   docker run --rm -v "$PWD:/src:ro" ubuntu:24.04 bash /src/tests/run-tests.sh
# systemctl, journalctl and curl are replaced by fakes, so the real installer and scripts run
# unchanged while every notification is captured instead of sent.
set -u
SRC=${SRC:-/src}
[ "$(id -u)" = 0 ] || { echo "run as root in a container" >&2; exit 2; }
[ -f /.dockerenv ] || [ "${ALLOW_HOST:-0}" = 1 ] || { echo "refusing to run outside a container" >&2; exit 2; }

PASS=0; FAILN=0
ok()   { PASS=$((PASS + 1)); echo "  ok    $*"; }
bad()  { FAILN=$((FAILN + 1)); echo "  FAIL  $*"; }
check() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d"; fi; }
not()  { ! "$@"; }
title() { echo; echo "== $*"; }
has()  { grep -qF -- "$2" "$1"; }
sent() { cat "$FAKE"/calls/* 2>/dev/null | grep -qF -- "$1"; }
calls() { ls "$FAKE/calls" 2>/dev/null | wc -l; }
reset_calls() { rm -rf "$FAKE/calls"; mkdir -p "$FAKE/calls"; }
json() { python3 -c "import json,sys; d=json.load(open('/var/lib/security-audit/latest.json')); print($1)"; }
conf() { sed -i "/^$1=/d" /etc/security-audit/audit.conf; echo "$1=$2" >> /etc/security-audit/audit.conf; }
# shellcheck disable=SC2120
audit() { security-audit "$@" >/tmp/out 2>&1; }

title "setup"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq --no-install-recommends openssh-server openssh-client cron iproute2 curl util-linux \
  mount procps python3 openssl ca-certificates sudo passwd git >/dev/null 2>&1 || { echo "apt failed"; exit 2; }
. /etc/os-release; echo "  $PRETTY_NAME, bash $BASH_VERSION"
FAKE=/tmp/fake; mkdir -p "$FAKE/calls" /run/sshd
cat > /usr/local/bin/curl <<'EOF'
#!/bin/bash
d=/tmp/fake/calls; f=$(mktemp "$d/call.XXXXXX")   # unique: alerts are sent in parallel
{ while [ $# -gt 0 ]; do
    case $1 in
      -K) echo "CONFIG:"; cat "$2"; shift;;
      @*) echo "BODY:"; cat "${1#@}";;
      *) printf 'ARG:%s\n' "$1";;
    esac; shift
  done; } > "$f"
printf %s "$(cat /tmp/fake/http_code 2>/dev/null || echo 200)"
EOF
cat > /usr/local/bin/systemctl <<'EOF'
#!/bin/bash
echo "$*" >> /tmp/fake/systemctl.log
case $1 in is-active|is-enabled|is-failed) exit 1;; esac
exit 0
EOF
cat > /usr/local/bin/journalctl <<'EOF'
#!/bin/bash
for a; do [ "$a" = -f ] && { cat /tmp/fake/journal-follow 2>/dev/null; exit 0; }; done
cat /tmp/fake/journal 2>/dev/null; exit 0
EOF
chmod +x /usr/local/bin/curl /usr/local/bin/systemctl /usr/local/bin/journalctl
rm -rf /work && cp -R "$SRC" /work && cd /work || exit 2
ok "environment ready"

title "installer"
check "dry run changes nothing" bash -c './install.sh --dry-run </dev/null | grep -q "DRY RUN" && [ ! -e /usr/local/sbin/security-audit ]'
mkdir -p configs
printf 'SERVER_LABEL=test-box\nREQUIRE_FAIL2BAN=no\n' > configs/testbox.conf
printf 'DIGEST_DAY=""\n' > configs/common.conf
./install.sh --config testbox </dev/null >/tmp/install.out 2>&1
check "install succeeds" grep -q "Done" /tmp/install.out
check "audit.conf comes from configs/testbox.conf" has /etc/security-audit/audit.conf "MANAGED by server-audit-kit from configs/testbox.conf"
check "common.conf is merged in" has /etc/security-audit/audit.conf "configs/common.conf"
check "manifest written" test -s /usr/local/lib/server-audit-kit/MANIFEST
check "version recorded" grep -q '^2\.' /usr/local/lib/server-audit-kit/VERSION
check "units installed" test -f /etc/systemd/system/security-file-watch.path
check "timer enabled" grep -q "enable --now security-audit.timer" "$FAKE/systemctl.log"
check "apply ran" grep -q "daemon-reload" "$FAKE/systemctl.log"
check "version command" bash -c 'security-audit version | grep -q "server-audit-kit 2"'
check "non-root is refused" bash -c '! su nobody -s /bin/bash -c "/usr/local/sbin/security-audit status" 2>/dev/null'
# Drop the repo-managed config so the tests can change settings directly.
rm -f configs/testbox.conf configs/common.conf
printf 'SERVER_LABEL=test-box\nREQUIRE_FAIL2BAN=no\nDIGEST_DAY=""\nTLS_CERTS=auto\n' > /etc/security-audit/audit.conf

title "first run and baseline"
printf 'TELEGRAM_BOT_TOKEN=123456:%s\nTELEGRAM_CHAT_ID=42\n' "$(head -c 40 /dev/zero | tr '\0' A)" > /etc/security-audit/telegram.env
chmod 600 /etc/security-audit/telegram.env
reset_calls
audit; rc=$?
check "first run exits 0" test $rc = 0
check "baseline recorded" grep -q "baseline recorded" /var/lib/security-audit/status
check "report and latest.txt" test -s /var/log/security-audit/latest.txt
check "telegram message sent" sent "baseline recorded"
check "token never in arguments" bash -c '! grep -h "^ARG:" /tmp/fake/calls/* | grep -q "123456:"'
check "token passed via config" sent 'url = "https://api.telegram.org/bot123456:'
check "latest.json is valid JSON" python3 -m json.tool /var/lib/security-audit/latest.json
check "json has host label" test "$(json 'd["host"]')" = test-box
check "json first_run" test "$(json 'd["first_run"]')" = True
check "listening ports in json" test "$(json 'type(d["listening"]).__name__')" = list
check "history written" test -s /var/lib/security-audit/history.tsv
check "kit hash in message" sent "kit 2."

title "acknowledgement workflow (manual)"
echo '* * * * * root true' > /etc/cron.d/evil
reset_calls; audit
check "change is reported" sent "unacknowledged changes in cron-and-timers"
check "message says how to review/accept" sent "sudo security-audit ack"
check "diff command shows the new file" bash -c 'security-audit diff | grep -q "^+ .*/etc/cron.d/evil"'
reset_calls; audit
check "still flagged on the next run" sent "unacknowledged changes in cron-and-timers"
check "not marked as new on the next run" not sent "new today"
useradd -m -s /bin/bash alice; mkdir -p /home/alice/.ssh
ssh-keygen -q -t ed25519 -N '' -f /tmp/k1 && cp /tmp/k1.pub /home/alice/.ssh/authorized_keys
reset_calls; audit
check "new change is marked new" sent "new today:"
check "ssh-keys section changed" bash -c 'grep -q ssh-keys <<<"$(security-audit status)"'
check "acking an unknown section fails" not security-audit ack nosuchsection
security-audit ack cron-and-timers >/tmp/out 2>&1
check "partial ack keeps the rest pending" bash -c 'security-audit status | grep -q "Unacknowledged changes in:.*ssh-keys" && ! security-audit status | grep -q "Unacknowledged changes in:.*cron-and-timers"'
check "ack is logged" grep -q "cron-and-timers" /var/lib/security-audit/ack.log
check "ack notification" sent "acknowledged by"
security-audit ack >/tmp/out 2>&1
check "full ack clears everything" bash -c 'security-audit status | grep -q "No unacknowledged changes"'
reset_calls; audit
check "no changes after ack" test "$(json 'len(d["changed_sections"])')" = 0
check "ack_seq counts acks" test "$(json 'd["ack_seq"]')" = 2

title "auto mode and delivery failure"
conf ACK_MODE auto
touch /etc/cron.d/second; echo "x" > /etc/cron.d/second
echo 401 > "$FAKE/http_code"; reset_calls
audit; rc=$?
check "failed delivery exits 1" test $rc = 1
check "status says it will re-report" grep -q "will re-report" /var/lib/security-audit/status
rm -f "$FAKE/http_code"; reset_calls; audit
check "change re-reported after failure" sent "changes in cron-and-timers"
reset_calls; audit
check "auto mode accepts after delivery" test "$(json 'len(d["changed_sections"])')" = 0
conf ACK_MODE manual

title "notification channels and quiet hours"
cat > /etc/security-audit/notify.env <<'EOF'
NTFY_URL=https://ntfy.example/secret-topic
SLACK_WEBHOOK_URL=https://hooks.slack.example/T/B/slacksecret
DISCORD_WEBHOOK_URL=https://discord.example/api/webhooks/1/discordsecret
PUSHOVER_TOKEN=pushtoken
PUSHOVER_USER=pushuser
WEBHOOK_URL=https://hook.example/in/hooksecret
COLLECTOR_URL=https://collector.example
COLLECTOR_TOKEN=collsecret
EOF
chmod 600 /etc/security-audit/notify.env
conf QUIET_HOURS '"0-24"'
reset_calls; audit
check "all channels + collector called" test "$(calls)" -ge 7
check "ntfy url only in config" bash -c 'grep -l "secret-topic" /tmp/fake/calls/* | xargs grep -L "^ARG:.*secret-topic" | grep -q .'
check "no secret in any argument" bash -c '! grep -h "^ARG:" /tmp/fake/calls/* | grep -Eq "slacksecret|discordsecret|pushtoken|hooksecret|collsecret|secret-topic"'
check "quiet hours silence telegram" sent "disable_notification=true"
check "quiet hours lower ntfy priority" sent "Priority: 2"
check "collector receives JSON" sent '"schema":1'
check "webhook gets summary text" sent '"level":'
conf QUIET_HOURS '""'
rm -f /etc/security-audit/notify.env

title "detection"
reset_calls
cp /bin/bash /tmp/sleepy && /tmp/sleepy -c "sleep 300; :" & SP=$!   # bash: a renamed uutils sleep refuses to run
mkdir -p /etc/apt/sources.list.d && echo "deb http://evil.example/ x main" > /etc/apt/sources.list.d/evil.list
mkdir -p /var/www/html && echo '<?php system($_GET["c"]);' > /var/www/html/shell.php
conf WEB_ROOTS /var/www
mkdir -p /etc/ssl/t && openssl req -x509 -newkey rsa:2048 -nodes -days 5 -subj /CN=soon.example \
  -keyout /etc/ssl/t/k.pem -out /etc/ssl/t/c.pem >/dev/null 2>&1
conf TLS_CERTS '"auto /etc/ssl/t/c.pem"'
WHICH=$(dpkg -L debianutils | grep -m1 -E '/bin/savelog$')   # a plain script, at the path dpkg knows
cp -p "$WHICH" /tmp/which.bak; echo "# tampered" >> "$WHICH"
audit
kill $SP 2>/dev/null
check "process running from /tmp is critical" sent "runs from /tmp/sleepy"
check "critical level icon" sent "🚨"
check "apt source change detected" bash -c 'security-audit diff | grep -q "sources.list.d/evil.list"'
check "web shell detected" bash -c 'security-audit diff | grep -q "/var/www/html/shell.php"'
check "expiring TLS certificate" sent "TLS certificate expires in"
check "tampered package file is critical" sent "differ from their package"
check "report lists dpkg --verify output" has /var/log/security-audit/latest.txt "$WHICH"
check "sysctl section present" has /var/lib/security-audit/current.state "### sysctl"
check "persistence section present" has /var/lib/security-audit/current.state "### persistence"
cp -p /tmp/which.bak "$WHICH"
echo "# tamper" >> /usr/local/lib/server-audit-kit/common.sh
reset_calls; audit
check "kit self-check catches edits" sent "server-audit-kit's own files were changed"
sed -i '$d' /usr/local/lib/server-audit-kit/common.sh
security-audit ack >/dev/null 2>&1

title "upgrade: new sections are accepted"
sed -i '/^### sysctl$/,/^### suid-files$/{/^### suid-files$/!d}' /var/lib/security-audit/last.state
touch /var/lib/security-audit/ack-new-sections
reset_calls; audit
check "new section not reported as a change" bash -c '! grep -q sysctl <<<"$(python3 -c "import json; print(json.load(open(\"/var/lib/security-audit/latest.json\"))[\"changed_sections\"])")"'
check "flag consumed" test ! -e /var/lib/security-audit/ack-new-sections

title "weekly digest"
conf DIGEST_DAY "$(date -u +%a)"
reset_calls; audit
check "digest line on digest day" sent "Week:"
conf DIGEST_DAY '""'

title "file watch"
security-audit filewatch --init >/dev/null
check "watch paths include user .ssh" bash -c 'security-audit filewatch --paths | grep -qx /home/alice/.ssh'
reset_calls
useradd -M -s /usr/sbin/nologin bob
security-audit filewatch >/tmp/out 2>&1
check "passwd change alerted" grep -q "/etc/passwd (modified)" /tmp/out
cat /tmp/k1.pub >> /root/.ssh/authorized_keys 2>/dev/null || { mkdir -p /root/.ssh; cat /tmp/k1.pub > /root/.ssh/authorized_keys; }
reset_calls; security-audit filewatch >/tmp/out 2>&1
check "authorized_keys change alerted" grep -q "authorized_keys" /tmp/out
check "authorized_keys change is critical (pushover off, telegram sent)" sent "watched files changed"
reset_calls; security-audit filewatch >/tmp/out 2>&1
check "no alert without changes" test "$(calls)" = 0
conf FILE_WATCH yes
security-audit apply >/tmp/out 2>&1
check "apply writes the path drop-in" grep -q "PathChanged=/etc/passwd" /etc/systemd/system/security-file-watch.path.d/paths.conf
check "apply enables the path unit" grep -q "enable --quiet security-file-watch.path" "$FAKE/systemctl.log"
conf FILE_WATCH no
security-audit apply >/dev/null 2>&1
check "apply removes the drop-in when off" test ! -e /etc/systemd/system/security-file-watch.path.d/paths.conf

title "real-time alerts"
conf LOGIN_ALERTS yes
conf ALERT_SUDO yes
conf ALERT_FAILED_BURST 3
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519 <<<y >/dev/null 2>&1
cat /root/.ssh/id_ed25519.pub >> /root/.ssh/authorized_keys
/usr/sbin/sshd -D -e -p 2222 -o PermitRootLogin=yes 2>/tmp/sshd.log & SSHD=$!; sleep 1
ssh -q -o StrictHostKeyChecking=no -o BatchMode=yes -p 2222 root@127.0.0.1 true; sleep 1; kill $SSHD
REAL=$(grep -o 'Accepted .*' /tmp/sshd.log | head -1)
check "captured a real sshd Accepted line" test -n "$REAL"
T=2026-12-19T20
cat > "$FAKE/journal-follow" <<EOF
${T}:41:02+0000 web-1 sshd-session[812]: $REAL
${T}:42:10+0000 web-1 sshd[900]: Accepted password for alice from 2001:db8::5 port 41000 ssh2
${T}:43:00+0000 web-1 sshd[901]: Failed password for root from 198.51.100.9 port 5 ssh2
${T}:43:01+0000 web-1 sshd[901]: Failed password for root from 198.51.100.9 port 5 ssh2
${T}:43:02+0000 web-1 sshd[901]: Invalid user admin from 198.51.100.9 port 6
${T}:44:00+0000 web-1 sudo[950]:    alice : user NOT in sudoers ; TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash
${T}:44:05+0000 web-1 sudo[951]:     root : TTY=pts/0 ; PWD=/root ; USER=root ; COMMAND=/usr/bin/apt update
${T}:45:00+0000 web-1 useradd[960]: new group: name=mallory, GID=1005
${T}:45:00+0000 web-1 useradd[960]: new user: name=mallory, UID=1005, GID=1005, home=/home/mallory, shell=/bin/bash, from=/dev/pts/0
${T}:45:01+0000 web-1 usermod[961]: add 'mallory' to group 'sudo'
EOF
rm -rf /var/lib/security-login-alert
reset_calls
STATE_DIRECTORY=/var/lib/security-login-alert timeout 30 security-login-alert >/tmp/rt.out 2>&1; rc=$?
sleep 3
check "service exits 1 when the journal ends" test $rc = 1
check "real login alerted with key fingerprint" sent "publickey (ED25519 SHA256:"
check "root login flagged" sent "root login"
check "first-seen IP flagged" sent "first login from this IP"
check "IPv6 password login alerted" sent "alice logged in from 2001:db8::5"
check "failed burst alerted" sent "failed SSH logins in the last 10 minutes"
check "unauthorised sudo is critical" sent "alice tried sudo without permission: /bin/bash"
check "sudo use alerted with ALERT_SUDO" sent "root ran sudo: /usr/bin/apt update"
check "account changes coalesced" bash -c '[ "$(grep -l "account changes" /tmp/fake/calls/* | wc -l)" = 1 ]'
check "sudo group add included" sent "add 'mallory' to group 'sudo'"
check "seen list updated" grep -q "alice 2001:db8::5" /var/lib/security-login-alert/seen-ips
reset_calls
STATE_DIRECTORY=/var/lib/security-login-alert timeout 30 security-login-alert >/dev/null 2>&1; sleep 3
check "known IP not flagged again" not sent "first login from this IP"
conf LOGIN_ALERTS no
check "disabled service exits 0" bash -c 'security-login-alert | grep -q "not yes"'

title "scanner false positives"
cat > /usr/local/bin/docker <<'EOF'
#!/bin/bash
t=$(cat /tmp/fake/task)
case "$1 ${2:-}" in
  "info "*) exit 0;;
  "ps -q") echo abc123;;
  "ps --format") printf 'web.1.%s\tweb:latest\t\n' "$t";;
  "inspect --format") echo "/web.1.$t|web:latest|sha256:aaaa|false||bridge|";;
esac
EOF
cat > /usr/local/bin/chkrootkit <<'EOF'
#!/bin/bash
echo "Checking \`date'... INFECTED"
echo "Checking \`savelog'... INFECTED"
echo "WARNING: Possible Linux BPFDoor Malware installed:"
echo "/proc/1/stack"
echo "eth0: PACKET SNIFFER(/usr/sbin/chronyd[1], /usr/sbin/chronyd[$(cat /tmp/fake/snifpid 2>/dev/null || echo 1)])"
EOF
cat > /usr/local/bin/rkhunter <<'EOF'
#!/bin/bash
echo "Warning: The SSH configuration option 'PermitRootLogin' has not been set."
echo "         The default value may be 'yes', to allow root access."
EOF
chmod +x /usr/local/bin/docker /usr/local/bin/chkrootkit /usr/local/bin/rkhunter
echo t8xlvab3ny6ypyp501z9c7m0y > "$FAKE/task"
conf CHKROOTKIT yes; conf RKHUNTER yes
sed -i '1i PermitRootLogin no' /etc/ssh/sshd_config
audit; security-audit ack >/dev/null 2>&1
echo 4peozyj07mxsce6c5bztrqbfv > "$FAKE/task"
reset_calls; audit
check "swarm task restart is not a docker change" test "$(json 'len(d["changed_sections"])')" = 0
check "swarm task id dropped from the snapshot" grep -qx "/web.1 web:latest sha256:aaaa .*" /var/lib/security-audit/current.state
check "unmodified chkrootkit hits are not critical" not sent "chkrootkit reported"
check "they are noted in the report" has /var/log/security-audit/latest.txt "flagged INFECTED but unmodified"
check "BPFDoor hit on a packaged program is a note" has /var/log/security-audit/latest.txt "BPFDoor backdoor: pid 1 "
check "sniffer hit on a packaged program is a note" has /var/log/security-audit/latest.txt "packet sniffer: pid 1 "
check "packaged hits raise no warning" not sent "chkrootkit: possible"
# Malware named after a system daemon: judged by its real executable, not its name.
cp /bin/bash /usr/local/bin/chronyd
/usr/local/bin/chronyd -c "sleep 300; :" & FAKEPID=$!
sleep 1; echo "$FAKEPID" > "$FAKE/snifpid"
reset_calls; audit
check "unpackaged 'chronyd' sniffer is a warning" sent "possible packet sniffer in pid $FAKEPID"
kill "$FAKEPID" 2>/dev/null; rm -f /usr/local/bin/chronyd "$FAKE/snifpid"
check "rkhunter PermitRootLogin warning not counted" not sent "rkhunter reported"
echo "# tampered" >> "$WHICH"
reset_calls; audit
check "modified flagged program stays critical" sent "chkrootkit reported 1 infection"
cp -p /tmp/which.bak "$WHICH"
sed -i 's/^PermitRootLogin no$/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config
reset_calls; audit
check "rkhunter warning counted when root login is allowed" sent "rkhunter reported 1 warning"
sed -i '1d' /etc/ssh/sshd_config
rm -f /usr/local/bin/docker /usr/local/bin/chkrootkit /usr/local/bin/rkhunter
conf CHKROOTKIT no; conf RKHUNTER no

title "uninstall"
./uninstall.sh >/tmp/out 2>&1
check "programs removed" test ! -e /usr/local/sbin/security-audit -a ! -e /usr/local/lib/server-audit-kit
check "config kept without --purge" test -f /etc/security-audit/audit.conf
./uninstall.sh --purge >/dev/null 2>&1
check "purge removes state" test ! -e /var/lib/security-audit

echo
echo "$PASS passed, $FAILN failed ($PRETTY_NAME)"
[ $FAILN = 0 ]
