# server-audit-kit

A daily, read-only security audit for Ubuntu/Debian servers, with optional real-time alerts and a fleet dashboard. Each server checks itself every morning against a baseline you have accepted, and sends a short summary to Telegram (or ntfy, Slack, Discord, Pushover, email or a webhook). Full reports stay on the server.

The audit **never changes the system**. It only writes its own reports and state files.

## What you get

- **Every morning, around 07:00 UTC:** ✅ `OK, no changes`, ⚠️ with what changed or what's wrong, or 🚨 for critical findings. The daily message never contains IPs, keys or the details of a change.
- **Changes stay flagged until you accept them.** A change is reported every day until you run `sudo security-audit ack`, so a missed message can't hide it. See [Changes and acknowledging](#changes-and-acknowledging).
- **At SSH login:** one status line pointing to the latest report.
- **Full report:** one per run in `/var/log/security-audit/YYYY-MM-DD_HHMMSS.txt` (`latest.txt` points to the newest), kept 30 days. A JSON summary is in `/var/lib/security-audit/latest.json`.
- **Optional real-time alerts** within seconds: SSH logins (user, IP, method, key, time), sudo and su, account changes, failed-login bursts, and changes to critical files. See [Real-time alerts](#real-time-alerts).
- **Optional fleet collector:** one dashboard for all servers, alerts when a server goes quiet, version drift, tampering signs, and an outside port scan. See [`collector/README.md`](collector/README.md).

**Tracked for changes:**
- SSH: sshd settings and config files, host keys, authorized keys of every account (honouring `AuthorizedKeysFile`)
- Accounts: users with shells or UID 0, empty passwords, password changes, the sudo group, sudoers files
- Network: firewall rules, listening ports
- Scheduled jobs and services: cron files and jobs, `at` jobs, timers, enabled services, local systemd units and generators
- Places attackers hide code that runs at startup or login: PAM, shell profiles, root's dotfiles, `rc.local`, udev rules, login-banner scripts, apt hooks, `ld.so` config, `/etc/hosts`, modprobe and sysctl config
- Packages: apt sources and signing keys, and installed files that differ from their package (`dpkg --verify`)
- Kernel: out-of-tree or unsigned kernel modules, and security-relevant sysctl values
- Files: SUID programs on all local filesystems, `/etc/ld.so.preload`, required files, and script files in web roots (optional)
- Docker: containers, images, image IDs, mounts and privileges

**Critical (🚨):**
- an installed program that differs from its package
- a non-empty `/etc/ld.so.preload`
- a process running from `/tmp` or `/dev/shm`, or from memory only
- a shell or netcat with a network connection (a reverse-shell sign)
- server-audit-kit's own files changed outside the installer
- rkhunter or chkrootkit findings

**Warned about:**
- SSH: root or password login enabled (including keyboard-interactive/PAM), `sshd -T` failing, SSH logins by system accounts
- Firewall: UFW or fail2ban down, or a fail2ban jail that watches the wrong log
- Accounts: sudoers errors
- Updates and reboots: automatic security updates disabled, security updates pending, a reboot required, an outdated running kernel
- Health: failed services, disk nearly full, processes running deleted programs, missing required files
- Kernel hardening off: ASLR, protected symlinks/hardlinks
- Docker: ports published on all interfaces, privileged containers, `docker.sock` mounts
- TLS certificates about to expire
- Lynis score drops

## One-time: Telegram bot

You can use one bot for all servers. Each message starts with the server's name.

1. In Telegram, message **@BotFather**, send `/newbot`, and keep the token.
2. Send your new bot any message, such as "hi". Bots can't message you first.
3. Get your chat ID from **@userinfobot**. To send reports to a group instead, add the bot to the group and use the group's ID (it starts with `-`).

Never commit the token. `.gitignore` excludes `*.env`. Other channels are optional; see [Notifications](#notifications).

## Add a server

```bash
git clone git@github.com:<you>/server-audit-kit.git
cd server-audit-kit
sudo ./install.sh --dry-run   # optional: see what it will do
sudo ./install.sh             # prompts for bot token (hidden) + chat ID, then records a baseline
```

You'll get a ✅ `baseline recorded` message. From the next day you get a daily report.

Prefer a package? Build one with `packaging/build-deb.sh` and install it with `sudo apt install ./dist/server-audit-kit_*.deb` (see [Install as a .deb](#install-as-a-deb)).

To change what a server checks or turn on real-time alerts, see [Settings](#settings).

## Commands

```bash
sudo security-audit status          # current status and unacknowledged changes
sudo security-audit diff            # what changed since the accepted baseline
sudo security-audit ack             # accept all changes
sudo security-audit ack ssh-keys    # accept only the named sections
sudo security-audit apply           # apply audit.conf (real-time alerts, file watch)
sudo systemctl start security-audit # run the audit now
security-audit version
```

## Changes and acknowledging

The audit compares each run with a **baseline**, the state you last accepted. In the default `ACK_MODE=manual`:

1. A change is reported as `unacknowledged changes in <sections> (since <date>)`.
2. It keeps being reported every day until you accept it. A change that appears on a later day is marked `new today`.
3. Check it with `sudo security-audit diff`. `-` lines were in the baseline, `+` lines are new.
4. If you made the change yourself, accept it with `sudo security-audit ack`, or `ack <section>` for just one. If you didn't, investigate.

Every acknowledgement is logged in `/var/lib/security-audit/ack.log` and sent as a message. With `ACK_MODE=auto`, a change is reported once and the next run compares against the new state. Either way, if no notification could be delivered, the state isn't updated and the change is reported again on the next run.

After you update the kit, sections added by the new version are accepted automatically, so an upgrade doesn't flood you with "changes".

## Settings

Each server has its own settings file: **`/etc/security-audit/audit.conf` on the server**. To manage settings from the repo instead, use [`configs/`](configs/README.md).

> **Don't edit `src/audit.conf.example` in the repo to change a server.** That file is only a template. The installer copies it once, on a server's first install. It never touches the server's file again, unless the repo has a `configs/<hostname>.conf` for that server.

Edit it on the server (it's readable only by root), then apply:

```bash
sudo nano /etc/security-audit/audit.conf
sudo security-audit apply                 # needed for LOGIN_ALERTS and FILE_WATCH
sudo systemctl start security-audit       # optional: run the audit now instead of at 07:00 UTC
```

Every other setting is read fresh on the next run. Every setting has a default, so a missing line is fine; add it when you want to change it, e.g. `echo 'FILE_WATCH=yes' | sudo tee -a /etc/security-audit/audit.conf`.

| Setting | Default | What it does |
|---|---|---|
| `SERVER_LABEL` | the hostname | Name shown at the start of every message. |
| `ACK_MODE` | `manual` | `manual`: changes stay flagged until `security-audit ack`. `auto`: reported once. |
| `KEEP_DAYS` | `30` | Days of reports to keep in `/var/log/security-audit`. |
| `QUIET_HOURS` | empty | UTC hours like `"22-07"` when info and warning messages arrive silently. Critical alerts still ring. |
| `DIGEST_DAY` | `Mon` | The daily message on this weekday includes a 7-day summary. `""` turns it off. |
| `REQUIRED_FILES` | empty | Space-separated paths that must exist. A missing one raises a warning. |
| `REQUIRE_UFW` | `yes` | Warn if the UFW firewall isn't active. Set `no` on servers that use another firewall. |
| `REQUIRE_FAIL2BAN` | `yes` | Warn if fail2ban isn't running or its sshd jail isn't watching SSH logins. |
| `DISK_WARN_PCT` | `85` | Warn when `/` is at least this % full. |
| `VERIFY_PACKAGES` | `yes` | Check installed files against their packages (`dpkg --verify`). |
| `IGNORE_LISTEN` | empty | Listening sockets to leave out of change tracking, as `proto:port:process` entries (port or process may be `*`), e.g. `"udp:68:dhclient udp:*:tailscaled"`. Keep them narrow. Changing it shows a one-time change. |
| `DOCKER_PUBLIC_PORTS_OK` | empty | Docker ports allowed on all interfaces, e.g. `"80 443"`. Others raise a warning, because Docker bypasses UFW. |
| `WEB_ROOTS` | empty | Directories to watch for new script files (web shells), e.g. `"/var/www"`. |
| `TLS_CERTS` | `auto` | Certificates to check for expiry. `auto` finds Let's Encrypt certificates; add file paths after it. |
| `TLS_HOSTS` | empty | Live endpoints to check, e.g. `"example.com:443"`. |
| `TLS_WARN_DAYS` | `21` | Warn when a certificate expires within this many days. |
| `LYNIS`, `RKHUNTER`, `CHKROOTKIT` | `no` | Run these tools during the audit if installed (`apt install lynis rkhunter chkrootkit`). rkhunter needs `sudo rkhunter --propupd` once first. To cut false positives, a chkrootkit hit only counts if the flagged program, or the process behind a BPFDoor or packet-sniffer hit (judged by its real executable, never its name), is not an unmodified file from a package (`dpkg --verify`); rkhunter's PermitRootLogin warning is skipped when `sshd -T` says `permitrootlogin no`. Skipped hits are listed in the report. If `debsecan` (Debian) or `pro` (Ubuntu) is installed, a CVE count is added automatically. |
| `LOGIN_ALERTS` | `no` | `yes` turns on [real-time alerts](#real-time-alerts). Run `security-audit apply` after changing it. |
| `ALERT_NEW_IP` | `yes` | Flag a login from an IP that user has never logged in from. |
| `ALERT_HOURS` | empty | Usual login hours (UTC), e.g. `"07-20"`. Logins outside them are flagged. |
| `ALERT_FAILED_BURST` | `50` | Alert when this many SSH logins fail within 10 minutes. `0` turns it off. |
| `ALERT_USER_CHANGES` | `yes` | Alert when users or groups are created, deleted or changed, and on password changes. |
| `ALERT_SUDO` | `no` | Alert on every sudo and su use. The alert includes the command line, which can contain secrets. Unauthorised or failed sudo is always alerted. |
| `FILE_WATCH` | `no` | `yes` alerts within seconds when critical files change. Run `security-audit apply` after changing it. |
| `PUBLIC_ADDRESS` | empty | Address the [collector](collector/README.md) port-scans. Default: the address the report came from. |
| `PUBLIC_PORTS_OK` | `"22"` | Ports that may be reachable from outside. The collector alerts on any other open port. |
| `HEALTHCHECK_URL` | empty | URL pinged after every complete run, e.g. a [healthchecks.io](https://healthchecks.io) check with a 1-day period. It alerts you if a server stops reporting. |

## Notifications

Telegram is set up by the installer in `/etc/security-audit/telegram.env`. Add any other channels to `/etc/security-audit/notify.env`, keeping it root-only (`sudo chmod 600`). Messages go to every channel configured:

```bash
NTFY_URL=https://ntfy.sh/your-secret-topic     # NTFY_TOKEN=... for a protected server
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/...
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
PUSHOVER_TOKEN=...                             # with PUSHOVER_USER=...
WEBHOOK_URL=https://example.com/hook           # receives JSON: host, level, text, summary
EMAIL_TO=you@example.com                       # needs a working sendmail (e.g. msmtp-mta)
COLLECTOR_URL=https://collector.example:8765   # with COLLECTOR_TOKEN=..., see collector/README.md
```

Secrets are passed to curl through a config file, never on the command line, so they don't show in `ps`. A notification counts as delivered when at least one channel accepts it. Messages have a level: info ✅, warning ⚠️ or critical 🚨. Quiet hours and the ntfy/Pushover priorities follow that level.

To change the Telegram token, edit `telegram.env`. If real-time alerts are on, also run `sudo security-audit apply`, because the alert service reads secrets only when it starts.

## Real-time alerts

Off by default. Set `LOGIN_ALERTS=yes` in the server's `audit.conf`, then run `sudo security-audit apply`. It should print `==> Enabling SSH login alerts`. You then get messages like:

```
🔐 web-1: alice logged in from 203.0.113.7
 🆕 first login from this IP
publickey (ED25519 SHA256:ab12…) · 2026-12-19 20:41:02 UTC
```

The `security-login-alert` service follows the system journal and doesn't change any system config. It alerts on:

| Event | When |
|---|---|
| 🔐 Successful SSH login | Always. Flagged ⚠️ for root, system accounts, a first-seen IP (`ALERT_NEW_IP`) or outside `ALERT_HOURS`. |
| 🧱 Burst of failed SSH logins | `ALERT_FAILED_BURST` failures within 10 minutes. |
| 👤 Account changes | `ALERT_USER_CHANGES=yes`: useradd/usermod/userdel, group changes, password changes. Grouped into one message. Critical when someone is added to sudo, admin, wheel or docker. |
| 🚫 sudo without permission, 🔑 failed sudo or su | Always. |
| ⚡ Every sudo and su | `ALERT_SUDO=yes` only. |

Every connection that logs in triggers a login alert, including scp, sftp and git over SSH. Alerts are sent in the background, so logins are never delayed. If every channel is unreachable at that moment, the alert is lost; the failure is logged in `journalctl -u security-login-alert`.

**File watch** (`FILE_WATCH=yes`, then `sudo security-audit apply`) alerts within seconds when one of these changes:
- account files: `passwd`, `shadow`, `group`, `gshadow`
- `sudoers` and `sudoers.d`
- SSH: `sshd_config`, `sshd_config.d`, every account's `~/.ssh`
- `/etc/ld.so.preload`
- cron: `/etc/crontab`, `/etc/cron.d`
- `/etc/pam.d` and `/etc/systemd/system`

Changes to authorized keys, sudoers, PAM or `ld.so.preload` are critical. It uses a systemd path unit, so there is nothing extra to install. Run `apply` again after adding a user, so their `~/.ssh` is watched too.

## Fleet

- **Per-server settings in the repo:** put them in `configs/<hostname>.conf` (plus an optional `configs/common.conf`), and `install.sh` installs them on every run. See [`configs/README.md`](configs/README.md).
- **Collector and dashboard:** run `sudo collector/install-collector.sh` on one server. Then point every server at it with `COLLECTOR_URL` and `COLLECTOR_TOKEN` in `notify.env`. See [`collector/README.md`](collector/README.md).

## Update all servers

Improve the script in the repo, push, then on each server:

```bash
cd server-audit-kit && git pull && sudo ./install.sh
```

Re-running keeps the Telegram token, the other secrets and the baseline. It keeps `audit.conf` too, unless the repo manages it. Every daily message ends with the kit version, so you can see which servers are behind; the collector alerts on that automatically.

## When you get a ⚠️ or 🚨

```bash
sudo security-audit status
sudo security-audit diff
sudo less /var/log/security-audit/latest.txt
```

The report starts with the changes since the baseline, then critical findings and warnings, then the last 24 hours of activity: logins, sudo use, pending updates, established connections, TLS certificates, `dpkg --verify` output and the full snapshot. If a change is yours, `sudo security-audit ack`. If it isn't, investigate before you accept anything.

## Install as a .deb

```bash
packaging/build-deb.sh                       # on any Ubuntu/Debian machine; writes dist/*.deb
sudo apt install ./dist/server-audit-kit_*.deb
sudoedit /etc/security-audit/telegram.env    # TELEGRAM_BOT_TOKEN=... and TELEGRAM_CHAT_ID=...
sudo systemctl start security-audit
```

The package installs to `/usr/sbin` and `/usr/lib/server-audit-kit`, with `audit.conf` as a config file that upgrades never overwrite. `apt remove` keeps your data; `apt purge` deletes it. Use either the package or `install.sh` on a server, not both; each refuses to install over the other. CI builds the package on every push.

## Development

```bash
python3 -m unittest discover -s tests -p 'test_*.py'      # collector unit tests
tests/matrix.sh                                          # end-to-end tests on Ubuntu 20.04-26.04, Debian 12-13 (Docker)
docker run --rm -v "$PWD:/src:ro" debian:12 bash /src/tests/deb-test.sh
```

The end-to-end tests run the real installer and scripts in throwaway containers, with fake `systemctl`, `journalctl` and `curl`, so every notification is captured instead of sent. GitHub Actions runs shellcheck, all of these tests, and builds the `.deb` on every push.

## Remove

```bash
sudo ./uninstall.sh           # keeps config and reports
sudo ./uninstall.sh --purge   # deletes everything, including the secrets
```
