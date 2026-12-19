# server-audit-kit

A daily, read-only security audit for Ubuntu/Debian servers. Each server checks itself every morning, compares the result with the previous day, and sends a short Telegram summary. Full reports stay on the server.

It **never changes the system**. It only writes its own report and state files.

## What you get

- **Telegram, around 07:00 UTC daily:** ✅ `OK, no changes` or ⚠️ with what changed or what's wrong. The daily message never contains IPs, keys or the details of a change.
- **At SSH login:** one status line pointing to the latest report.
- **Full report:** one per run in `/var/log/security-audit/YYYY-MM-DD_HHMMSS.txt` (`latest.txt` points to the newest), kept 30 days.
- **Optional login alerts:** set `LOGIN_ALERTS=yes` to get a Telegram message on every successful SSH login, with the user, source IP, auth method, key fingerprint and time. Unlike the daily summary, these **do contain IPs**.
- **Optional dead-man's switch:** set `HEALTHCHECK_URL` (for example a [healthchecks.io](https://healthchecks.io) check) and you're alerted when a server stops reporting.

**Tracked for changes:** SSH config, firewall rules, listening ports, users with shells or UID 0, sudo group and sudoers files, SSH authorized keys (every account, honouring `AuthorizedKeysFile`), cron files and jobs and timers, enabled services and local unit files in `/etc/systemd`, SUID binaries on all local filesystems, `/etc/ld.so.preload`, required files, Docker containers and mounts.

**Always warned about:** root or password SSH login enabled (including keyboard-interactive/PAM), `sshd -T` failing, UFW or fail2ban down, a fail2ban sshd jail that watches the wrong log, sudoers errors, missing required files, reboot required, failed services, disk nearly full, automatic security updates disabled, security updates pending, Docker ports published on all interfaces.

**If Telegram can't be reached** the run is marked failed and the baseline is not updated, so the same changes are reported again on the next run instead of being lost.

## One-time: Telegram bot

You can use one bot for all servers. Each message starts with the server's name.

1. In Telegram, message **@BotFather**, send `/newbot`, and keep the token.
2. Send your new bot any message, such as "hi". Bots can't message you first.
3. Get your chat ID from **@userinfobot**. To send reports to a group instead, add the bot to the group and use the group's ID (it starts with `-`).

Never commit the token. `.gitignore` excludes `*.env`.

## Add a server

```bash
git clone git@github.com:<you>/server-audit-kit.git
cd server-audit-kit
sudo ./install.sh --dry-run   # optional: see what it will do
sudo ./install.sh             # prompts for bot token (hidden) + chat ID, then records a baseline
```

You'll get a ✅ `baseline recorded` message. From the next day you get a daily report.

To change what a server checks or turn on login alerts, see [Settings](#settings).

## Settings

Each server has its own settings file: **`/etc/security-audit/audit.conf` on the server**.

> **Don't edit `src/audit.conf.example` in the repo to change a server.** That file is only a template. The installer copies it once, on a server's first install, and never touches the server's file again. Changes to the template only affect servers installed after the change.

Edit it on the server (it's readable only by root):

```bash
sudo nano /etc/security-audit/audit.conf
cd ~/server-audit-kit && sudo ./install.sh --no-baseline    # apply
```

Re-running the installer after an edit always applies it. Only `LOGIN_ALERTS` strictly needs that; every other setting is read fresh on the next daily run. To run the audit right away instead of waiting for 07:00 UTC: `sudo systemctl start security-audit`.

| Setting | Default | What it does |
|---|---|---|
| `SERVER_LABEL` | the hostname | Name shown at the start of every Telegram message. |
| `LOGIN_ALERTS` | `no` | `yes` sends a Telegram alert on every successful SSH login (user, IP, method, key, time). Re-run the installer after changing it. See [SSH login alerts](#ssh-login-alerts). |
| `REQUIRED_FILES` | empty | Space-separated paths that must exist, e.g. `"/etc/cloud/cloud.cfg.d/99-skip-bootcmd.cfg"`. A missing one raises a warning. |
| `REQUIRE_UFW` | `yes` | Warn if the UFW firewall isn't active. Set `no` on servers that use another firewall. |
| `REQUIRE_FAIL2BAN` | `yes` | Warn if fail2ban isn't running or its sshd jail isn't watching SSH logins. |
| `DISK_WARN_PCT` | `85` | Warn when `/` is at least this % full. |
| `KEEP_DAYS` | `30` | Days of reports to keep in `/var/log/security-audit`. |
| `IGNORE_LISTEN` | empty | Listening sockets to leave out of change tracking, for noisy ones like random UDP ports. Space-separated `proto:port:process` entries; port or process may be `*`, e.g. `"udp:68:dhclient udp:*:tailscaled"`. Each entry hides sockets from the audit, so keep them narrow. |
| `DOCKER_PUBLIC_PORTS_OK` | empty | Docker ports allowed on all interfaces, e.g. `"80 443"`. Any other publicly published container port raises a warning, because Docker bypasses UFW. |
| `HEALTHCHECK_URL` | empty | URL pinged after every complete run, e.g. a [healthchecks.io](https://healthchecks.io) check with a 1-day period. Alerts you if a server stops reporting. |

**Servers installed before a setting existed** don't have that line in their file. They use the default shown above; to change it, add the line yourself, e.g. `echo 'LOGIN_ALERTS=yes' | sudo tee -a /etc/security-audit/audit.conf`.

Changing `IGNORE_LISTEN` changes what's tracked, so the next report shows a one-time change in `listening-ports`.

The Telegram token and chat ID are kept separately in `/etc/security-audit/telegram.env` (root only). The installer asks for them on first install; to change them later, edit that file.

## Update all servers

Improve the script in the repo, push, then on each server:

```bash
cd server-audit-kit && git pull && sudo ./install.sh
```

Re-running keeps the config, the Telegram token and the baseline.

## SSH login alerts

Off by default. To turn them on for a server, set `LOGIN_ALERTS=yes` in the server's `/etc/security-audit/audit.conf` (see [Settings](#settings)), then run `sudo ./install.sh --no-baseline`. The installer should print `==> Enabling SSH login alerts`. You then get a message like:

```
🔐 web-1: alice logged in from 203.0.113.7
publickey (ED25519 SHA256:ab12…) · 2026-12-19 20:41:02 UTC
```

A small service (`security-login-alert`) follows sshd's log; it doesn't change any system config. Every connection that logs in triggers an alert, including scp, sftp and git over SSH. Alerts are sent in the background, so logins are never delayed; if Telegram is unreachable at that moment the alert is lost (the failure is logged in `journalctl -u security-login-alert`). To turn them off, set `LOGIN_ALERTS=no` and re-run the installer.

## When you get a ⚠️

```bash
sudo cat /var/log/security-audit/latest.txt
sudo ls /var/log/security-audit/      # earlier runs
```

The top lists the changed sections, with `-` for what was there before and `+` for what's new. If you made the change yourself, it's expected, and the next run compares against the new state. If you didn't, investigate.

## Remove

```bash
sudo ./uninstall.sh           # keeps config and reports
sudo ./uninstall.sh --purge   # deletes everything, including the token
```
