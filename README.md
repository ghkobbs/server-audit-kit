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

Optional per-server settings live in `/etc/security-audit/audit.conf`: a display name, files that must exist, UFW/fail2ban requirements, listening sockets to ignore, allowed public Docker ports and a healthcheck URL. See `src/audit.conf.example` for new options; existing servers keep their file and use the defaults. The installer creates this file once and never overwrites it.

## Update all servers

Improve the script in the repo, push, then on each server:

```bash
cd server-audit-kit && git pull && sudo ./install.sh
```

Re-running keeps the config, the Telegram token and the baseline.

## SSH login alerts

Off by default. To turn them on for a server, set `LOGIN_ALERTS=yes` in `/etc/security-audit/audit.conf` (add the line if your file is older than this option), then run `sudo ./install.sh`. You then get a message like:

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
