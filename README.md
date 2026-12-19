# server-audit-kit

A daily, read-only security audit for Ubuntu/Debian servers. Each server checks itself every morning, compares the result with the previous day, and sends a short Telegram summary. Full reports stay on the server.

It **never changes the system**. It only writes its own report and state files.

## What you get

- **Telegram, around 07:00 UTC daily:** ✅ `OK, no changes` or ⚠️ with what changed or what's wrong. The message never contains IPs, keys or the details of a change.
- **At SSH login:** one status line pointing to today's report.
- **Full report:** `/var/log/security-audit/YYYY-MM-DD.txt`, kept 30 days.

**Tracked for changes:** SSH config, firewall rules, listening ports, users with shells or UID 0, sudo group and sudoers files, SSH authorized keys, cron jobs and timers, enabled services, SUID binaries, `/etc/ld.so.preload`, required files, Docker containers and mounts.

**Always warned about:** root or password SSH login enabled, UFW or fail2ban down, a fail2ban sshd jail that watches the wrong log, sudoers errors, missing required files, reboot required, failed services, disk nearly full, unattended-upgrades disabled, security updates pending.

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

Optional per-server settings live in `/etc/security-audit/audit.conf`: a display name, files that must exist, and UFW/fail2ban requirements. The installer creates this file once and never overwrites it.

## Update all servers

Improve the script in the repo, push, then on each server:

```bash
cd server-audit-kit && git pull && sudo ./install.sh
```

Re-running keeps the config, the Telegram token and the baseline.

## When you get a ⚠️

```bash
sudo cat /var/log/security-audit/$(date -u +%F).txt
```

The top lists the changed sections, with `-` for what was there before and `+` for what's new. If you made the change yourself, it's expected, and tomorrow's report compares against the new state. If you didn't, investigate.

## Remove

```bash
sudo ./uninstall.sh           # keeps config and reports
sudo ./uninstall.sh --purge   # deletes everything, including the token
```
