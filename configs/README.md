# Per-server configs

Put a server's settings here to manage them from the repo instead of editing each server.

- `configs/<name>.conf` holds one server's settings. `<name>` is the server's short hostname
  (`hostname -s`), or the name you pass with `sudo ./install.sh --config <name>`.
- `configs/common.conf` (optional) holds settings shared by every managed server. It is loaded first,
  so a server's own file can override it.

When `configs/<name>.conf` exists, `install.sh` builds `/etc/security-audit/audit.conf` from
`common.conf` + `<name>.conf` on every run, and keeps the previous copy as `audit.conf.bak`.
The installed file starts with a `MANAGED` header, so nobody edits it on the server by mistake.
Servers without a file here keep their own `audit.conf`, which the installer never touches.

Use the same `KEY=value` lines as [`src/audit.conf.example`](../src/audit.conf.example), for example:

```bash
# configs/common.conf
QUIET_HOURS="22-07"
LOGIN_ALERTS=yes
FILE_WATCH=yes

# configs/web-1.conf
SERVER_LABEL="web-1 (prod)"
DOCKER_PUBLIC_PORTS_OK="80 443"
PUBLIC_PORTS_OK="22 80 443"
WEB_ROOTS="/var/www"
```

Then, on the server: `cd ~/server-audit-kit && git pull && sudo ./install.sh`.

Never put secrets here. Tokens and webhook URLs belong in `/etc/security-audit/telegram.env` and
`/etc/security-audit/notify.env` on each server; `.gitignore` excludes `*.env`.
