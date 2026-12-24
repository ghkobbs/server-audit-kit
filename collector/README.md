# Collector: one dashboard for the whole fleet

The collector is a small service, written in standard-library Python, that runs on **one** server. Every server sends it its daily summary, and it watches the fleet as a whole:

| Check | Alert |
|---|---|
| A server hasn't reported for `MISSED_HOURS` (26 by default) | ⏰ `web-2 has not reported for 1d ago`. This is a dead-man's switch for the whole fleet. |
| A server runs a different kit version than the rest (or than `EXPECTED_VERSION`) | 📦 version drift |
| Servers on the same version have different kit file hashes | 🚨 someone changed the audit itself |
| A server's baseline changed with no acknowledgement, upgrade or reported change | 🚨 possible tampering with the audit's state |
| A port is reachable from the collector but not in that server's `PUBLIC_PORTS_OK` | 🌐 exposed port, checked from outside. This catches Docker ports that bypass UFW. |

Alerts are sent once when they start, and again when they clear. The dashboard also shows ports that only one server has, when there are three or more servers.

## Install

On the server that will host it (Python 3.8+):

```bash
cd server-audit-kit
sudo collector/install-collector.sh
```

The installer creates a `security-collector` system user and a hardened systemd service. It writes `/etc/security-collector/collector.conf` with new random tokens, and prints:
- the dashboard password
- the two lines to add to every server's `/etc/security-audit/notify.env`:

```bash
COLLECTOR_URL=https://collector.example:8765
COLLECTOR_TOKEN=<printed by the installer>
```

If the collector's server already runs the audit kit, the installer reuses its Telegram settings.

## Reaching it safely

By default it listens on `127.0.0.1:8765` only. Choose one of:

- **Private network (recommended):** WireGuard, Tailscale or a cloud VPC. Set `LISTEN=<private-ip>:8765`, and allow that port in UFW from the private range only.
- **Internet with TLS:** set `TLS_CERT` and `TLS_KEY`, for example a Let's Encrypt certificate that the `security-collector` user can read. Or put it behind Caddy or nginx. Reports carry ports and status, so don't send them over plain HTTP on the internet.

To view the dashboard over an SSH tunnel, without exposing it at all: `ssh -L 8765:127.0.0.1:8765 collector-host`, then open http://localhost:8765. Log in with any user name and the dashboard password. `/api/fleet` returns the same data as JSON.

## Port scan

Every `SCAN_INTERVAL_HOURS` hours (6 by default), the collector tries TCP connections to each server. It tries two sets of ports:
- the ports in `SCAN_PORTS` (common services), and
- every port the server reports listening on all interfaces.

It scans the server's `PUBLIC_ADDRESS` from its `audit.conf`, or else the address its report came from. If the reports arrive over a private network, set `PUBLIC_ADDRESS` so the scan tests the internet-facing address. Only scan servers you run.

## Telegram commands

Set `BOT_COMMANDS=yes` and the collector answers these, from `TELEGRAM_CHAT_ID` only:

| Command | Answer |
|---|---|
| `/status` | One line per server |
| `/host NAME` | That server's warnings, activity, version and scan result |
| `/alerts` | Open collector alerts |

All commands are read-only. Telegram allows only one program to read a bot's commands, so turn this on for one collector only.

## Operating it

```bash
sudo systemctl status security-collector
sudo journalctl -u security-collector -f
sudoedit /etc/security-collector/collector.conf && sudo systemctl restart security-collector
```

Its data lives in `/var/lib/security-collector`:
- `hosts/<name>.json`: the latest report from each server
- `history/<name>.jsonl`: the last 500 reports from each server
- `alerts.json`: the open alerts

Deleting a host's files removes that server from the dashboard.
