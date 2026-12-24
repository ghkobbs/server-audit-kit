#!/usr/bin/env python3
"""server-audit-kit collector: one place that watches the whole fleet.

Each server POSTs its daily summary (latest.json) to /ingest. The collector then:
  - shows every server on a dashboard (/), also as JSON (/api/fleet)
  - alerts when a server stops reporting (missed check-in)
  - alerts on version drift and when kit files differ between servers on the same version
  - alerts when a server's baseline changes without an acknowledgement (tampering sign)
  - port-scans each server from outside and alerts on reachable ports not in PUBLIC_PORTS_OK
  - answers read-only Telegram bot commands (/status, /host NAME) from the configured chat

Standard library only (Python 3.8+). Config: /etc/security-collector/collector.conf (KEY=VALUE).
"""
import base64
import hmac
import html
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DEFAULTS = {
    "LISTEN": "127.0.0.1:8765",
    "STATE_DIR": "/var/lib/security-collector",
    "INGEST_TOKEN": "",
    "DASHBOARD_TOKEN": "",
    "TLS_CERT": "",
    "TLS_KEY": "",
    "TELEGRAM_BOT_TOKEN": "",
    "TELEGRAM_CHAT_ID": "",
    "BOT_COMMANDS": "no",
    "MISSED_HOURS": "26",
    "EXPECTED_VERSION": "",
    "SCAN": "yes",
    "SCAN_INTERVAL_HOURS": "6",
    "SCAN_TIMEOUT": "2",
    "SCAN_PORTS": "21 22 23 25 53 80 110 111 135 139 143 389 443 445 465 587 631 873 993 995 1433 1521 "
                  "2049 2375 2376 3000 3306 3389 4243 5000 5432 5601 5672 5900 5984 6379 6443 7001 8000 "
                  "8008 8080 8081 8086 8088 8443 8888 9000 9090 9092 9200 9300 10250 11211 15672 27017",
}
HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
MAX_BODY = 1024 * 1024
HISTORY_KEEP = 500


def load_config(path):
    cfg = dict(DEFAULTS)
    if path and os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def now():
    return int(time.time())


def age_text(seconds):
    if seconds is None:
        return "never"
    if seconds < 120:
        return f"{seconds}s ago"
    if seconds < 7200:
        return f"{seconds // 60}m ago"
    if seconds < 172800:
        return f"{seconds // 3600}h ago"
    return f"{seconds // 86400}d ago"


def is_public_bind(addr):
    return addr in ("0.0.0.0", "*", "[::]", "::", "")


class Collector:
    def __init__(self, cfg, sender=None):
        self.cfg = cfg
        self.state_dir = cfg["STATE_DIR"]
        self.hosts_dir = os.path.join(self.state_dir, "hosts")
        self.hist_dir = os.path.join(self.state_dir, "history")
        os.makedirs(self.hosts_dir, exist_ok=True)
        os.makedirs(self.hist_dir, exist_ok=True)
        self.alerts_path = os.path.join(self.state_dir, "alerts.json")
        self.lock = threading.RLock()
        self.sender = sender or self.telegram_send
        self.alerts = self._read_json(self.alerts_path, {})

    # ---------- storage ----------
    @staticmethod
    def _read_json(path, default):
        try:
            with open(path, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    @staticmethod
    def _write_json(path, data):
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, sort_keys=True)
        os.replace(tmp, path)

    def host_path(self, host):
        return os.path.join(self.hosts_dir, host + ".json")

    def hosts(self):
        out = {}
        for name in sorted(os.listdir(self.hosts_dir)):
            if name.endswith(".json"):
                rec = self._read_json(os.path.join(self.hosts_dir, name), None)
                if rec:
                    out[rec["host"]] = rec
        return out

    # ---------- alerts (deduplicated: sent when they start, and again when they clear) ----------
    def raise_alert(self, key, level, text):
        with self.lock:
            if key in self.alerts:
                return False
            self.alerts[key] = {"since": now(), "level": level, "text": text}
            self._write_json(self.alerts_path, self.alerts)
        self.sender(level, text)
        return True

    def clear_alert(self, key, text=None):
        with self.lock:
            if key not in self.alerts:
                return False
            del self.alerts[key]
            self._write_json(self.alerts_path, self.alerts)
        if text:
            self.sender("info", text)
        return True

    def clear_prefix(self, prefix, keep=()):
        for key in [k for k in self.alerts if k.startswith(prefix) and k not in keep]:
            self.clear_alert(key)

    def telegram_send(self, level, text, chat_id=None):
        token, chat = self.cfg["TELEGRAM_BOT_TOKEN"], chat_id or self.cfg["TELEGRAM_CHAT_ID"]
        if not token or not chat:
            print(f"[{level}] {text}", flush=True)
            return
        data = urllib.parse.urlencode({"chat_id": chat, "text": text[:4000]}).encode()
        try:
            urllib.request.urlopen(f"https://api.telegram.org/bot{token}/sendMessage", data, timeout=20).read()
        except Exception as e:  # noqa: BLE001 - never let a send failure stop the collector
            print(f"telegram send failed: {e}", file=sys.stderr, flush=True)

    # ---------- ingest ----------
    def ingest(self, report, remote_addr):
        host = report.get("host", "")
        if not isinstance(host, str) or not HOST_RE.match(host):
            raise ValueError("invalid or missing host")
        report = dict(report)
        report["received_at"] = now()
        report["remote_addr"] = remote_addr
        with self.lock:
            prev = self._read_json(self.host_path(host), None)
            if prev:
                report["scan"] = prev.get("scan")
            self.check_tamper(prev, report)
            self._write_json(self.host_path(host), report)
            line = {k: report.get(k) for k in ("epoch", "status", "level", "version", "kit_hash",
                                                "changed_sections", "baseline_sha256", "ack_seq")}
            line["warnings"] = len(report.get("warnings") or [])
            line["critical"] = len(report.get("critical") or [])
            hist = os.path.join(self.hist_dir, host + ".jsonl")
            with open(hist, "a", encoding="utf-8") as f:
                f.write(json.dumps(line) + "\n")
            with open(hist, encoding="utf-8") as f:
                lines = f.readlines()
            if len(lines) > HISTORY_KEEP:
                with open(hist, "w", encoding="utf-8") as f:
                    f.writelines(lines[-HISTORY_KEEP:])
        self.clear_alert(f"missed:{host}", f"✅ collector: {host} is reporting again")
        self.check_fleet()
        return host

    def check_tamper(self, prev, cur):
        """The baseline may only change on the first run, after an ack, after an upgrade, or (in
        auto mode) on a run that reported the changes. Anything else means someone rewrote it."""
        if not prev or cur.get("first_run") or not prev.get("baseline_sha256"):
            return
        if cur.get("baseline_sha256") == prev.get("baseline_sha256"):
            return
        if cur.get("ack_seq", 0) != prev.get("ack_seq", 0) or cur.get("version") != prev.get("version"):
            return
        if cur.get("ack_mode") == "auto" and cur.get("changed_sections"):
            return
        host = cur["host"]
        self.raise_alert(f"tamper:{host}:{cur.get('baseline_sha256', '')[:12]}", "critical",
                         f"🚨 collector: {host}'s audit baseline changed without an acknowledgement "
                         f"(possible tampering with the audit itself)")

    # ---------- fleet checks ----------
    def check_fleet(self):
        hosts = self.hosts()
        t = now()
        missed = int(float(self.cfg["MISSED_HOURS"]) * 3600)
        recent = {h: r for h, r in hosts.items() if t - r.get("received_at", 0) < 7 * 86400}
        for h, r in hosts.items():
            if t - r.get("received_at", 0) > missed:
                self.raise_alert(f"missed:{h}", "warn",
                                 f"⏰ collector: {h} has not reported for {age_text(t - r.get('received_at', 0))}")
        # Version drift: against EXPECTED_VERSION, or against the most common version.
        versions = Counter(r.get("version", "unknown") for r in recent.values())
        expected = self.cfg["EXPECTED_VERSION"] or (versions.most_common(1)[0][0] if versions else "")
        tie = len(versions) > 1 and not self.cfg["EXPECTED_VERSION"] and \
            versions.most_common(2)[0][1] == versions.most_common(2)[1][1]
        active = set()
        for h, r in recent.items():
            v = r.get("version", "unknown")
            if expected and v != expected and not tie:
                key = f"drift:{h}:{v}"
                active.add(key)
                self.raise_alert(key, "warn", f"📦 collector: {h} runs server-audit-kit {v}, the fleet runs {expected}")
        self.clear_prefix("drift:", keep=active)
        # Kit files that differ between servers on the same version.
        active = set()
        by_version = {}
        for h, r in recent.items():
            if r.get("kit_hash"):
                by_version.setdefault(r.get("version"), {})[h] = r["kit_hash"]
        for v, members in by_version.items():
            counts = Counter(members.values())
            if len(counts) < 2:
                continue
            top, n = counts.most_common(1)[0]
            unique_majority = n > len(members) / 2
            for h, kh in members.items():
                if unique_majority and kh == top:
                    continue
                key = f"kit:{h}:{kh}"
                active.add(key)
                self.raise_alert(key, "critical",
                                 f"🚨 collector: {h}'s server-audit-kit files differ from other servers on {v}")
        self.clear_prefix("kit:", keep=active)

    def odd_ports(self, hosts):
        """Publicly bound TCP ports that only one of 3+ servers has (shown on the dashboard)."""
        if len(hosts) < 3:
            return {}
        per_host = {h: {(p.get("proto"), p.get("port")) for p in r.get("listening") or []
                        if is_public_bind(p.get("addr", ""))} for h, r in hosts.items()}
        counts = Counter(x for s in per_host.values() for x in s)
        return {h: sorted(f"{proto}/{port}" for proto, port in s if counts[(proto, port)] == 1)
                for h, s in per_host.items()}

    # ---------- external port scan ----------
    def scan_target(self, rec):
        return rec.get("public_address") or rec.get("remote_addr")

    def scan_host(self, rec, connect=None):
        addr = self.scan_target(rec)
        if not addr:
            return None
        ports = {int(p) for p in self.cfg["SCAN_PORTS"].split() if p.isdigit()}
        for p in rec.get("listening") or []:
            if p.get("proto") == "tcp" and isinstance(p.get("port"), int) and is_public_bind(p.get("addr", "")):
                ports.add(p["port"])
        timeout = float(self.cfg["SCAN_TIMEOUT"])

        def probe(port):
            try:
                with socket.create_connection((addr, port), timeout=timeout):
                    return port
            except OSError:
                return None
        connect = connect or probe
        with ThreadPoolExecutor(max_workers=32) as pool:
            open_ports = sorted(p for p in pool.map(connect, sorted(ports)) if p)
        return {"time": now(), "address": addr, "open": open_ports}

    def scan_all(self, connect=None):
        for h, rec in self.hosts().items():
            res = self.scan_host(rec, connect)
            if res is None:
                continue
            with self.lock:
                cur = self._read_json(self.host_path(h), rec)
                cur["scan"] = res
                self._write_json(self.host_path(h), cur)
            ok = {int(p) for p in rec.get("public_ports_ok") or [] if str(p).isdigit()}
            active = set()
            for port in res["open"]:
                if port not in ok:
                    key = f"exposed:{h}:{port}"
                    active.add(key)
                    self.raise_alert(key, "warn", f"🌐 collector: {h} port {port} is reachable from outside "
                                                  f"(not in its PUBLIC_PORTS_OK)")
            for key in [k for k in self.alerts if k.startswith(f"exposed:{h}:") and k not in active]:
                self.clear_alert(key, f"✅ collector: {h} port {key.rsplit(':', 1)[1]} is no longer reachable")

    # ---------- views ----------
    def fleet(self):
        hosts = self.hosts()
        odd = self.odd_ports(hosts)
        t = now()
        rows = []
        for h, r in hosts.items():
            rows.append({
                "host": h, "status": r.get("status"), "level": r.get("level"),
                "age": t - r.get("received_at", t), "version": r.get("version"), "kit_hash": r.get("kit_hash"),
                "warnings": r.get("warnings") or [], "critical": r.get("critical") or [],
                "changed_sections": r.get("changed_sections") or [], "stats": r.get("stats") or {},
                "scan": r.get("scan"), "odd_ports": odd.get(h, []),
                "alerts": [a["text"] for k, a in self.alerts.items() if k.split(":")[1:2] == [h]],
            })
        return {"generated": t, "hosts": rows,
                "alerts": [dict(key=k, **a) for k, a in sorted(self.alerts.items())]}

    def status_text(self):
        f = self.fleet()
        if not f["hosts"]:
            return "No servers have reported yet."
        icon = {"critical": "🚨", "warn": "⚠️", "info": "✅"}
        lines = [f"Fleet: {len(f['hosts'])} server(s), {len(f['alerts'])} open collector alert(s)"]
        for r in f["hosts"]:
            lines.append(f"{icon.get(r['level'], '❔')} {r['host']}: {r['status']} · {age_text(r['age'])}")
        return "\n".join(lines)

    def host_text(self, name):
        r = self._read_json(self.host_path(name), None) if HOST_RE.match(name or "") else None
        if not r:
            return f"Unknown server: {name}"
        s = r.get("stats") or {}
        lines = [f"{r['host']} · {r.get('status')}", f"version {r.get('version')} ({r.get('kit_hash') or 'no manifest'})",
                 f"reported {age_text(now() - r.get('received_at', now()))}"]
        lines += [f"🚨 {w}" for w in r.get("critical") or []]
        lines += [f"• {w}" for w in r.get("warnings") or []]
        lines.append(f"24h: {s.get('logins', 0)} logins, {s.get('failed', 0)} failed · "
                     f"updates {s.get('updates', 0)} ({s.get('security_updates', 0)} security) · disk {s.get('disk_pct')}%")
        if r.get("scan"):
            lines.append(f"open from outside: {', '.join(map(str, r['scan']['open'])) or 'none'}")
        return "\n".join(lines)

    def dashboard_html(self):
        f = self.fleet()
        esc = html.escape
        badge = {"critical": "crit", "warn": "warn", "info": "ok"}
        rows = []
        for r in f["hosts"]:
            stale = r["age"] > float(self.cfg["MISSED_HOURS"]) * 3600
            items = "".join(f"<li class=crit>{esc(w)}</li>" for w in r["critical"])
            items += "".join(f"<li>{esc(w)}</li>" for w in r["warnings"])
            items += "".join(f"<li class=alert>{esc(a)}</li>" for a in r["alerts"])
            scan = r.get("scan")
            scan_txt = (", ".join(map(str, scan["open"])) or "none") if scan else "not scanned"
            s = r["stats"]
            rows.append(
                f"<tr><td><b>{esc(r['host'])}</b><div class=sub>{esc(r['version'] or '')}"
                f" · {esc((r['kit_hash'] or '')[:8])}</div></td>"
                f"<td><span class='b {badge.get(r['level'], 'warn')}'>{esc(r['status'] or '')}</span>"
                f"{'<ul>' + items + '</ul>' if items else ''}</td>"
                f"<td class={'stale' if stale else ''}>{esc(age_text(r['age']))}</td>"
                f"<td>{s.get('logins', 0)} / {s.get('failed', 0)}</td>"
                f"<td>{s.get('updates', 0)} ({s.get('security_updates', 0)})</td>"
                f"<td>{s.get('disk_pct', '')}%</td>"
                f"<td>{esc(scan_txt)}</td><td>{esc(', '.join(r['odd_ports'])) or '—'}</td></tr>")
        body = "".join(rows) or "<tr><td colspan=8>No servers have reported yet.</td></tr>"
        return f"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1"><meta http-equiv=refresh content=60>
<title>Fleet security</title><style>
:root{{--bg:#f7f7f5;--fg:#1d1d1b;--mut:#6b6b66;--line:#e2e2dc;--card:#fff;--ok:#1f7a4d;--warn:#a15c00;--crit:#b42318}}
@media (prefers-color-scheme:dark){{:root{{--bg:#151514;--fg:#ececea;--mut:#9a9a94;--line:#2c2c2a;--card:#1d1d1b;
--ok:#4cc38a;--warn:#f0a840;--crit:#ff6b5b}}}}
body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}}
main{{max-width:1200px;margin:0 auto;padding:24px 16px}} h1{{font-size:20px;margin:0 0 4px}}
.sub{{color:var(--mut);font-size:12px}} .wrap{{overflow-x:auto;background:var(--card);border:1px solid var(--line);border-radius:10px;margin-top:16px}}
table{{border-collapse:collapse;width:100%;min-width:820px}} th,td{{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{font-size:12px;color:var(--mut);font-weight:600}} ul{{margin:6px 0 0;padding-left:18px}} li.crit{{color:var(--crit)}} li.alert{{color:var(--warn)}}
.b{{display:inline-block;padding:1px 8px;border-radius:99px;font-size:12px;border:1px solid currentColor}}
.ok{{color:var(--ok)}} .warn{{color:var(--warn)}} .crit{{color:var(--crit)}} .stale{{color:var(--crit);font-weight:600}}
</style></head><body><main><h1>Fleet security</h1>
<div class=sub>{len(f['hosts'])} server(s) · {len(f['alerts'])} open collector alert(s) · refreshes every minute</div>
<div class=wrap><table><thead><tr><th>Server</th><th>Status</th><th>Reported</th><th>Logins / failed (24h)</th>
<th>Updates (security)</th><th>Disk</th><th>Open from outside</th><th>Ports only this server has</th></tr></thead>
<tbody>{body}</tbody></table></div></main></body></html>"""

    # ---------- Telegram bot commands (read-only) ----------
    def handle_command(self, chat_id, text):
        if str(chat_id) != str(self.cfg["TELEGRAM_CHAT_ID"]):
            return None
        parts = (text or "").strip().split()
        if not parts or not parts[0].startswith("/"):
            return None
        cmd = parts[0].split("@")[0].lower()
        if cmd == "/status":
            return self.status_text()
        if cmd == "/host":
            return self.host_text(parts[1]) if len(parts) > 1 else "Usage: /host NAME"
        if cmd == "/alerts":
            return "\n".join(f"{a['text']}" for a in self.alerts.values()) or "No open collector alerts."
        return "Commands: /status, /host NAME, /alerts"

    def bot_loop(self, stop):
        token = self.cfg["TELEGRAM_BOT_TOKEN"]
        offset = 0
        while not stop.is_set():
            try:
                url = f"https://api.telegram.org/bot{token}/getUpdates?timeout=50&offset={offset}"
                data = json.load(urllib.request.urlopen(url, timeout=60))
                for upd in data.get("result", []):
                    offset = upd["update_id"] + 1
                    msg = upd.get("message") or {}
                    reply = self.handle_command((msg.get("chat") or {}).get("id"), msg.get("text"))
                    if reply:
                        self.telegram_send("info", reply, chat_id=msg["chat"]["id"])
            except Exception as e:  # noqa: BLE001
                print(f"bot polling error: {e}", file=sys.stderr, flush=True)
                stop.wait(30)


def make_handler(col):
    cfg = col.cfg

    class Handler(BaseHTTPRequestHandler):
        server_version = "security-collector"

        def log_message(self, fmt, *args):
            sys.stderr.write("%s %s\n" % (self.address_string(), fmt % args))

        def _send(self, code, body, ctype="text/plain; charset=utf-8", headers=None):
            data = body.encode() if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _dashboard_allowed(self):
            token = cfg["DASHBOARD_TOKEN"]
            if not token:
                return self.client_address[0] in ("127.0.0.1", "::1")
            auth = self.headers.get("Authorization", "")
            if auth.startswith("Basic "):
                try:
                    _, _, pw = base64.b64decode(auth[6:]).decode().partition(":")
                    return hmac.compare_digest(pw, token)
                except (ValueError, UnicodeDecodeError):
                    return False
            return False

        def do_GET(self):
            path = self.path.split("?")[0]
            if path == "/healthz":
                return self._send(200, "ok\n")
            if path not in ("/", "/api/fleet"):
                return self._send(404, "not found\n")
            if not self._dashboard_allowed():
                return self._send(401, "authentication required\n",
                                  headers={"WWW-Authenticate": 'Basic realm="security-collector"'})
            if path == "/api/fleet":
                return self._send(200, json.dumps(col.fleet(), indent=1), "application/json")
            return self._send(200, col.dashboard_html(), "text/html; charset=utf-8",
                              {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})

        def do_POST(self):
            if self.path.split("?")[0] != "/ingest":
                return self._send(404, "not found\n")
            token = cfg["INGEST_TOKEN"]
            auth = self.headers.get("Authorization", "")
            if not token or not hmac.compare_digest(auth, f"Bearer {token}"):
                return self._send(401, "bad token\n")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._send(400, "bad length\n")
            if length <= 0 or length > MAX_BODY:
                return self._send(413, "body too large\n")
            try:
                report = json.loads(self.rfile.read(length))
                host = col.ingest(report, self.client_address[0])
            except (ValueError, TypeError, AttributeError) as e:
                return self._send(400, f"bad report: {e}\n")
            return self._send(200, f"ok {host}\n")

    return Handler


def main():
    cfg = load_config(os.environ.get("COLLECTOR_CONF", "/etc/security-collector/collector.conf"))
    if not cfg["INGEST_TOKEN"]:
        sys.exit("INGEST_TOKEN is not set in collector.conf")
    col = Collector(cfg)
    host, _, port = cfg["LISTEN"].rpartition(":")
    srv = ThreadingHTTPServer((host.strip("[]") or "0.0.0.0", int(port)), make_handler(col))
    if cfg["TLS_CERT"] and cfg["TLS_KEY"]:
        import ssl
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cfg["TLS_CERT"], cfg["TLS_KEY"])
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    elif host not in ("127.0.0.1", "localhost", "::1", "[::1]"):
        print("warning: listening without TLS on a non-loopback address; use TLS_CERT/TLS_KEY, "
              "a reverse proxy, or a private network (WireGuard/Tailscale)", file=sys.stderr, flush=True)
    stop = threading.Event()

    def periodic():
        last_scan = 0
        interval = float(cfg["SCAN_INTERVAL_HOURS"]) * 3600
        while not stop.is_set():
            try:
                col.check_fleet()
                if cfg["SCAN"] == "yes" and now() - last_scan >= interval:
                    col.scan_all()
                    last_scan = now()
            except Exception as e:  # noqa: BLE001
                print(f"periodic check failed: {e}", file=sys.stderr, flush=True)
            stop.wait(300)
    threading.Thread(target=periodic, daemon=True).start()
    if cfg["BOT_COMMANDS"] == "yes" and cfg["TELEGRAM_BOT_TOKEN"] and cfg["TELEGRAM_CHAT_ID"]:
        threading.Thread(target=col.bot_loop, args=(stop,), daemon=True).start()
    print(f"security-collector listening on {cfg['LISTEN']}", flush=True)
    try:
        srv.serve_forever()
    finally:
        stop.set()


if __name__ == "__main__":
    main()
