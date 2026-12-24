"""Unit tests for collector/security-collector.py (standard library only).

    python3 -m unittest discover -s tests -p 'test_*.py' -v
"""
import base64
import importlib.util
import json
import os
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("collector", os.path.join(HERE, "..", "collector", "security-collector.py"))
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


def report(host, **kw):
    r = {"schema": 1, "host": host, "version": "2.0.0", "kit_hash": "aaaa", "status": "OK, no changes",
         "level": "info", "first_run": False, "ack_mode": "manual", "changed_sections": [],
         "warnings": [], "critical": [], "stats": {"logins": 1}, "listening": [],
         "public_ports_ok": ["22"], "baseline_sha256": "b1", "ack_seq": 0}
    r.update(kw)
    return r


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.sent = []
        cfg = dict(collector.DEFAULTS, STATE_DIR=self.tmp.name, INGEST_TOKEN="tok", DASHBOARD_TOKEN="dash",
                   TELEGRAM_CHAT_ID="42")
        self.col = collector.Collector(cfg, sender=lambda level, text: self.sent.append((level, text)))

    def tearDown(self):
        self.tmp.cleanup()

    def texts(self):
        return "\n".join(t for _, t in self.sent)


class IngestTests(Base):
    def test_rejects_bad_host(self):
        for bad in ("", "../etc", "a b", "x" * 65, None):
            r = report("ok")
            r["host"] = bad
            with self.assertRaises(ValueError):
                self.col.ingest(r, "10.0.0.1")

    def test_stores_and_lists(self):
        self.col.ingest(report("web-1"), "10.0.0.1")
        self.assertIn("web-1", self.col.hosts())
        self.assertEqual(self.col.fleet()["hosts"][0]["host"], "web-1")

    def test_baseline_change_without_ack_is_tamper(self):
        self.col.ingest(report("web-1"), "10.0.0.1")
        self.col.ingest(report("web-1", baseline_sha256="b2"), "10.0.0.1")
        self.assertIn("baseline changed without an acknowledgement", self.texts())

    def test_baseline_change_with_ack_is_fine(self):
        self.col.ingest(report("web-1"), "10.0.0.1")
        self.col.ingest(report("web-1", baseline_sha256="b2", ack_seq=1), "10.0.0.1")
        self.col.ingest(report("web-2"), "10.0.0.2")
        self.col.ingest(report("web-2", baseline_sha256="b9", ack_mode="auto", changed_sections=["sshd"]), "10.0.0.2")
        self.col.ingest(report("web-3"), "10.0.0.3")
        self.col.ingest(report("web-3", baseline_sha256="b7", version="2.1.0"), "10.0.0.3")
        self.assertNotIn("tamper", self.texts())

    def test_missed_checkin_alerts_once_and_clears(self):
        self.col.ingest(report("web-1"), "10.0.0.1")
        path = self.col.host_path("web-1")
        with open(path, encoding="utf-8") as f:
            rec = json.load(f)
        rec["received_at"] -= 30 * 3600
        with open(path, "w", encoding="utf-8") as f:
            json.dump(rec, f)
        self.col.check_fleet()
        self.col.check_fleet()
        self.assertEqual(self.texts().count("has not reported"), 1)
        self.col.ingest(report("web-1"), "10.0.0.1")
        self.assertIn("reporting again", self.texts())


class FleetTests(Base):
    def test_version_drift(self):
        for h in ("a", "b"):
            self.col.ingest(report(h), "10.0.0.1")
        self.col.ingest(report("c", version="1.9.0"), "10.0.0.3")
        self.assertIn("c runs server-audit-kit 1.9.0, the fleet runs 2.0.0", self.texts())

    def test_kit_hash_mismatch(self):
        for h in ("a", "b"):
            self.col.ingest(report(h), "10.0.0.1")
        self.col.ingest(report("c", kit_hash="evil"), "10.0.0.3")
        self.assertIn("c's server-audit-kit files differ", self.texts())
        self.assertNotIn("a's server-audit-kit", self.texts())

    def test_odd_ports(self):
        lst = [{"proto": "tcp", "addr": "0.0.0.0", "port": 22, "process": "sshd"}]
        for h in ("a", "b"):
            self.col.ingest(report(h, listening=lst), "10.0.0.1")
        self.col.ingest(report("c", listening=lst + [{"proto": "tcp", "addr": "0.0.0.0", "port": 6379}]), "10.0.0.3")
        odd = {r["host"]: r["odd_ports"] for r in self.col.fleet()["hosts"]}
        self.assertEqual(odd["c"], ["tcp/6379"])
        self.assertEqual(odd["a"], [])


class ScanTests(Base):
    def test_scan_alerts_on_unexpected_open_port_and_clears(self):
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen()
        port = srv.getsockname()[1]
        self.col.cfg["SCAN_PORTS"] = ""
        self.col.ingest(report("web-1", public_address="127.0.0.1",
                               listening=[{"proto": "tcp", "addr": "0.0.0.0", "port": port}]), "203.0.113.5")
        self.col.scan_all()
        self.assertIn(f"web-1 port {port} is reachable from outside", self.texts())
        self.assertEqual(self.col.hosts()["web-1"]["scan"]["open"], [port])
        srv.close()
        self.col.scan_all()
        self.assertIn(f"web-1 port {port} is no longer reachable", self.texts())

    def test_allowed_port_not_alerted(self):
        self.col.ingest(report("web-1", public_ports_ok=["22", "443"]), "203.0.113.5")
        self.col.scan_all(connect=lambda p: p if p in (22, 443) else None)
        self.assertNotIn("reachable from outside", self.texts())


class ViewTests(Base):
    def test_dashboard_escapes_html(self):
        self.col.ingest(report("web-1", warnings=["<script>alert(1)</script>"]), "10.0.0.1")
        page = self.col.dashboard_html()
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)

    def test_bot_commands_only_for_configured_chat(self):
        self.col.ingest(report("web-1"), "10.0.0.1")
        self.assertIsNone(self.col.handle_command(999, "/status"))
        self.assertIn("web-1", self.col.handle_command(42, "/status"))
        self.assertIn("version 2.0.0", self.col.handle_command("42", "/host web-1"))
        self.assertIn("Unknown server", self.col.handle_command(42, "/host ../../etc/passwd"))
        self.assertIn("Commands:", self.col.handle_command(42, "/nope"))


class HttpTests(Base):
    def setUp(self):
        super().setUp()
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), collector.make_handler(self.col))
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def tearDown(self):
        self.srv.shutdown()
        super().tearDown()

    def req(self, path, data=None, headers=None):
        r = urllib.request.Request(self.url + path, data=data, headers=headers or {})
        try:
            with urllib.request.urlopen(r, timeout=5) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_ingest_requires_token(self):
        body = json.dumps(report("web-1")).encode()
        self.assertEqual(self.req("/ingest", body, {"Authorization": "Bearer wrong"})[0], 401)
        self.assertEqual(self.req("/ingest", body, {"Authorization": "Bearer tok"})[0], 200)
        self.assertEqual(self.req("/ingest", b"{not json", {"Authorization": "Bearer tok"})[0], 400)

    def test_dashboard_requires_password(self):
        self.assertEqual(self.req("/")[0], 401)
        auth = "Basic " + base64.b64encode(b"me:dash").decode()
        code, page = self.req("/", headers={"Authorization": auth})
        self.assertEqual(code, 200)
        self.assertIn("Fleet security", page)
        self.assertEqual(self.req("/api/fleet", headers={"Authorization": auth})[0], 200)
        self.assertEqual(self.req("/healthz")[0], 200)


if __name__ == "__main__":
    unittest.main()
