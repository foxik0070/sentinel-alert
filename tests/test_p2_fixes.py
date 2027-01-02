"""Playbook block reaches the log, geoblock order, database viewer rows, devices with more addresses, watchlist and
switch input, long pages, spike on a quiet instance, PiHole thread, proxy 24 h totals, what the service worker keeps."""
import asyncio
import http.server
import pathlib
import re
import sqlite3
import threading

import pytest
from fastapi.testclient import TestClient

import alerts
import app as app_module
import app_core
import pihole
import proxy_monitor
import runtime
import scanner
import service_checks

ROOT = pathlib.Path(__file__).resolve().parent.parent


@pytest.fixture
def admin(tmp_path, monkeypatch):
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(app_module, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    with TestClient(app_module.app) as client:
        client.cookies.set(app_module._AUTH_COOKIE, app_module._make_token("a"))
        yield client


def test_proxy_history_is_pruned(monkeypatch):
    monkeypatch.setattr(app_module, "_proxy_attack_history", app_module._proxy_attack_history.__class__())
    app_module._remember_proxy_attack({"ts": "2000-01-01T00:00:00"})
    app_module._remember_proxy_attack({"ts": "2999-01-01T00:00:00"})
    assert [e["ts"] for e in app_module._proxy_attack_history] == ["2999-01-01T00:00:00"]


@pytest.mark.asyncio
async def test_a_playbook_block_is_announced(monkeypatch):
    said = []

    async def tell(*a):
        said.append(a)

    monkeypatch.setattr(runtime.conf, "router_blocking", lambda: True)
    monkeypatch.setattr(runtime.conf, "MODE_TYPE", "home")
    monkeypatch.setattr(runtime.mikrotik, "block_ip", lambda *a: (True, ""))
    monkeypatch.setattr(runtime, "_notify_block", tell)
    monkeypatch.setattr(runtime, "_audit", lambda *a: None)
    monkeypatch.setattr(app_core, "_loop", asyncio.get_running_loop())
    runtime.playbook_block("8.8.4.4", "playbook:x")
    for _ in range(100):
        if said:
            break
        await asyncio.sleep(0.02)
    assert said == [("8.8.4.4", "playbook:x", "4w")]


def test_geoblock_takes_the_most_active_and_says_how_many(admin, monkeypatch):
    import routes.firewall as fw
    got = []
    monkeypatch.setattr(fw.conf, "router_blocking", lambda: True)
    monkeypatch.setattr(fw.mikrotik, "block_ips_batch", lambda ips, *a: (got.extend(ips) or len(ips), ""))
    conn = sqlite3.connect(app_module.DB_PATH)
    conn.execute("DELETE FROM attacks WHERE country = 'Testland'")
    for ip, n in (("8.8.8.1", 1), ("8.8.8.2", 5), ("8.8.8.3", 3)):
        conn.executemany("INSERT INTO attacks (ts, src_ip, country) VALUES (strftime('%Y-%m-%dT%H:%M:%S','now','localtime'), ?, 'Testland')",
                         [(ip,)] * n)
    conn.commit()
    conn.close()
    r = admin.post("/api/geoblock/apply", json={"countries": ["Testland"], "limit": 2}).json()
    assert got == ["8.8.8.2", "8.8.8.3"] and r["total"] == 3 and r["blocked"] == 2


def test_deleting_one_session_keeps_the_others(admin):
    conn = sqlite3.connect(app_module.DB_PATH)
    conn.execute("DELETE FROM active_users")
    for node in ("a", "b"):
        conn.execute("INSERT INTO active_users (username, ip, node) VALUES ('u', '192.0.2.1', ?)", (node,))
    conn.commit()
    conn.close()
    first = admin.get("/api/db/active_users").json()
    assert first["pk"] == "rowid"
    r = admin.request("DELETE", "/api/db/active_users", json=[first["rows"][0]["rowid"]]).json()
    assert r["deleted"] == 1 and admin.get("/api/db/active_users").json()["total"] == 1


def test_one_device_per_mac_keeps_the_recorded_address(tmp_path, monkeypatch):
    db = str(tmp_path / "d.db")
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE devices (mac TEXT, ip TEXT)")
    conn.execute("INSERT INTO devices VALUES ('aa:bb', '192.0.2.2')")
    conn.commit()
    conn.close()
    monkeypatch.setattr(scanner, "DB_PATH", db)
    seen = [("192.0.2.1", "aa:bb", "v"), ("192.0.2.2", "aa:bb", "v"), ("192.0.2.3", "cc:dd", "v")]
    assert [s[0] for s in scanner._one_per_mac(seen)] == ["192.0.2.2", "192.0.2.3"]


@pytest.mark.parametrize("entry,ok", [("192.0.2.1", True), ("2001:db8::/32", True), ("192.0.2.", True),
                                      ("192.0.2", False), ("example.org", False), ("999.", False), ("1.2.3.4.", False)])
def test_watchlist_entries(entry, ok):
    assert alerts.valid_entry(entry) is ok


def test_bad_input_is_refused(admin):
    assert admin.post("/api/watchlist", json={"ip": "nonsense"}).status_code == 400
    for ports in ("many", 0, 100000):
        assert admin.post("/api/virtual-switch", json={"ports": ports}).status_code == 400


def test_a_text_far_down_a_page_is_found():
    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"x" * 100_000 + b"needle"
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        svc = {"id": "s", "type": "http", "target": f"http://127.0.0.1:{srv.server_port}", "expected_text": "needle"}
        assert asyncio.run(service_checks._check_http(svc))["up"] is True
    finally:
        srv.shutdown()


def test_the_spike_needs_no_minimum_average():
    assert "baseline >= 1" not in (ROOT / "app.py").read_text()


def test_pihole_survives_an_unexpected_answer(monkeypatch):
    monkeypatch.setattr(pihole, "_hosts", ["pi.example.org"])
    monkeypatch.setitem(pihole.data_store, "instances", {})
    monkeypatch.setattr(pihole, "_fetch_host", lambda h: [].get("x"))
    pihole._poll_once()
    assert pihole.data_store["instances"]["pi.example.org"]["connected"] is False


def test_proxy_totals_cover_the_day_and_forget_older(monkeypatch):
    monkeypatch.setattr(proxy_monitor, "_hours", {})
    monkeypatch.setattr(proxy_monitor, "_total", {"domains": {}, "ips": {}})
    now = 1_800_000_000
    monkeypatch.setattr(proxy_monitor.time, "time", lambda: now)
    for _ in range(6000):
        proxy_monitor._count_24h("a.example.org", "8.8.8.8", 1, 2, now)
    proxy_monitor._count_24h("b.example.org", "192.168.0.1", 1, 1, now - 30 * 3600)
    proxy_monitor._recompute_24h()
    assert proxy_monitor.data_store["top_ips"] == {"8.8.8.8": {"tx": 6000, "rx": 12000, "hits": 6000}}
    assert proxy_monitor.data_store["domain_stats"] == {"a.example.org": {"ext": 6000, "int": 0}}


def test_the_service_worker_keeps_only_the_shell():
    sw = (ROOT / "static" / "sw.js").read_text()
    assert "SHELL.includes(url.pathname)" in sw and "caches.match('/')" not in sw
    for path in re.findall(r"'(/[^']*)'", sw.split("const SHELL = [")[1].split("]")[0]):
        assert not path.startswith(("/api", "/feed", "/metrics"))
