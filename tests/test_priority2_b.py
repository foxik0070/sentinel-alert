"""Improvements: kept sessions, alert channels, exceptions, new ports, service pushes, retention, settings."""
import asyncio
import sqlite3

import pytest
from fastapi.testclient import TestClient

import alerts
import app as alert_app
import app_core
import bridge
import conf
import db_init
import mikrotik
import routes.data
import scanner
import service_checks
import tasks


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = str(tmp_path / "alerts.db")
    for module in (alert_app, app_core, db_init, routes.data, service_checks, scanner):
        monkeypatch.setattr(module, "DB_PATH", path)
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(service_checks, "_SVC_PATH", str(tmp_path / "services.json"))
    db_init.init()
    return path


@pytest.fixture
def client(db):
    c = TestClient(alert_app.app)
    c.cookies.set(app_core._AUTH_COOKIE, app_core._make_token("a"))
    return c


def sql(path, query, args=()):
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute(query, args).fetchall()
        conn.commit()
        return rows
    finally:
        conn.close()


@pytest.fixture
def pushes(monkeypatch):
    sent = []
    monkeypatch.setattr(alerts, "notify", lambda title, message, group=None, **k: sent.append((title, message)))
    return sent


def test_a_generated_secret_outlives_a_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(conf, "_SECRET_GENERATED", True)
    monkeypatch.setattr(conf, "AUTH_SECRET", "a" * 64)
    conf.keep_auth_secret()
    monkeypatch.setattr(conf, "AUTH_SECRET", "b" * 64)
    conf.keep_auth_secret()
    assert conf.AUTH_SECRET == "a" * 64
    assert (tmp_path / "auth-secret").stat().st_mode & 0o777 == 0o600


def test_a_failing_channel_is_reported_without_its_address(monkeypatch, client):
    monkeypatch.setitem(alerts._cfg, "slack_webhook", "no-scheme/made~up-token")
    monkeypatch.setattr(alerts, "_last", {})
    result = client.post("/api/alerts/test").json()["channels"]["slack"]
    assert result["ok"] is False and result["error"] and "made~up" not in result["error"]
    assert client.get("/api/alerts/status").json()["channels"]["slack"]["ok"] is False


def test_unblock_and_never_block(db, client, monkeypatch):
    monkeypatch.setattr(mikrotik, "unblock_ip", lambda ip: (True, ""))
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    r = client.post("/api/mikrotik/unblock", json={"ip": "198.51.100.9", "never": True}).json()
    assert r["ok"] and mikrotik.is_whitelisted("198.51.100.9")
    assert client.get("/api/mikrotik/exceptions").json()["added"] == ["198.51.100.9"]
    assert not mikrotik.block_ip("198.51.100.9")[0]
    assert client.delete("/api/mikrotik/exceptions/198.51.100.9").json()["ok"]
    assert not mikrotik.is_whitelisted("198.51.100.9")


def scan(monkeypatch, ports):
    monkeypatch.setattr(scanner, "_arp_sweep", lambda: [("192.0.2.5", "02:00:00:00:00:05", None)])
    monkeypatch.setattr(scanner, "resolve_hostname", lambda ip: "host.example.org")
    monkeypatch.setattr(scanner, "_ports_due", lambda seen, now: ["192.0.2.5"])

    async def probe(ips):
        return {ip: ports for ip in ips}

    monkeypatch.setattr(scanner, "_scan_all_ports", probe)
    events = asyncio.run(scanner.scan_async())
    return [e for e in events if e.get("state") == "new_port"]


def test_only_a_port_never_seen_before_is_new(db, monkeypatch):
    assert not scan(monkeypatch, [22])              # a new device: its ports are only recorded
    found = scan(monkeypatch, [22, 8080])
    assert [e["new_ports"] for e in found] == [[8080]]
    assert bridge._translate(found[0])["plugin"] == "sentinel_alert_new_port"
    assert not scan(monkeypatch, [22])
    assert not scan(monkeypatch, [22, 8080])        # a port that flaps is not new again


def test_a_service_pushes_after_three_failures_and_when_back(db, monkeypatch, pushes):
    async def nothing(event):
        pass

    monkeypatch.setattr(bridge, "forward", nothing)
    svc = {"id": "s1", "name": "web", "type": "tcp"}

    def check(up):
        asyncio.run(service_checks._store_check_result(svc, {"id": "s1", "up": up, "message": "refused"}))

    for up in (True, False, False):
        check(up)
    assert not pushes
    for up in (False, False):
        check(up)
    assert len(pushes) == 1
    check(True)
    assert len(pushes) == 2
    svc["notify"] = False
    for up in (False, False, False, True):
        check(up)
    assert len(pushes) == 2


def test_a_certificate_near_its_end_is_told_once_a_day(db, monkeypatch, pushes):
    monkeypatch.setattr(service_checks, "_cert_told", {})
    for _ in range(3):
        service_checks._push_service({"id": "s2", "name": "web"}, {"up": True, "ssl": {"days_left": 3}}, 0)
    assert len(pushes) == 1


def test_maintenance_drops_old_audit_rows_and_orphaned_history(db, monkeypatch):
    monkeypatch.setattr(conf, "DB_AUDIT_RETENTION_DAYS", 30)
    service_checks._save_services([{"id": "kept"}])
    for sid in ("kept", "gone"):
        service_checks._svc_db_store(sid, "up", 1)
    app_core._audit("192.0.2.1", "mikrotik_unblock", "198.51.100.1")
    app_core._audit("192.0.2.1", "mikrotik_block", "198.51.100.1")
    sql(db, "UPDATE audit_log SET ts='2000-01-01T00:00:00'")
    alert_app._db_maintenance()
    assert sql(db, "SELECT action FROM audit_log") == [("mikrotik_unblock",)]
    assert sql(db, "SELECT service_id FROM service_checks") == [("kept",)]


def test_a_failed_daily_job_and_a_full_disk_are_findings(monkeypatch):
    monkeypatch.setattr(bridge, "_jobs", {})
    assert bridge.jobs_event() is None
    bridge.job_result("db", "OSError: disk")
    assert bridge.jobs_event()["status"] == "active"
    bridge.job_result("db", "")
    assert bridge.jobs_event()["status"] == "ok"
    monkeypatch.setattr(bridge, "LOW_DISK_BYTES", 10 ** 18)
    assert bridge.disk_event()["status"] == "active"


def test_settings_offer_the_sections_and_say_what_waits_for_a_restart(client, tmp_path, monkeypatch):
    path = tmp_path / "sentinel-alert.conf"
    path.write_text("[sentinel]\nurl = https://sentinel.example.org\n")
    monkeypatch.setattr(conf, "CONF_PATH", str(path))
    full = client.get("/api/config/full").json()
    assert {"ldap", "db", "feed", "geoip", "siem", "mqtt"} <= set(full)
    types = client.get("/api/config/types").json()
    assert types["ldap.verify_tls"] == "bool" and types["server.port"] == "number"
    r = client.post("/api/config/update", json={"mqtt": {"host": "192.0.2.3"}}).json()
    assert r["restart"] == ["[mqtt] host"]


def test_the_switch_of_a_device_covers_its_new_ports(tmp_path, monkeypatch):
    path = tmp_path / "net_settings.json"
    path.write_text('{"devices": {"02:00:00:00:00:05": {"notify_new": false}}}')
    monkeypatch.setattr(tasks, "_NET_SETTINGS_PATH", str(path))
    assert not tasks._device_notify_allowed("02:00:00:00:00:05", "new_port")
