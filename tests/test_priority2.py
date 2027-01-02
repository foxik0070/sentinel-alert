"""Fixes and hardening: unblock, undo and export of the database, the audit log, service checks, alerts, maintenance."""
import logging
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
import routes.attacks
import routes.data
import service_checks


@pytest.fixture
def db(tmp_path, monkeypatch):
    path = str(tmp_path / "alerts.db")
    for module in (alert_app, app_core, db_init, routes.data):
        monkeypatch.setattr(module, "DB_PATH", path)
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


def attack(path, ts="2026-01-01T10:00:00", ip="192.0.2.7", country="CZ"):
    sql(path, "INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, country) VALUES (?,?,?,?,?,?)",
        (ts, ip, 22, "ssh", "root:x~1", country))


# ── Unblocking ───────────────────────────────────────────────────────────

@pytest.fixture
def router(tmp_path, monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(mikrotik, "_refresh_soon", lambda: None)
    mikrotik._pending.clear()
    answer = {"reply": (True, ""), "sent": []}

    def run(cmd, timeout=15):
        answer["sent"].append(cmd)
        return answer["reply"]

    monkeypatch.setattr(mikrotik, "_run", run)
    yield answer
    mikrotik._pending.clear()


def test_a_refused_unblock_is_reported(router):
    router["reply"] = (True, "failure: not allowed")
    ok, out = mikrotik.unblock_ip("198.51.100.4")
    assert not ok and "not allowed" in out
    assert not mikrotik._pending


def test_an_unblock_the_router_did_not_get_is_sent_again(router):
    router["reply"] = (False, "timeout")
    assert not mikrotik.unblock_ip("198.51.100.4")[0]
    assert mikrotik.pending_count() == 1
    mikrotik._pending.clear()
    mikrotik._load_queue()                              # survives a restart
    router["reply"] = (True, "")
    router["sent"].clear()
    assert mikrotik.retry_pending() == 1
    assert router["sent"] == ['/ip firewall address-list remove [find list=blocked_ips address="198.51.100.4"]']
    assert not mikrotik._pending


def test_a_new_block_replaces_a_waiting_unblock(router):
    router["reply"] = (False, "timeout")
    mikrotik.unblock_ip("198.51.100.4")
    mikrotik._queue_add("198.51.100.4", "short-x", "1h")
    assert not mikrotik._pending["198.51.100.4"].get("unblock")


def test_many_blocks_ask_for_one_reading_of_the_lists(monkeypatch):
    import threading
    import time
    done, gate = [], threading.Event()

    def read():
        gate.wait(5)
        done.append(1)

    def idle():
        end = time.time() + 10
        while mikrotik._refresh_running and time.time() < end:
            time.sleep(0.02)
        assert not mikrotik._refresh_running

    monkeypatch.setattr(mikrotik, "REFRESH_GAP", 0.05)
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    idle()                                  # a reading asked for by an earlier test
    monkeypatch.setattr(mikrotik, "_refresh_once", read)
    for _ in range(30):
        mikrotik._refresh_soon()
    gate.set()
    idle()
    assert 1 <= len(done) <= 2


# ── Database viewer and export ───────────────────────────────────────────

def test_undo_brings_back_whole_rows(client, db):
    attack(db)
    sql(db, "INSERT INTO ban_history (ip, protocol, timestamp) VALUES ('192.0.2.8', 'https', '2026-01-01T10:00:00')")
    for table, column in (("attacks", "payload"), ("ban_history", "protocol")):
        before = sql(db, f"SELECT {column} FROM {table}")
        pk = client.get(f"/api/db/{table}").json()
        r = client.request("DELETE", f"/api/db/{table}", json=[pk["rows"][0][pk["pk"]]]).json()
        assert not sql(db, f"SELECT * FROM {table}")
        assert client.post(f"/api/db/{table}/restore", json=r["rows"]).json()["restored"] == 1
        assert sql(db, f"SELECT {column} FROM {table}") == before


def test_export_is_newest_first_and_says_when_it_is_cut(client, db, monkeypatch):
    for hour in (10, 11, 12):
        attack(db, ts=f"2026-01-01T{hour}:00:00")
    full = client.get("/api/export/attacks?fmt=json")
    assert [r["ts"][11:13] for r in full.json()] == ["12", "11", "10"]
    assert "truncated" not in full.headers["content-disposition"]
    monkeypatch.setattr(routes.data, "EXPORT_LIMIT", 2)
    cut = client.get("/api/export/attacks?fmt=json")
    assert [r["ts"][11:13] for r in cut.json()] == ["12", "11"]
    assert "truncated" in cut.headers["content-disposition"] and cut.headers["x-truncated"] == "2"


def test_the_audit_log_can_only_be_read(client, db):
    app_core._audit("192.0.2.5", "mikrotik_unblock", "198.51.100.4")
    ids = [r["id"] for r in client.get("/api/db/audit_log").json()["rows"]]
    assert client.request("DELETE", "/api/db/audit_log", json=ids).status_code == 403
    assert client.post("/api/db/audit_log/restore",
                       json=[{"ts": "2026-01-01", "action": "mikrotik_unblock", "detail": "x"}]).status_code == 403
    assert len(sql(db, "SELECT * FROM audit_log")) == len(ids)


# ── Settings of the bridge ───────────────────────────────────────────────

def test_saved_bridge_values_are_named_and_can_be_dropped(tmp_path, monkeypatch):
    for name in ("SENTINEL_URL", "SENTINEL_TOKEN", "SENTINEL_AGENT_HOSTNAME"):
        monkeypatch.delenv(name, raising=False)
    for name in ("SENTINEL_URL", "SENTINEL_TOKEN", "SENTINEL_HOSTNAME", "_disk"):
        monkeypatch.setattr(bridge, name, getattr(bridge, name))
    monkeypatch.setattr(bridge, "CFG_PATH", tmp_path / "sentinel.json")
    monkeypatch.setattr(conf, "SENTINEL_URL", "https://new.example.org/api")
    monkeypatch.setattr(conf, "SENTINEL_TOKEN", "new~token")
    bridge.configure("https://old.example.org/api", "old~token")
    assert bridge.status()["source"] == {"url": "saved", "token": "saved"}
    bridge.discard()
    assert bridge.SENTINEL_URL == "https://new.example.org/api" and bridge.SENTINEL_TOKEN == "new~token"
    assert bridge.status()["source"] == {"url": "config", "token": "config"}
    assert not (tmp_path / "sentinel.json").exists()


# ── Service checks ───────────────────────────────────────────────────────

@pytest.mark.parametrize("check, svc", [
    (service_checks._check_dns, {"id": "1", "dns_query": "-f/etc/hostname", "dns_server": "192.0.2.53"}),
    (service_checks._check_dns, {"id": "1", "dns_query": "example.org", "dns_server": "-x"}),
    (service_checks._check_dns, {"id": "1", "dns_query": "+trace", "dns_server": "192.0.2.53"}),
    (service_checks._check_ping, {"id": "1", "host": "-f"}),
])
def test_an_option_is_never_passed_to_dig_or_ping(check, svc, monkeypatch):
    async def never(*a, **k):
        raise AssertionError("a program was started")

    monkeypatch.setattr(service_checks.asyncio, "create_subprocess_exec", never)
    result = service_checks.asyncio.run(check(svc))
    assert result["up"] is False and "not allowed" in result["message"]


# ── Alerts ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("port", [587, 465])
def test_mail_checks_the_certificate(port, monkeypatch):
    import smtplib
    import ssl
    seen = []

    class Server:
        def __init__(self, host, p, timeout, context=None):
            if context:
                seen.append(("tls", context))

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context=None):
            seen.append(("starttls", context))

        def login(self, *a):
            pass

        def send_message(self, m):
            pass

    monkeypatch.setattr(smtplib, "SMTP", Server)
    monkeypatch.setattr(smtplib, "SMTP_SSL", Server)
    for key, value in {"smtp_host": "mail.example.org", "smtp_port": port, "smtp_to": "a@example.org", "smtp_ca": ""}.items():
        monkeypatch.setitem(alerts._cfg, key, value)
    alerts._send_email("t", "m")
    [(how, context)] = seen
    assert how == ("tls" if port == 465 else "starttls")
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname


# ── Webhook and tokens in the log ────────────────────────────────────────

def test_the_webhook_takes_its_own_token_in_a_header(monkeypatch):
    monkeypatch.setattr(conf, "AUTH_API_TOKEN", "read~only")
    monkeypatch.setattr(conf, "AUTH_WEBHOOK_TOKEN", "hook~token")
    c = TestClient(alert_app.app)
    body = {"msg": "hi"}
    assert c.post("/api/webhook", json=body, headers={"X-API-Token": "hook~token"}).status_code == 200
    assert c.post("/api/webhook/hook~token", json=body).status_code == 200
    assert c.post("/api/webhook", json=body, headers={"X-API-Token": "read~only"}).status_code == 401
    assert c.post("/api/webhook/read~only", json=body).status_code == 401
    monkeypatch.setattr(conf, "AUTH_WEBHOOK_TOKEN", "")        # as before when none is set
    assert c.post("/api/webhook/read~only", json=body).status_code == 200


@pytest.mark.parametrize("path, shown", [
    ("/api/webhook/abc~def", "/api/webhook/***"),
    ("/api/summary?x=1&token=abc~def&y=2", "/api/summary?x=1&token=***&y=2"),
    ("/feed/txt?token=abc~def", "/feed/txt?token=***"),
])
def test_tokens_are_not_written_to_the_access_log(path, shown):
    record = logging.LogRecord("uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
                               ("192.0.2.1:1", "GET", path, "1.1", 200), None)
    assert all(f.filter(record) for f in logging.getLogger("uvicorn.access").filters)
    assert shown in record.getMessage() and "abc~def" not in record.getMessage()


# ── The local account ────────────────────────────────────────────────────

def test_a_hashed_password_of_the_local_account():
    stored = app_core.hash_password("a long~password 1")
    assert stored.startswith("scrypt:") and "long" not in stored
    assert app_core.password_ok("a long~password 1", stored)
    assert not app_core.password_ok("another~one", stored)
    assert not app_core.password_ok(stored, stored)
    assert not app_core.password_ok("admin", app_core.hash_password("admin"))
    assert app_core.password_ok("plain~one", "plain~one")          # written before this version
    assert not app_core.password_ok("", "")


# ── Load ─────────────────────────────────────────────────────────────────

def test_summary_counts_are_right(db):
    from datetime import datetime, timedelta
    now = datetime.now()
    for back, country in ((timedelta(minutes=10), "CZ"), (timedelta(minutes=70), "DE"), (timedelta(hours=30), "DE")):
        attack(db, ts=(now - back).isoformat(), country=country)
    sql(db, "INSERT INTO ban_history (ip, country, timestamp) VALUES ('192.0.2.9','CZ',?)",
        ((now - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S"),))
    s = routes.attacks.summary()
    assert (s["attacks_last_hour"], s["attacks_prev_hour"], s["hot_country"], s["hot_country_n"]) == (2, 1, "CZ", 2)
    assert sum(s["spark_24h"]) == 3 and s["spark_24h"][23] == 2 and s["spark_24h"][22] == 1
    assert s["top_vector_n"] == 2
    assert s["attacks_today"] + s["attacks_yesterday"] <= 4


def test_health_without_login_does_not_count_rows(db, monkeypatch):
    import routes.public
    asked = []
    real = routes.public._query
    monkeypatch.setattr(routes.public, "_query", lambda q, *a: asked.append(q) or real(q, *a))
    assert TestClient(alert_app.app).get("/healthz").json() == {"status": "ok"}
    assert asked and not any("COUNT" in q for q in asked)


@pytest.mark.parametrize("delete, vacuumed", [(0, False), (90, True)])
def test_the_database_is_rewritten_only_when_much_of_it_is_free(db, monkeypatch, delete, vacuumed):
    monkeypatch.setattr(conf, "DB_RETENTION_DAYS", 100000)
    conn = sqlite3.connect(db)
    conn.executemany("INSERT INTO attacks (ts, payload) VALUES ('2026-01-01', ?)", [("x" * 4000,)] * 100)
    conn.execute("DELETE FROM attacks WHERE id <= ?", (delete,))
    conn.commit()
    conn.close()
    before = sql(db, "PRAGMA freelist_count")[0][0]
    alert_app._db_maintenance()
    after = sql(db, "PRAGMA freelist_count")[0][0]
    assert (after == 0 and before > 0) if vacuumed else after == before


def test_the_image_leaves_keys_and_data_out():
    from pathlib import Path
    ignored = (Path(__file__).resolve().parent.parent / ".dockerignore").read_text().split()
    assert "conf" in ignored and "data" in ignored
