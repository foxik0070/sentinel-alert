"""Dry run of playbooks, export and import of settings, report to AbuseIPDB, presence of a device, search in attacks."""
import sqlite3
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import app as app_module
import intel_ext
import playbooks
import service_checks


@pytest.fixture
def env(tmp_path, monkeypatch):
    import alerts
    import db_init
    import routes.devices as devices
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(app_module, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    monkeypatch.setattr(service_checks, "_SVC_PATH", str(tmp_path / "services.json"))
    monkeypatch.setattr(playbooks, "PLAYBOOKS_PATH", str(tmp_path / "playbooks.json"))
    monkeypatch.setattr(alerts, "WATCHLIST_PATH", str(tmp_path / "watchlist.json"))
    monkeypatch.setattr(devices, "_NET_SETTINGS_FILE", str(tmp_path / "net.json"))
    db_init.init()
    with TestClient(app_module.app) as c:
        c.cookies.set(app_module._AUTH_COOKIE, app_module._make_token("a"))
        yield c, db


def _attack(db, ip, ago=0, country="Testland", port=22, protocol="ssh", payload="secret"):
    conn = sqlite3.connect(db)
    ts = (datetime.now() - timedelta(hours=ago)).isoformat()
    conn.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, country) VALUES (?,?,?,?,?,?)",
                 (ts, ip, port, protocol, payload, country))
    conn.commit()
    conn.close()


def test_a_dry_run_counts_and_changes_nothing(env, monkeypatch):
    c, db = env
    for _ in range(3):
        _attack(db, "8.8.8.8")
    _attack(db, "8.8.4.4")
    _attack(db, "8.8.4.4", ago=48)
    monkeypatch.setitem(playbooks._cb, "block", lambda *a, **k: pytest.fail("a dry run must not block"))
    rules = [{"name": "r", "match": {"min_hits": 2}, "actions": ["block"]}]
    r = c.post("/api/playbooks/test", json=rules).json()
    assert r["events"] == 4 and r["rules"] == [{"name": "r", "events": 2, "addresses": 1}]
    assert playbooks.load_rules() == []


def test_settings_travel_without_secrets(env):
    c, _ = env
    sid = c.post("/api/services", json={"type": "http", "name": "web",
                                        "target": "https://user:pw~x@example.org/h?token=abc~def&a=1"}).json()["id"]
    hb = c.post("/api/services", json={"type": "heartbeat", "name": "job"}).json()["id"]
    c.post("/api/watchlist", json={"ip": "192.0.2.5"})
    c.post("/api/playbooks", json=[{"name": "r", "match": {}, "actions": ["tag"]}])
    token = next(s for s in service_checks._load_services() if s["id"] == hb)["token"]
    text = c.get("/api/settings/export").text
    assert "pw~x" not in text and "abc~def" not in text and token not in text
    assert "https://example.org/h?a=1" in text
    data = c.get("/api/settings/export").json()
    c.delete(f"/api/services/{sid}")
    assert c.post("/api/settings/import", json=data).json() == {"ok": True, "playbooks": 1, "watchlist": 1, "services": 2}
    services = {s["id"]: s for s in service_checks._load_services()}
    assert sid in services and services[hb]["token"] == token


@pytest.mark.parametrize("bad", [{"format": "x"}, {"watchlist": ["nonsense"]}, {"playbooks": [{"actions": ["rm"]}]},
                                 {"services": [{"type": "tcp"}]}, {"network": {"devices": []}}])
def test_a_bad_settings_file_changes_nothing(env, bad):
    c, _ = env
    c.post("/api/watchlist", json={"ip": "192.0.2.5"})
    data = {"format": "sentinel-alert-settings", "watchlist": ["192.0.2.6"], **bad}
    assert c.post("/api/settings/import", json=data).status_code == 400
    assert c.get("/api/watchlist").json() == ["192.0.2.5"]


def test_a_report_carries_no_payload(env, monkeypatch):
    c, db = env
    sent = []
    monkeypatch.setattr(intel_ext, "report_abuse", lambda *a: sent.append(a) or (True, ""))
    assert c.post("/api/ip/8.8.8.8/report").status_code == 400          # nothing recorded
    assert c.post("/api/ip/192.168.1.1/report").status_code == 400
    _attack(db, "8.8.8.8")
    assert c.post("/api/ip/8.8.8.8/report").json()["ok"] is True
    ip, categories, comment = sent[0]
    assert categories == "14,18,22" and "1x ssh port 22" in comment and "secret" not in comment


def test_presence_of_a_device(env):
    c, db = env
    now = datetime.now()
    conn = sqlite3.connect(db)
    for days, online in ((40, 1), (20, 0), (10, 1)):
        conn.execute("INSERT INTO device_presence VALUES ('aa:bb', ?, ?)", ((now - timedelta(days=days)).isoformat(), online))
    conn.commit()
    conn.close()
    p = c.get("/api/device/aa:bb/presence").json()
    assert len(p["spans"]) == 2 and p["spans"][0][0] == pytest.approx(p["spans"][0][0]) and p["spans"][1][1] is None
    assert p["spans"][0][0][:10] == p["since"][:10]


def test_search_in_attacks(env):
    c, db = env
    _attack(db, "8.8.8.8", ago=30, port=22)
    _attack(db, "8.8.4.4", port=80, protocol="http", country="Other")
    get = lambda q: [r["src_ip"] for r in c.get("/api/db/attacks?" + q).json()["rows"]]
    assert get("ip=8.8.4") == ["8.8.4.4"] and get("port=22") == ["8.8.8.8"] and get("protocol=HTTP") == ["8.8.4.4"]
    assert get("country=testland") == ["8.8.8.8"]
    assert get("since=" + (datetime.now() - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M")) == ["8.8.4.4"]
    assert get("until=" + datetime.now().strftime("%Y-%m-%d") + "&q=Other") == ["8.8.4.4"]


def test_live_log_texts_have_both_languages(monkeypatch):
    import collector
    import texts
    monkeypatch.setattr(collector, "poll_host", lambda host: (_ for _ in ()).throw(OSError("no route")))
    ev = collector.poll_host_with_log("node.example.org")[1]
    assert ev["msg"] == "node.example.org: error no route" and ev["msg_i18n"]["cs"] == "node.example.org: chyba no route"
    texts.add(ev, " - x")
    assert ev["msg"].endswith(" - x") and ev["msg_i18n"]["cs"].endswith(" - x")


def test_what_still_needs_setting_up(env, monkeypatch):
    import conf
    import runtime
    c, _ = env
    monkeypatch.setattr(conf, "AUTH_PASSWORD", "admin")
    monkeypatch.setattr(conf, "ALERTS_ENABLED", True)
    monkeypatch.setattr(conf, "ALERTS_NTFY_URL", "https://example.org/topic")
    monkeypatch.setitem(runtime._selftest, "checks", [{"name": "proxy", "ok": False}])
    items = {i["id"]: i for i in c.get("/api/setup").json()["items"]}
    assert not items["password"]["ok"] and items["channel"]["ok"] and items["selftest"]["detail"] == "proxy"
    c.cookies.clear()
    assert c.get("/api/setup").status_code == 401
