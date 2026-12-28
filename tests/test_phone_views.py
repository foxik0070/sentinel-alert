"""Summaries for the phone application: the service token only, fixed names, text of attackers cleaned and shortened."""
import json
import sqlite3
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import app
import app_core
import conf
import db_init
import honeypot_watch
import mikrotik
from routes import phone

TOK = "s" * 40
H = {"X-Service-Token": TOK}


@pytest.fixture
def client(monkeypatch, tmp_path):
    db = str(tmp_path / "alerts.db")
    for m in (app, db_init, honeypot_watch):
        monkeypatch.setattr(m, "DB_PATH", db)
    monkeypatch.setattr(honeypot_watch, "STATE_PATH", str(tmp_path / "watch.json"))
    monkeypatch.setattr(app, "_NET_SETTINGS_FILE", str(tmp_path / "net.json"))
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", TOK)
    monkeypatch.setattr(conf, "HONEYPOT_ENABLED", True)
    monkeypatch.setattr(mikrotik, "current", lambda: {"connected": True, "lists": [{"list": "blocked_ips", "address": "203.0.113.7"}]})
    db_init.init()
    return TestClient(app.app)


def _rows(table, *rows):
    conn = sqlite3.connect(app_core.DB_PATH)
    for r in rows:
        conn.execute("INSERT INTO %s (%s) VALUES (%s)" % (table, ",".join(r), ",".join("?" * len(r))), list(r.values()))
    conn.commit()
    conn.close()


def _ago(**kw):
    return (datetime.now() - timedelta(**kw)).isoformat(timespec="seconds")


def _attack(ip="203.0.113.7", payload="", ts=None, **kw):
    return {"ts": ts or _ago(minutes=5), "src_ip": ip, "dst_port": 22, "protocol": "ssh", "payload": payload,
            "country": "Exampleland", "lat": 1, "lon": 1, "isp": "Example Net", **kw}


def _get(c, name):
    r = c.get("/api/phone/" + name, headers=H)
    assert r.status_code == 200, r.text
    return r.json()


def test_service_token_only(client, monkeypatch):
    client.cookies.set("sa_token", app_core._make_token("a"))
    assert client.get("/api/phone/stream").status_code == 401
    assert client.get("/api/phone/stream?token=" + TOK).status_code == 401
    assert client.get("/api/phone/stream", headers={"X-Service-Token": "x"}).status_code == 401
    assert client.get("/api/phone/nothing", headers=H).status_code == 404
    assert client.post("/api/phone/stream", headers=H).status_code == 405
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", "")
    assert client.get("/api/phone/stream", headers={"X-Service-Token": ""}).status_code == 401


def test_every_view_answers_with_an_empty_database(client):
    for name in phone.VIEWS:
        assert isinstance(_get(client, name), dict), name


def test_stream_has_one_row_per_address_with_its_last_attack(client):
    _rows("attacks", _attack(ts=_ago(hours=3), dst_port=23, protocol="telnet"), _attack(), _attack(ip="198.51.100.9", ts=_ago(hours=1)),
          _attack(ip="198.51.100.10", ts=_ago(hours=30)))
    _rows("ban_history", {"ip": "198.51.100.11", "timestamp": _ago(minutes=1).replace("T", " "), "country": "X", "isp": "Y"})
    d = _get(client, "stream")
    assert [(r["ip"], r["n"], r["protocol"], r["port"], r["blocked"]) for r in d["rows"]] == [
        ("198.51.100.11", 1, "fail2ban", None, False), ("203.0.113.7", 2, "ssh", 22, True), ("198.51.100.9", 1, "ssh", 22, False)]
    assert abs(d["rows"][1]["last"] - datetime.now().timestamp()) < 400


def test_unknown_router_says_nothing_is_known(client, monkeypatch):
    monkeypatch.setattr(mikrotik, "current", lambda: {"connected": False, "lists": [{"list": "blocked_ips", "address": "203.0.113.7"}]})
    _rows("attacks", _attack())
    d = _get(client, "stream")
    assert d["blocked_known"] is False and d["rows"][0]["blocked"] is False


def test_commands_without_passwords_cleaned_and_short(client):
    _rows("attacks", _attack(payload="[login=root:tajne~heslo | cmd=uname\u202e -a | cmd=" + "x" * 900 + "] "),
          _attack(payload="[login=a:b | cmd=uname\u202e -a] ", ts=_ago(days=2)), _attack(payload="GET /?cmd=not-a-command"))
    d = _get(client, "honeypot")
    assert [(c["command"], c["n"]) for c in d["commands"]] == [("uname  -a", 2), ("x" * 199 + "…", 1)]
    assert "tajne~heslo" not in json.dumps(d) and d["state"] == "ok"
    assert d["services"] == [{"protocol": "ssh", "port": 22, "n": 2, "ips": 1}]


def test_honeypot_state(client, monkeypatch):
    honeypot_watch._save({"silent_since": "2026-12-27T10:00:00"})
    assert _get(client, "honeypot")["state"] == "silent"
    honeypot_watch._save({"delivery": True})
    assert _get(client, "honeypot")["state"] == "undelivered"
    monkeypatch.setattr(conf, "HONEYPOT_ENABLED", False)
    assert _get(client, "honeypot")["state"] == "off"


def test_statistics(client):
    _rows("attacks", _attack(), _attack(country="LAN"), _attack(ts=_ago(days=3), protocol="http"), _attack(ts=_ago(days=20)),
          _attack(ts=_ago(days=45)))
    assert _get(client, "countries")["rows"] == [{"country": "Exampleland", "n": 2}]
    assert _get(client, "asn")["rows"] == [{"isp": "Example Net", "n": 3, "ips": 1}]
    t = _get(client, "trends")
    assert (len(t["per_day"]), t["total"], t["total_previous"]) == (30, 4, 1)
    assert t["per_day"][-1]["day"] == datetime.now().date().isoformat()
    assert t["protocols"][0] == {"protocol": "ssh", "n": 3}


def test_devices(client):
    base = {"vendor": "Example", "last_seen": _ago(minutes=1), "is_online": 1}
    _rows("devices", {"mac": "02:00:00:00:00:01", "ip": "192.0.2.20", "hostname": "a\nb" + "c" * 200, "first_seen": _ago(hours=2), **base},
          {"mac": "02:00:00:00:00:02", "ip": "192.0.2.21", "hostname": "", "first_seen": _ago(hours=2), **base},
          {"mac": "02:00:00:00:00:03", "ip": "192.0.2.22", "hostname": "old", "first_seen": _ago(days=9), **{**base, "is_online": 0}})
    from routes import devices
    devices._save_net_settings({"devices": {"02:00:00:00:00:02": {"known": True, "hostname": "tiskarna"}}})
    d = _get(client, "devices")
    rows = {r["ip"]: r for r in d["rows"]}
    assert (d["total"], d["online"]) == (3, 2)
    assert rows["192.0.2.20"]["new"] and len(rows["192.0.2.20"]["name"]) == 60 and "\n" not in rows["192.0.2.20"]["name"]
    assert not rows["192.0.2.21"]["new"] and rows["192.0.2.21"]["name"] == "tiskarna"
    assert not rows["192.0.2.22"]["new"] and not rows["192.0.2.22"]["online"]
    assert "02:00" not in json.dumps(d)
