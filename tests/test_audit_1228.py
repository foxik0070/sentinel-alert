"""Smaller findings of the audit of 2026-12-28: settings, sessions, the backup and what a viewer sees."""
import configparser
import json
import os
import re
import sqlite3
from datetime import datetime

import pytest
from fastapi.testclient import TestClient

import app
import app_core
import conf
import db_init

TRIED = "Taj~ne9"


@pytest.fixture
def client(monkeypatch, tmp_path):
    for m in (app, db_init, app_core):
        monkeypatch.setattr(m, "DB_PATH", str(tmp_path / "alerts.db"))
    db_init.init()
    monkeypatch.setattr(app_core, "_revoked_cache", {})
    path = tmp_path / "alert.conf"
    path.write_text("[server]\nport = 5056\n[old]\nleft = 1\n[mikrotik]\nauto_block_ignore = 192.0.2.0/24,\n\t198.51.100.0/24\n")
    path.chmod(0o640)
    monkeypatch.setattr(conf, "CONF_PATH", str(path))
    c = TestClient(app.app)
    c.cookies.set("sa_token", app_core._make_token("a"))
    return c


def _conf():
    c = configparser.ConfigParser(interpolation=None)
    assert c.read(conf.CONF_PATH)
    return c


@pytest.mark.parametrize("change", [
    {"x]\n[sso]\nsecret = evil~evil\n[y": {"a": "b"}}, {"server": {"port\n[sso]\nsecret": "x"}}, {"server": {"host": "a\n[sso]\nsecret = evil~"}},
    {"server": {"host": "a\r[sso]"}}, {"sso": {"SECRET ": "x"}}, {"sso ": {"secret": "x"}}, {"DEFAULT": {"secret": "x"}}, {"server": {"nonsense": "1"}},
    {"server": "x"}, {"server": ["port"]}])
def test_settings_take_known_keys_only(client, change):
    before = open(conf.CONF_PATH).read()
    r = client.post("/api/config/update", json=change)
    assert r.status_code == 400 and not r.json()["ok"]
    assert open(conf.CONF_PATH).read() == before


def test_settings_of_the_window_are_saved_and_the_file_stays_whole(client, monkeypatch):
    everything = client.get("/api/config/full").json()                 # the window sends back all it was given
    everything["server"]["host"] = "192.0.2.1"
    assert client.post("/api/config/update", json=everything).json()["ok"]
    c = _conf()
    assert c["server"]["host"] == "192.0.2.1" and c["old"]["left"] == "1" and "198.51.100.0/24" in c["mikrotik"]["auto_block_ignore"]
    assert os.stat(conf.CONF_PATH).st_mode & 0o777 == 0o640
    before = open(conf.CONF_PATH).read()

    def full(*a):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(conf.os, "replace", full)
    assert client.post("/api/config/update", json={"server": {"port": "1"}}).status_code == 500
    assert open(conf.CONF_PATH).read() == before and sorted(os.listdir(os.path.dirname(conf.CONF_PATH))) == ["alert.conf", "alerts.db"]


def test_every_documented_setting_is_known():
    text = open(os.path.join(os.path.dirname(conf.__file__), "REFERENCE.md")).read()
    unknown, section, n = [], "", 0
    for block in re.findall(r"^```ini\n(.*?)^```", text, re.M | re.S):
        for line in block.splitlines():
            if m := re.match(r"\[(\w+)\]$", line):
                section = m.group(1)
            elif m := re.match(r"(\w+)\s*=", line):
                n += 1
                if (section, m.group(1)) not in conf.KNOWN:
                    unknown.append((section, m.group(1)))
    # the first is of systemd, the second is read by setup.sh only (and one that is in the file can be changed)
    assert n > 60 and unknown == [("Service", "ReadWritePaths"), ("geoip", "license_key")]


def test_an_ended_session_stays_ended_when_the_database_does_not_answer(client, monkeypatch):
    token = app_core._make_token("a")
    assert app_core._token_role(token) == "a"

    def broken():
        raise sqlite3.OperationalError("database or disk is full")
    with monkeypatch.context() as m:
        m.setattr(app_core, "_revoked_conn", broken)
        assert app_core._token_role(token) is None
    assert app_core._token_role(token) == "a"                          # nothing was noted: valid again with the database


def test_a_sign_out_that_was_not_stored_says_so(client, monkeypatch):
    real = app_core._revoked_conn

    class Full:
        def __init__(self): self.conn = real()
        def execute(self, sql, *a):
            if sql.startswith("INSERT"):
                raise sqlite3.OperationalError("database or disk is full")
            return self.conn.execute(sql, *a)
        def close(self): self.conn.close()
    monkeypatch.setattr(app_core, "_revoked_conn", Full)
    r = client.post("/api/logout")
    assert r.status_code == 500 and not r.json()["ok"] and "sa_token" in r.headers["set-cookie"]
    monkeypatch.setattr(app_core, "_revoked_conn", real)
    client.cookies.set("sa_token", app_core._make_token("a"))
    assert client.post("/api/logout").json() == {"ok": True}


def test_a_backup_is_not_made_by_a_link(client, monkeypatch, tmp_path):
    import routes.data
    monkeypatch.setattr(routes.data, "BACKUP_DIR", str(tmp_path / "backups"))
    assert client.get("/api/backup").status_code == 405
    assert client.post("/api/backup", headers={"sec-fetch-site": "cross-site"}).status_code == 403
    assert not (tmp_path / "backups").exists()
    r = client.post("/api/backup", headers={"content-type": "application/x-www-form-urlencoded", "sec-fetch-site": "same-origin"})
    assert r.status_code == 200 and r.content.startswith(b"SQLite format 3")


def test_tried_passwords_are_for_the_administrator_only(client, monkeypatch):
    now = datetime.now().isoformat()
    records = [("ssh", f"[ssh=SSH-2.0-Go | login=root:{TRIED} | cmd=echo root:{TRIED}|chpasswd | cmd=uname -a] "),
               ("http", f"[basic=admin:{TRIED} | ua=x] POST /login HTTP/1.1\r\nAuthorization: Basic {TRIED}\r\n\r\nuser=a&password={TRIED}"),
               ("telnet", f"root\r\n{TRIED}\r\nenable\r\n"), ("ftp", f"USER a\r\nPASS {TRIED}\r\n"), ("http", f"[basic={TRIED}] GET / HTTP/1.1\r\n\r\n")]
    conn = sqlite3.connect(app_core.DB_PATH)
    conn.executemany("INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload) VALUES (?,'203.0.113.7',1,?,?)", [(now, *r) for r in records])
    conn.commit()
    conn.close()
    url = "/api/ip/203.0.113.7/intel"
    assert json.dumps(client.get(url).json()).count(TRIED) >= 6
    monkeypatch.setattr(conf, "AUTH_API_TOKEN", "read~token")
    client.cookies.clear()
    viewer = TestClient(app.app)
    viewer.cookies.set("sa_token", app_core._make_token("v"))
    for answer in (viewer.get(url), client.get(url + "?token=read~token"), client.get(url, headers={"X-API-Token": "read~token"})):
        assert answer.status_code == 200 and TRIED not in answer.text
        shown = " ".join(r["payload"] for r in answer.json()["recent"])
        for part in ("login=root:***", "uname -a", "POST /login", "enable", "USER a"):
            assert part in shown
    assert client.get(url).status_code == 401
