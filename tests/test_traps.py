"""The traps in detail (trapstats.py): numbers, what only an administrator sees, and that nothing is changed."""
import json
import os
import re
import shutil
import sqlite3
import subprocess
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import app
import app_core
import blocks
import conf
import db_init
import honeypot_watch
import trapstats

TOK = "s" * 40
NASTY = "<img src=x onerror=alert(1)>"


@pytest.fixture
def db(monkeypatch, tmp_path):
    path = str(tmp_path / "alerts.db")
    for m in (app, db_init, honeypot_watch):
        monkeypatch.setattr(m, "DB_PATH", path)
    monkeypatch.setattr(blocks, "DB_PATH", path)
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", TOK)
    monkeypatch.setattr(conf, "HONEYPOT_EXTRA", ["telnet", "ftp"])
    trapstats._kept.clear()
    db_init.init()
    return path


def _client(role=None):
    c = TestClient(app.app)
    if role:
        c.cookies.set(app_core._AUTH_COOKIE, app_core._make_token(role))
    return c


def _sql(sql, *params):
    conn = sqlite3.connect(app_core.DB_PATH)
    conn.execute(sql, params)
    conn.commit()
    conn.close()


def _ago(**kw):
    return (datetime.now() - timedelta(**kw)).isoformat()


def _add(ip, payload, protocol="ssh", country="Testland", **ago):
    _sql("INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, country, isp) VALUES (?,?,22,?,?,?,'Example net')",
         _ago(**(ago or {"minutes": 5})), ip, protocol, payload, country)


def _seed():
    _add("192.0.2.1", "[ssh=SSH-2.0-x | login=root:hunter2 | cmd=uname -a | cmd=echo ai-agent | notice=yes | maze=yes:1/4] ")
    _add("192.0.2.1", "[login=root:hunter2] ", minutes=60)
    _add("198.51.100.2", "GET /wp-login.php?a=1 HTTP/1.1\r\n", "http", "Otherland")
    _add("203.0.113.3", "[browser-like] ", "telnet")
    _add("203.0.113.4", "USER admin\r\nPASS s3cret\r\n", "ftp")
    _add("192.0.2.9", "[login=a:b] ", days=20)                                    # outside a week
    _sql("INSERT INTO audit_log (ts, ip, action, detail) VALUES (?, 'system', 'mikrotik_autoblock', '198.51.100.2')", _ago(minutes=1))


@pytest.fixture
def seeded(db):
    _sql("CREATE TABLE IF NOT EXISTS audit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, ts DATETIME, ip TEXT, action TEXT, detail TEXT)")
    _seed()
    blocks.record(["192.0.2.1"], "honeypot-ssh", 3600)
    return db


def test_overview_numbers_steps_and_flow(seeded):
    d = _client("a").get("/api/traps/overview?days=7").json()
    assert d["totals"]["n"] == 5 and d["totals"]["ips"] == 4 and d["totals"]["echo_ai"] == 1
    assert {t["trap"]: (t["n"], t["ips"]) for t in d["traps"]} == {"ssh": (2, 1), "http": (1, 1), "telnet": (1, 1), "ftp": (1, 1)}
    assert sum(sum(k["series"]) for k in d["kinds"]) == 5 and sum(map(sum, d["heat"])) == 5
    assert {f["step"]: f["ips"] for f in d["funnel"]} == {"connected": 1, "sent": 1, "login": 1, "commands": 0, "game": 1, "leaked": 0}
    flow = {(f["trap"], f["step"], f["outcome"]): f["n"] for f in d["flow"]}
    assert flow == {("ssh", "game", "blocked"): 1, ("http", "sent", "earlier"): 1, ("telnet", "connected", "open"): 1,
                    ("ftp", "login", "open"): 1}
    assert d["notice"]["yes"] == {"sessions": 1, "with_commands": 1, "echo_ai": 1, "addresses": 1}
    assert {"name": "hunter2", "n": 2} in d["top"]["passwords"] and {"name": "s3cret", "n": 1} in d["top"]["passwords"]
    assert d["top"]["paths"] == [{"name": "/wp-login.php", "n": 1}]
    one = _client("a").get("/api/traps/overview?days=7&trap=ftp").json()
    assert one["totals"]["n"] == 1 and one["trap"] == "ftp"
    assert _client("a").get("/api/traps/overview?days=30&trap=ssh").json()["totals"]["ips"] == 2
    assert _client("a").get("/api/traps/overview?days=7&trap=nothing").json()["totals"]["n"] == 0


def test_raw_values_only_for_an_administrator(seeded):
    for path in ("/api/traps/overview", "/api/traps/sources", "/api/traps/source?ip=192.0.2.1"):
        assert _client().get(path).status_code == 401
        seen = _client("v").get(path)
        assert seen.status_code == 200 and "hunter2" not in seen.text and "uname" not in seen.text and "wp-login" not in seen.text
    for name in ("traps-overview", "traps-source?ip=192.0.2.1"):
        plain = _client().get("/api/phone/" + name, headers={"X-Service-Token": TOK})
        assert plain.status_code == 200 and "hunter2" not in plain.text and "uname" not in plain.text
        raw = _client().get("/api/phone/" + name + ("&" if "?" in name else "?") + "raw=1", headers={"X-Service-Token": TOK})
        assert "hunter2" in raw.text and "uname" in raw.text
        assert _client().get("/api/phone/" + name).status_code == 401


def test_parameters_of_the_service_are_checked(seeded):
    for query in ("trap=SSH'", "raw=0", "x=1", "days=2", "days=7&days=7"):
        assert _client().get("/api/phone/traps-overview?" + query, headers={"X-Service-Token": TOK}).status_code == 400
    assert _client("a").get("/api/traps/source?ip=1;drop").status_code == 400


def test_one_source(seeded):
    _sql("INSERT INTO decoy_tokens (ts, src_ip) VALUES (?, '192.0.2.1')", _ago(minutes=2))
    d = _client("a").get("/api/traps/source?ip=192.0.2.1&days=7").json()
    assert d["n"] == 2 and d["step"] == "leaked" and d["outcome"] == "blocked" and d["block"]["comment"] == "honeypot-ssh"
    assert d["logins"] == 2 and d["commands"] == 2 and d["echo_ai"] and d["country"] == "Testland"
    assert [e["step"] for e in d["events"]] == ["game", "login"] and d["events"][0]["typed"] == ["uname -a", "echo ai-agent"]
    assert d["events"][0]["notice"] == "yes" and [m["kind"] for m in d["marks"]] == ["token"]
    other = _client("a").get("/api/traps/source?ip=198.51.100.2").json()
    assert [m["kind"] for m in other["marks"]] == ["blocked"] and other["events"][0]["request"] == "GET /wp-login.php"


def test_sources_are_ordered_paged_and_exported(seeded):
    d = _client("a").get("/api/traps/sources?days=7").json()
    assert d["total"] == 4 and d["rows"][0]["ip"] == "192.0.2.1" and d["rows"][0]["step"] == "game" and not d["more"]
    assert _client("a").get("/api/traps/sources?page=2").json()["rows"] == []
    assert len(_client("a").get("/api/traps/sources?page=2&all=1").json()["rows"]) == 4


def test_web_maze_and_hostile_text(db):
    _add("192.0.2.7", "[login=%s:x\x1b\u202e | cmd=%s] " % (NASTY, NASTY))
    _sql("INSERT INTO webmaze (ip, ts, first, depth, requests, counter, services, linked) VALUES "
         "('192.0.2.7', ?, ?, 7, 40, 40, 'site git', '198.51.100.1')", _ago(minutes=1), _ago(minutes=9))
    _add("192.0.2.8", "[web_maze=depth 7, 40 requests, site git, linked 192.0.2.7] GET / HTTP/1.1", "http")
    d = _client("a").get("/api/traps/overview").json()
    assert d["webmaze"]["deepest"] == 7 and d["webmaze"]["linked"] == 1 and {"name": "git", "n": 1} in d["webmaze"]["services"]
    assert {f["step"] for f in d["funnel"] if f["ips"]} == {"commands", "leaked"}
    assert _client("a").get("/api/traps/overview?trap=webmaze").json()["totals"]["n"] == 1
    one = _client("a").get("/api/traps/source?ip=192.0.2.7").json()
    assert one["webmaze"]["linked"] == ["198.51.100.1"]
    assert "\x1b" not in one["events"][0]["tries"][0]["password"] and "\u202e" not in one["events"][0]["tries"][0]["password"]


def test_reading_changes_nothing(seeded):
    def content():
        conn = sqlite3.connect(seeded)
        dump = list(conn.iterdump())
        conn.close()
        return dump
    assert _client("a").get("/api/auth/status").status_code == 200      # a session check creates its own table
    assert _client("a").get("/api/devices").status_code == 200
    before = content()
    for path in ("overview", "sources?all=1", "source?ip=192.0.2.1", "overview?trap=game"):
        assert _client("a").get("/api/traps/" + path).status_code == 200
    assert content() == before


def test_repeated_records_and_the_game_count_as_single_ones(db):
    for moves, minutes in ((3, 30), (3, 20), (9, 10)):
        _add("192.0.2.5", "[login=root:a | maze=yes:1/%d] " % moves, minutes=minutes)
    _add("192.0.2.6", "[login=root:a | maze=no] ")
    d = _client("a").get("/api/traps/overview").json()
    assert d["game"] == {"found": 1, "control": 1, "played": 1, "played_found": 1, "levels": [1, 0, 0], "moves": 9}
    assert d["totals"]["n"] == 4 and d["totals"]["logins"] == 4 and sum(map(sum, d["heat"])) == 4
    assert d["top"]["passwords"] == [{"name": "a", "n": 4}]


def test_csv_cells_cannot_become_formulas():
    node = shutil.which("node")
    if not node:
        pytest.skip("no node")
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", "13-traps.js")
    cells = ["=1+1", " =1", "+1", "-1", "@x", "\t=x", "\uff1d1", 'a"b', "plain", 7]
    code = ("const fs=require('fs'); const V=new Function(fs.readFileSync(process.argv[1],'utf8')+';return TrapsView;')();"
            "process.stdout.write(V.csvText([JSON.parse(process.argv[2])]));")
    out = subprocess.run([node, "-e", code, script, json.dumps(cells)], capture_output=True, text=True, check=True).stdout
    assert out.rstrip("\r\n").split(",") == ['"\'=1+1"', '"\' =1"', '"\'+1"', '"\'-1"', '"\'@x"', '"\'\t=x"', '"\'\uff1d1"', '"a""b"',
                                            '"plain"', '"7"']


def test_the_window_builds_no_markup():
    script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", "13-traps.js")
    source = open(script, encoding="utf-8").read()
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(", source)
