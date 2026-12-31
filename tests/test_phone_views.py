"""Summaries for the phone application: the service token only, fixed names, text of attackers cleaned and shortened."""
import json
import os
import re
import sqlite3
import time
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

import app
import app_core
import conf
import db_init
import honeypot_watch
import mikrotik
import service_checks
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


# ---- the trap in detail ----
def _view(c, name, **params):
    r = c.get("/api/phone/" + name, headers=H, params=params)
    assert r.status_code == 200, r.text
    return r.json()


@pytest.fixture
def trap(client, monkeypatch):
    phone._kept.clear()
    monkeypatch.setattr(conf, "DB_RETENTION_DAYS", 90)
    monkeypatch.setattr(phone.honeypot_ipc, "_ports", lambda: {"ssh": 22, "telnet": 23, "smb": 445, "ftp": 21, "http": 8080, "novy": 7})
    return client


def test_trap_has_services_in_kinds(trap, monkeypatch):
    _rows("attacks", _attack(), _attack(protocol="telnet", dst_port=23), _attack(ip="198.51.100.9", protocol="telnet", dst_port=23),
          _attack(protocol="smb", dst_port=445), _attack(protocol="novy", dst_port=7), _attack(ip=honeypot_watch.DEMO_IPS[0], payload="demo"),
          _attack(protocol="https", dst_port=443), _attack(ts=_ago(days=20), dst_port=2222), _attack(ts=_ago(days=100)))
    d = _view(trap, "trap")
    assert d["kinds"][0] == {"kind": "remote", "n": 3, "ips": 2}            # an address with two services is one address
    assert {k["kind"]: k["n"] for k in d["kinds"]} == {"remote": 3, "files": 1, "other": 1}
    assert d["services"][0] == {"protocol": "telnet", "kind": "remote", "ports": [23], "n": 2, "ips": 2}
    assert (d["days"], d["periods"], d["state"]) == (1, [1, 7, 30, 90], "ok")
    assert len(d["series"]) == 24 and sum(sum(x["kinds"].values()) for x in d["series"]) == 5
    ssh = next(s for s in _view(trap, "trap", days=30)["services"] if s["protocol"] == "ssh")
    assert (ssh["n"], ssh["ports"]) == (2, [22, 2222])
    monkeypatch.setattr(conf, "DB_RETENTION_DAYS", 14)
    d = _view(trap, "trap", days=90)
    assert (d["days"], d["periods"]) == (7, [1, 7])


def test_trap_service_in_time_with_addresses_and_names(trap):
    _rows("attacks", _attack(payload="[ssh=SSH-2.0-x | login=root:tajne~heslo] "), _attack(payload="[login=root:jine~heslo] ", ts=_ago(days=3)),
          _attack(ip="198.51.100.9", payload="[login=ad\u202emin:x~] ", ts=_ago(days=3)))
    d = _view(trap, "trap-service", service="ssh", days=7)
    assert (d["n"], d["ips"], len(d["series"]), d["series"][-1]["n"]) == (3, 2, 7, 1)
    assert sorted((s["n"], s["ips"]) for s in d["series"])[-1] == (2, 2)
    a = d["addresses"][0]
    assert (a["ip"], a["n"], a["country"], a["isp"], a["blocked"]) == ("203.0.113.7", 2, "Exampleland", "Example Net", True)
    assert a["first"] < a["last"]
    assert d["names"] == [{"name": "root", "n": 2}, {"name": "***", "n": 1}] and d["names_total"] == 2
    assert "heslo" not in json.dumps(d)
    assert len(_view(trap, "trap-service", service="ssh")["series"]) == 24


def test_names_never_come_with_a_password(trap):
    _rows("attacks", _attack(protocol="http", dst_port=8080, payload="[basic=admin:tajne~heslo] GET / HTTP/1.1"),
          _attack(protocol="http", dst_port=8080, payload="[basic=tajne~heslo] GET / HTTP/1.1"),
          _attack(protocol="ftp", dst_port=21, payload="USER anonymous\r\nPASS tajne~heslo\r\n"),
          _attack(protocol="telnet", dst_port=23, payload="root\r\ntajne~heslo\r\n"))
    names = {s: _view(trap, "trap-service", service=s) for s in ("http", "ftp", "telnet")}
    assert [[n["name"] for n in names[s]["names"]] for s in names] == [["admin"], ["anonymous"], []]
    assert "heslo" not in json.dumps(names)


def test_all_commands_whole_and_page_by_page(trap):
    _rows("attacks", *[_attack(payload="[login=a:b | cmd=run %d %s] " % (i, "x" * 250), ts=_ago(minutes=200 - i)) for i in range(120)],
          _attack(payload="[login=a:b | cmd=run 119 %s] " % ("x" * 250), ts=_ago(days=5)))
    pages = [_view(trap, "trap-commands", service="ssh", days=7, page=p) for p in (1, 2, 3, 4)]
    assert [(len(p["rows"]), p["more"], p["total"]) for p in pages] == [(50, True, 120), (50, True, 120), (20, False, 120), (0, False, 120)]
    assert len({r["id"] for p in pages for r in p["rows"]}) == 120
    r = pages[0]["rows"][0]
    assert r["command"] == "run 119 " + "x" * 250 and r["n"] == 2 and r["last"] - r["first"] > 4 * 86400 and not r["cut"]
    assert _view(trap, "trap-commands", service="smb")["rows"] == []


def test_command_says_who_typed_it_and_when(trap):
    evil = "printf '] ' <b>x</b> \u202e https://bad.example.org/x"
    kept = evil.replace("] ", "]\u00a0")
    _rows("attacks", _attack(payload="[login=a:b | cmd=%s | cmd=%s] " % (kept, kept), ts=_ago(minutes=9)),
          _attack(ip="198.51.100.9", payload="[login=a:b | cmd=%s] " % kept), _attack(ip="198.51.100.10", payload="[login=a:b | cmd=%s more] " % kept))
    row = next(r for r in _view(trap, "trap-commands", service="ssh")["rows"] if r["command"] == evil)
    assert row["n"] == 3
    d = _view(trap, "trap-command", service="ssh", id=row["id"])
    assert d["command"] == evil and [(r["ip"], r["n"], r["blocked"]) for r in d["rows"]] == [("198.51.100.9", 1, False), ("203.0.113.7", 2, True)]
    assert _view(trap, "trap-command", service="ssh", id="0" * 16)["command"] is None
    _rows("attacks", *[_attack(ip="198.51.100.%d" % i, payload="[login=a:b | cmd=id] ") for i in range(60)])
    phone._kept.clear()
    ident = phone._command_id("id")
    pages = [_view(trap, "trap-command", service="ssh", id=ident, page=p) for p in (1, 2)]
    assert [(len(p["rows"]), p["more"]) for p in pages] == [(50, True), (10, False)]


def test_a_cut_record_says_so(trap):
    import honeypot
    long = "[login=a:b" + (" | cmd=" + "y" * 200) + (" | cmd=" + "z" * 290) * 20
    _rows("attacks", _attack(payload=(long[:honeypot.MAX_SESSION - 3] + "]  ")[:honeypot.MAX_SESSION]), _attack(payload="[login=a:b | cmd=%s] " % ("w" * 300)))
    d = _view(trap, "trap-commands", service="ssh")
    cut = {r["command"][0] + str(len(r["command"])): r["cut"] for r in d["rows"]}
    assert cut.pop("y200") is False and cut.pop("z290") is False and cut.pop("w300") is True
    assert list(cut.values()) == [True] and d["cut_sessions"] == 1 and (d["max_chars"], d["max_commands"]) == (300, 50)
    source = open(os.path.join(os.path.dirname(phone.honeypot.__file__), "ssh_trap.py")).read()        # its asyncssh may be missing here
    assert re.findall(r"^(?:MAX_CMD|MAX_CMDS) = (\d+)", source, re.M) == [str(phone.MAX_CMD), str(phone.MAX_CMDS)]


def test_trap_parameters_only_from_the_list(trap):
    ok = {"service": "ssh", "days": "7", "id": "0" * 16, "page": "1"}
    for name, bad in [("trap", {"days": "2"}), ("trap", {"days": "7 "}), ("trap", {"days": "7\n"}), ("trap", {"days": "-1"}), ("trap", {"service": "ssh"}),
                      ("trap", {"days": ["1", "7"]}), ("trap", {"x": "1"}), ("trap-service", {}), ("trap-service", {"service": "ssh' OR 1=1--"}),
                      ("trap-service", {"service": "SSH"}), ("trap-service", {"service": "../ssh"}), ("trap-service", {"service": "a" * 21}),
                      ("trap-commands", {**ok}), ("trap-commands", {"service": "ssh", "page": "0"}), ("trap-commands", {"service": "ssh", "page": "\u0661"}),
                      ("trap-commands", {"service": "ssh", "page": "99999"}), ("trap-command", {"service": "ssh"}), ("trap-command", {**ok, "id": "%"}),
                      ("trap-command", {**ok, "id": "0" * 17}), ("trap-player", {}), ("trap-player", {"ip": "1.2.3"}), ("trap-player", {"ip": "203.0.113.7%x"}),
                      ("trap-player", {"ip": "::ffff:g"}), ("trap-game", {"ip": "203.0.113.7"})]:
        assert trap.get("/api/phone/" + name, headers=H, params=bad).status_code == 400, (name, bad)
    assert trap.get("/api/phone/trap").status_code == 401
    assert _view(trap, "trap-service", service="nothing")["n"] == 0


def test_what_was_sent_to_a_service_without_commands(trap):
    http = {"protocol": "http", "dst_port": 8080}
    ask = "POST /login?x=1 HTTP/1.1\r\nUser-Agent: %s\r\n\r\ncmd=<b>a</b>\u202e&password=tajne~heslo"
    _rows("attacks", _attack(payload="[browser-like | basic=a:tajne~heslo | ua=one] " + ask % "one", ts=_ago(days=3), **http),
          _attack(ip="198.51.100.9", payload="[ua=two] " + ask % "two", **http), _attack(ip=honeypot_watch.DEMO_IPS[0], payload="demo", **http),
          _attack(payload="GET / HTTP/1.1\r\n\r\n", **http), _attack(payload="GET /cut HTTP/1.1\r\n" + "x" * 5000, **http))
    assert _view(trap, "trap-service", service="http")["sent"] and not _view(trap, "trap-service", service="ssh")["sent"]
    d = _view(trap, "trap-commands", service="http", days=7)
    row = next(r for r in d["rows"] if r["command"].startswith("POST"))
    assert (d["total"], d["cut_sessions"], d["max_record"], d["max_body"]) == (3, 1, 4096, 300)
    assert (row["kind"], row["n"], row["command"]) == ("http", 2, "POST /login?x=***")
    assert row["fields"] == [{"name": "body", "text": "cmd=<b>a</b>\u202e&password=***"}] and row["last"] - row["first"] > 2 * 86400
    assert [r["cut"] for r in d["rows"] if "cut" in r["command"]] == [True]
    one = _view(trap, "trap-command", service="http", days=7, id=row["id"])
    assert [(r["ip"], r["agent"]) for r in one["rows"]] == [("198.51.100.9", "two"), ("203.0.113.7", "one")] and one["fields"] == row["fields"]
    assert "heslo" not in json.dumps([d, one])


def test_what_was_typed_is_read_once_for_all_pages(trap, monkeypatch):
    reads = []
    real = phone._read_commands
    monkeypatch.setattr(phone, "_read_commands", lambda *a: reads.append(a) or real(*a))
    for days in (1, 1, 7, 30, 90):
        _view(trap, "trap-commands", service="ssh", days=days)
    assert len(reads) == 4 and len(phone._kept) == phone.KEEP_MAX


# ---- the decoy game ----
def _game_rows():
    return [
        _attack(ip="198.51.100.1", payload="[login=a:b | cmd=id | maze=no] "), _attack(ip="198.51.100.2", payload="[login=a:b | cmd=echo maze=yes:3/9 | maze=yes] "),
        _attack(ip="198.51.100.3", payload="[login=a:tajne~heslo | cmd=./recover north | cmd=./recover east | maze=yes:1/2] ", ts=_ago(minutes=50)),
        _attack(ip="198.51.100.3", payload="[login=a:b | cmd=./recover south | maze=yes:2/30] ", ts=_ago(minutes=40)),
        _attack(ip="198.51.100.3", payload="[login=a:b | cmd=./recover south | maze=yes:1/4] ", ts=_ago(minutes=30)),       # after a restart
        _attack(ip="198.51.100.4", payload="[maze=3/100] GET /recover/west?token=rk_tajne~ HTTP/1.1", protocol="http", dst_port=8080),
        _attack(ip="198.51.100.5", payload="[ua=x | maze=3/9999] GET / HTTP/1.1", protocol="http", dst_port=8080)]


def test_game_keeps_players_and_those_who_passed_by_apart(trap, monkeypatch):
    monkeypatch.setattr(conf, "HONEYPOT_MAZE", True)
    monkeypatch.setattr(conf, "HONEYPOT_SSH_CAPTURE", True)
    monkeypatch.setattr(conf, "HONEYPOT_MAZE_SHARE", 50)
    _rows("attacks", *_game_rows())
    _rows("decoy_tokens", {"ts": _ago(minutes=5), "src_ip": "192.0.2.7"}, {"ts": _ago(days=9), "src_ip": "192.0.2.7"})
    d = _view(trap, "trap-game")
    assert (d["enabled"], d["share"], d["found"], d["passed"], d["control"], d["played"], d["played_found"]) == (True, 50, 2, 1, 1, 2, 1)
    assert (d["levels"], d["moves"], d["moves_median"], d["tokens"]) == ([0, 1, 1], 134, 67, 1)
    assert [(r["ip"], r["level"], r["moves"], r["group"], r["sessions"]) for r in d["rows"]] == [("198.51.100.4", 3, 100, "", 1), ("198.51.100.3", 2, 34, "yes", 3)]
    assert _view(trap, "trap")["game"] is True
    monkeypatch.setattr(conf, "HONEYPOT_MAZE", False)
    assert _view(trap, "trap")["game"] is False and _view(trap, "trap-game")["enabled"] is False


def test_course_of_a_player(trap):
    _rows("attacks", *_game_rows())
    conn = sqlite3.connect(app_core.DB_PATH)
    ts = conn.execute("SELECT ts FROM attacks WHERE src_ip='198.51.100.3' ORDER BY ts").fetchone()[0]
    conn.close()
    _rows("maze_moves", {"ts": ts, "src_ip": "198.51.100.3", "moves": "12n1 3e1!"})
    d = _view(trap, "trap-player", ip="198.51.100.3")
    assert [r["commands"] for r in d["rows"]] == [["./recover north", "./recover east"], ["./recover south"], ["./recover south"]]
    end = phone._unix(ts)
    assert d["rows"][0]["steps"] == [{"at": end - 12, "way": "north", "level": 1, "wall": False}, {"at": end - 3, "way": "east", "level": 1, "wall": True}]
    assert d["rows"][1]["steps"] == [] and d["player"]["moves"] == 34
    web = _view(trap, "trap-player", ip="198.51.100.4")
    assert web["rows"][0]["commands"] == ["/recover/west"]
    assert "tajne" not in json.dumps([d, web]) and "RK-" not in json.dumps([d, web])
    assert _view(trap, "trap-player", ip="198.51.100.2")["player"] is None


def test_moves_of_a_session_are_stored_once_and_only_in_their_form(trap, monkeypatch):
    import asyncio

    import bridge
    import honeypot
    import honeypot_ipc

    async def forward(ev):
        pass
    monkeypatch.setattr(honeypot, "DB_PATH", app_core.DB_PATH)
    monkeypatch.setattr(bridge, "forward", forward)
    monkeypatch.setattr(honeypot, "_broadcast_queue", None)

    async def run():
        for moves in ("12n1 9e1!", "12n1 ", "", "x", "1n1' OR 1", 5, "1n1 " * 501 + "1n1"):
            msg = {"kind": "attack", "protocol": "ssh", "src_ip": "8.8.8.8", "payload": "", "creds": "login=a:b | maze=yes:1/2", "moves": moves}
            assert await honeypot_ipc.handle_message(json.dumps(msg).encode(), honeypot_ipc._Limits())
    asyncio.run(run())
    conn = sqlite3.connect(app_core.DB_PATH)
    assert conn.execute("SELECT src_ip, moves FROM maze_moves").fetchall() == [("8.8.8.8", "12n1 9e1!")]
    assert conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0] == 7
    conn.close()


def test_a_reported_token_is_counted(trap, monkeypatch):
    import asyncio

    import decoy
    monkeypatch.setattr(decoy, "DB_PATH", app_core.DB_PATH)
    monkeypatch.setattr(decoy, "_send", lambda event, key: None)
    monkeypatch.setattr(decoy, "_last", {})
    monkeypatch.setattr(decoy, "_recent", [])

    async def run():
        for _ in range(3):                              # the same reader again within the hour is one report
            decoy.token_used("web1", "192.0.2.7")
        await asyncio.sleep(0.2)
    asyncio.run(run())
    assert _view(trap, "trap-game")["tokens"] == 1
    assert _view(trap, "trap-commands", service="game")["rows"] == []           # not the kept reading of the game


def test_a_password_in_a_command_or_instead_of_a_name_stays_here(trap):
    _rows("attacks", _attack(payload="[login=Zx9" + "Secret:x~ | cmd=echo root:tajne~heslo|chpasswd; uname -a] "))
    d = _view(trap, "trap-commands", service="ssh")
    assert d["rows"][0]["command"] == "echo *** |chpasswd; uname -a"
    one = _view(trap, "trap-command", service="ssh", id=d["rows"][0]["id"])
    assert one["command"] == d["rows"][0]["command"] and len(one["rows"]) == 1
    assert _get(trap, "honeypot")["commands"][0]["command"] == d["rows"][0]["command"]
    assert _view(trap, "trap-service", service="ssh")["names"] == [{"name": "***", "n": 1}]


def test_places_have_a_country_code_and_no_address(client, monkeypatch):
    monkeypatch.setattr(phone.geoip, "lookup_country_code", lambda ip: {"203.0.113.7": "NL", "198.51.100.9": "US"}.get(ip))
    _rows("attacks", _attack(lat=52.4, lon=4.9), _attack(lat=51.6, lon=5.3), _attack(ts=_ago(hours=30), lat=1, lon=1),
          _attack(ip="198.51.100.9", country="Otherland", lat=39.2, lon=-98.4), _attack(ip="192.0.2.1", country="LAN", lat=0, lon=0))
    d = _get(client, "places")
    assert d == {"hours": 24, "rows": [{"code": "NL", "lat": 52, "lon": 5, "n": 2}, {"code": "US", "lat": 39, "lon": -98, "n": 1}]}
    assert "203.0.113" not in json.dumps(d) and "198.51.100" not in json.dumps(d)


def test_services_have_state_and_uptime_and_no_address(client, monkeypatch, tmp_path):
    monkeypatch.setattr(service_checks, "_SVC_PATH", str(tmp_path / "services.json"))
    monkeypatch.setattr(service_checks, "DB_PATH", app_core.DB_PATH)
    service_checks._svc_cache.clear()
    base = {"type": "http", "enabled": True, "host": ""}
    service_checks._save_services([
        {**base, "id": "a", "name": "Web", "target": "https://www.example.org"},
        {**base, "id": "b", "name": "https://git.example.org", "target": "https://git.example.org"},
        {"id": "c", "type": "tcp", "name": "Mail 192.0.2.5", "host": "192.0.2.5", "target": "", "enabled": True},
        {**base, "id": "d", "name": "Never checked", "target": "https://example.org"},
        {**base, "id": "e", "name": "Paused", "target": "https://example.org", "enabled": False}])
    now = int(time.time())
    service_checks._svc_db_store("a", "up", 5, "")
    service_checks._svc_db_store("b", "down", None, "no route to 192.0.2.5")
    service_checks._svc_db_store("c", "up", 1, "")
    service_checks._svc_db_store("e", "up", 1, "")
    rows = _get(client, "services")["rows"]
    assert [(r["name"], r["state"]) for r in rows] == [("Web", "up"), ("HTTP 2", "down"), ("Mail …", "up")]
    assert rows[0]["uptime_30d"] == 100 and rows[0]["since"] is None and abs(rows[1]["since"] - now) < 60
    assert set(rows[0]) == {"name", "state", "since", "uptime_24h", "uptime_30d"}
    assert not re.search(r"192\.0\.2|example\.org|://", json.dumps(rows))
