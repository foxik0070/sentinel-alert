"""An attacker shows as already blocked — and whether it keeps attacking after the block.

An address can be on the blocked_ips list and still keep attacking when the rule
on the router does not apply the list to the traffic that reaches the honeypot. The UI
had no way to show it and kept offering "block" for the address.
"""
import json
import os
import shutil
import subprocess

import pytest
from fastapi.testclient import TestClient

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_UI = os.path.join(_ROOT, "static", "js", "00-ui.js")


@pytest.fixture
def client(monkeypatch, tmp_path):
    import app as _app
    import db_init
    import mikrotik
    data = tmp_path / "data"
    data.mkdir()
    db = str(data / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    monkeypatch.setitem(mikrotik.data_store, "lists", [
        {"list": "blocked_ips", "address": "203.0.113.5",
         "creation_time": "2026-12-02 04:22:40", "timeout": "6d", "comment": "sentinel-auto"},
        {"list": "Syn_Flooder", "address": "198.51.100.7",
         "creation_time": "2026-12-02 05:00:00", "timeout": "", "comment": ""},
    ])
    monkeypatch.setitem(mikrotik.data_store, "connected", True)
    with TestClient(_app.app) as k:
        yield k, _app


def test_nothing_without_login(client):
    k, _ = client
    assert k.get("/api/mikrotik/blocked").status_code == 401


def test_only_blocked_ips_list(client):
    k, app = client
    k.cookies.set("sa_token", app._make_token("a"))
    d = k.get("/api/mikrotik/blocked").json()
    assert list(d["ips"]) == ["203.0.113.5"], "other lists (Syn_Flooder) do not belong here"
    assert d["ips"]["203.0.113.5"]["since"] == "2026-12-02 04:22:40"
    assert d["count"] == 1 and d["connected"] is True


def test_detail_says_why_and_until_when(client, monkeypatch, tmp_path):
    import sqlite3
    import time
    import blocks
    import mikrotik
    k, app = client
    monkeypatch.setattr(blocks, "DB_PATH", app.DB_PATH)
    now = time.time()
    blocks.record(["203.0.113.5"], "sentinel-auto", 86400)
    blocks.record(["203.0.113.6"], "sentinel-honeypot", 0)
    monkeypatch.setitem(mikrotik.data_store, "lists", [
        {"list": "blocked_ips", "address": ip, "creation_time": "2026-12-02 04:22:40", "timeout": t, "comment": c}
        for ip, t, c in (("203.0.113.5", "6d", "sentinel-auto"), ("203.0.113.6", "", "sentinel-honeypot"),
                         ("203.0.113.7", "2h", "mine"), ("203.0.113.8", "", "mine"))])
    with sqlite3.connect(app.DB_PATH) as c:
        c.executemany("INSERT INTO attacks (ts, src_ip, dst_port, protocol, country) VALUES (?,?,?,?,?)", [
            ("2026-12-01T10:00:00", "203.0.113.5", 22, "ssh", "Examplia"),
            ("2026-12-02T10:00:00", "203.0.113.5", 445, "smb", "Examplia"),
            ("2026-12-02T11:00:00", "203.0.113.5", 445, "smb", "Examplia"),
            ("2026-12-02T11:00:00", "198.51.100.9", 445, "smb", "Examplia")])
    k.cookies.set("sa_token", app._make_token("a"))
    assert "until" not in k.get("/api/mikrotik/blocked").json()["ips"]["203.0.113.5"]
    d = k.get("/api/mikrotik/blocked?detail=1").json()["ips"]
    assert d["203.0.113.5"]["attacks"] == {
        "count": 3, "first": "2026-12-01T10:00:00", "last": "2026-12-02T11:00:00", "country": "Examplia",
        "services": [["smb", 445, 2], ["ssh", 22, 1]]}
    from datetime import datetime

    def left(ip):
        return datetime.fromisoformat(d[ip]["until"]).timestamp() - now
    assert abs(left("203.0.113.5") - 86400) < 60, "Alert's own record is exact"
    assert abs(left("203.0.113.6") - 365 * 86400) < 60, "honeypot blocks are removed after a year"
    assert abs(left("203.0.113.7") - 7200) < 60
    assert d["203.0.113.8"]["until"] == "" and "attacks" not in d["203.0.113.8"]


def _blocked_js():
    """Extracts the Blocked object from 00-ui.js so it can be tested in Node."""
    with open(_UI, encoding="utf-8") as f:
        src = f.read()
    start = src.index("const Blocked = {")
    do = src.index("\n};", start) + 3
    return src[start:do]


@pytest.mark.skipif(not shutil.which("node"), reason="node is missing")
def test_attack_after_block_is_detected():
    """MikroTik writes the time with a space, attacks with `T` — both local time."""
    js = _blocked_js() + """
    Blocked.map.set('203.0.113.5', {since: new Date('2026-12-02T04:22:40').getTime(), comment: ''});
    console.log(JSON.stringify({
        just_after: Blocked.afterBlock('203.0.113.5', '2026-12-02T04:22:45.120000'),
        in_minute:  Blocked.afterBlock('203.0.113.5', '2026-12-02T04:23:30'),
        after_13h:  Blocked.afterBlock('203.0.113.5', '2026-12-02T17:56:29.039917'),
        other_ip:   Blocked.afterBlock('198.51.100.9', '2026-12-02T17:56:29'),
        no_time:    Blocked.afterBlock('203.0.113.5', ''),
    }));
    """
    v = json.loads(subprocess.run(["node", "-e", js], capture_output=True,
                                  text=True, check=True).stdout)
    assert v["just_after"] is False, "within a minute this is still normal"
    assert v["in_minute"] is False
    assert v["after_13h"] is True, "attack long after the block = the block is not effective"
    assert v["other_ip"] is False
    assert v["no_time"] is False


def test_history_does_not_offer_blocking_already_blocked():
    with open(os.path.join(_ROOT, "static", "js", "02-devices.js"), encoding="utf-8") as f:
        src = f.read()
    # One helper decides: a blocked address gets a tag (red when an attack came after the
    # block), only an unblocked one gets the block button.
    i = src.index("function _histBlockHtml(")
    body = src[i:src.index("\n}\n", i)]
    assert "if (_bi) {" in body and "Blocked.afterBlock(ip, lastTs)" in body
    assert body.index("return `<span class=\"hist-tag\"") < body.index("hist-block-btn")
    assert "_histBlockHtml(g.ip," in src
