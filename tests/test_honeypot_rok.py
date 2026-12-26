"""An address caught by the honeypot is blocked for a year.

RouterOS accepts a timeout of at most 35w3d, so a permanent entry is created
with the comment sentinel-honeypot and daily maintenance deletes it after honeypot_block_days.
"""
from datetime import datetime, timedelta

import mikrotik

_LISTING = """Flags: D - DYNAMIC
 60  D ;;; sentinel-auto
       list=blocked_ips address=203.0.113.1
       creation-time=2026-11-25 23:31:17 timeout=7m30s dynamic=yes

 61    ;;; sentinel-honeypot
       list=blocked_ips address=203.0.113.2
       creation-time=2026-11-25 23:45:41
"""


def test_comment_from_detail():
    e = mikrotik._parse_detail(_LISTING)
    assert [x["comment"] for x in e] == ["sentinel-auto", "sentinel-honeypot"]
    assert e[1]["timeout"] == ""


def test_permanent_block_replaces_timed(monkeypatch):
    commands = []
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (commands.append(c), (True, ""))[1])
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    assert mikrotik.block_ip("203.0.113.9", "sentinel-honeypot", "")[0]
    assert "remove [find list=blocked_ips address=\"203.0.113.9\"]" in commands[0]
    assert "timeout=" not in commands[0]


def test_router_error_is_not_success(monkeypatch):
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (
        True, "value of timeout is out of range (00:00:00 .. 35w3d13:13:56)\n"))
    assert mikrotik.block_ip("203.0.113.9", "x", "52w")[0] is False
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (
        True, "failure: already have such entry\n"))
    assert mikrotik.block_ip("203.0.113.9", "x", "1w")[0] is True


def test_expire_only_old_honeypot(monkeypatch):
    old = (datetime.now() - timedelta(days=400)).strftime("%Y-%m-%d %H:%M:%S")
    new_ = (datetime.now() - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")
    monkeypatch.setitem(mikrotik.data_store, "lists", [
        {"list": "blocked_ips", "address": "203.0.113.1", "comment": "sentinel-honeypot", "timeout": "", "creation_time": old},
        {"list": "blocked_ips", "address": "203.0.113.2", "comment": "sentinel-honeypot", "timeout": "", "creation_time": new_},
        {"list": "blocked_ips", "address": "203.0.113.3", "comment": "manual", "timeout": "", "creation_time": old},
    ])
    deleted = []
    monkeypatch.setattr(mikrotik, "unblock_ip", lambda ip: (deleted.append(ip), (True, ""))[1])
    assert mikrotik.expire_permanent("sentinel-honeypot", 365) == ["203.0.113.1"]
    assert deleted == ["203.0.113.1"]
