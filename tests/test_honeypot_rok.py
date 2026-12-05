"""Adresa chycena honeypotem se blokuje na rok.

RouterOS prijme timeout nejvys 35w3d, proto se zaklada trvala polozka
s komentarem sentinel-honeypot a po honeypot_block_days ji smaze denni udrzba.
"""
from datetime import datetime, timedelta

import mikrotik

_VYPIS = """Flags: D - DYNAMIC
 60  D ;;; sentinel-auto
       list=blocked_ips address=203.0.113.1
       creation-time=2026-11-25 23:31:17 timeout=7m30s dynamic=yes

 61    ;;; sentinel-honeypot
       list=blocked_ips address=203.0.113.2
       creation-time=2026-11-25 23:45:41
"""


def test_komentar_z_detailu():
    e = mikrotik._parse_detail(_VYPIS)
    assert [x["comment"] for x in e] == ["sentinel-auto", "sentinel-honeypot"]
    assert e[1]["timeout"] == ""


def test_trvala_blokace_nahradi_casovou(monkeypatch):
    prikazy = []
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (prikazy.append(c), (True, ""))[1])
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    assert mikrotik.block_ip("203.0.113.9", "sentinel-honeypot", "")[0]
    assert "remove [find list=blocked_ips address=\"203.0.113.9\"]" in prikazy[0]
    assert "timeout=" not in prikazy[0]


def test_chyba_routeru_neni_uspech(monkeypatch):
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (
        True, "value of timeout is out of range (00:00:00 .. 35w3d13:13:56)\n"))
    assert mikrotik.block_ip("203.0.113.9", "x", "52w")[0] is False
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (
        True, "failure: already have such entry\n"))
    assert mikrotik.block_ip("203.0.113.9", "x", "1w")[0] is True


def test_expirace_jen_starych_honeypot(monkeypatch):
    stare = (datetime.now() - timedelta(days=400)).strftime("%Y-%m-%d %H:%M:%S")
    nove = (datetime.now() - timedelta(days=10)).strftime("%Y-%m-%d %H:%M:%S")
    monkeypatch.setitem(mikrotik.data_store, "lists", [
        {"list": "blocked_ips", "address": "203.0.113.1", "comment": "sentinel-honeypot", "timeout": "", "creation_time": stare},
        {"list": "blocked_ips", "address": "203.0.113.2", "comment": "sentinel-honeypot", "timeout": "", "creation_time": nove},
        {"list": "blocked_ips", "address": "203.0.113.3", "comment": "rucne", "timeout": "", "creation_time": stare},
    ])
    smazane = []
    monkeypatch.setattr(mikrotik, "unblock_ip", lambda ip: (smazane.append(ip), (True, ""))[1])
    assert mikrotik.expire_permanent("sentinel-honeypot", 365) == ["203.0.113.1"]
    assert smazane == ["203.0.113.1"]
