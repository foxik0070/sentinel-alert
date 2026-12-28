"""Proxy: legitimate traffic is not an attack.

Previously every external connection to the proxy was reported as an attack — even our own client
from work, which hit its service every minute, and it got blocked.
"""
import mikrotik
import proxy_monitor as pm


def test_passed_to_backend_is_not_attack(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    assert pm.is_attack(4434, "ha.example.org", "203.0.113.9") is False


def test_dropped_on_port_1_is_attack(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    assert pm.is_attack(1, "jellyfin.example.org", "203.0.113.9") is True


def test_no_sni_is_attack(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    assert pm.is_attack(4434, "", "203.0.113.9") is True
    assert pm.is_attack(4434, "-", "203.0.113.9") is True


def test_whitelist_is_not_attack_even_when_dropped(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", ["198.51.100.0/24"])
    assert pm.is_attack(1, "git.example.org", "198.51.100.233") is False


def test_only_attacks_go_to_globe(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    attacks = []
    monkeypatch.setattr(pm, "_on_attack", attacks.append)
    monkeypatch.setattr(pm.geoip, "lookup", lambda ip: (50.0, 14.0, "XX", "isp"))
    pm._seen.clear()
    line = '{ip} [02/Dec/2026:10:00:0{s} +0100] "{dom}" -> {dst}:{port} {tx}/{rx} 0.1s'
    for s, (ip, dom, dst, port, tx, rx) in enumerate([
            ("9.9.9.9", "ha.example.org", "10.0.0.5", 4434, 500, 900),
            ("1.1.1.1", "jellyfin.example.org", "127.0.0.1", 1, 0, 0)]):
        pm._process_lines([line.format(ip=ip, s=s, dom=dom, dst=dst, port=port, tx=tx, rx=rx)])
    assert [u["src_ip"] for u in attacks] == ["1.1.1.1"]
