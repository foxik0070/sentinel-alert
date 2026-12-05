"""Proxy: regulerni provoz neni utok.

Driv se kazde vnejsi spojeni na proxy hlasilo jako utok — i vlastni klient
z prace, ktery chodil kazdou minutu na svou sluzbu, a dostaval blokaci.
"""
import mikrotik
import proxy_monitor as pm


def test_predano_na_backend_neni_utok(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    assert pm.je_utok(4434, "ha.example.org", "203.0.113.9") is False


def test_zahozeno_na_port_1_je_utok(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    assert pm.je_utok(1, "jellyfin.example.org", "203.0.113.9") is True


def test_bez_sni_je_utok(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    assert pm.je_utok(4434, "", "203.0.113.9") is True
    assert pm.je_utok(4434, "-", "203.0.113.9") is True


def test_whitelist_neni_utok_ani_pri_zahozeni(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", ["198.51.100.0/24"])
    assert pm.je_utok(1, "git.example.org", "198.51.100.233") is False


def test_jen_utoky_jdou_na_globus(monkeypatch):
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    utoky = []
    monkeypatch.setattr(pm, "_on_attack", utoky.append)
    monkeypatch.setattr(pm.geoip, "lookup", lambda ip: (50.0, 14.0, "XX", "isp"))
    pm._seen.clear()
    radek = '{ip} [02/Dec/2026:10:00:0{s} +0100] "{dom}" -> {dst}:{port} {tx}/{rx} 0.1s'
    for s, (ip, dom, dst, port, tx, rx) in enumerate([
            ("9.9.9.9", "ha.example.org", "10.0.0.5", 4434, 500, 900),
            ("1.1.1.1", "jellyfin.example.org", "127.0.0.1", 1, 0, 0)]):
        pm._process_lines([radek.format(ip=ip, s=s, dom=dom, dst=dst, port=port, tx=tx, rx=rx)])
    assert [u["src_ip"] for u in utoky] == ["1.1.1.1"]
