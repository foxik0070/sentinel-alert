"""Every path that blocks on the router refuses a protected network (auto_block_ignore): single, batch and an
address given with surrounding spaces."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _router(monkeypatch):
    import mikrotik
    sent = []
    monkeypatch.setattr(mikrotik, "_run", lambda cmd, timeout=10: (sent.append(cmd) or (True, "")))
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    monkeypatch.setattr(mikrotik, "IGNORE", ["198.51.100.0/24", "2001:db8::/32"])
    return mikrotik, sent


def test_single_block_refuses_a_protected_address(monkeypatch):
    m, sent = _router(monkeypatch)
    for ip in ("198.51.100.20", "  198.51.100.21 ", "2001:db8::5"):
        ok, why = m.block_ip(ip)
        assert not ok and "whitelisted" in why
    assert sent == []


def test_batch_drops_protected_addresses_and_keeps_the_rest(monkeypatch):
    m, sent = _router(monkeypatch)
    n, _ = m.block_ips_batch(["198.51.100.20", "203.0.113.9", "2001:db8::5"])
    assert n == 1 and len(sent) == 1
    assert "203.0.113.9" in sent[0] and "198.51.100" not in sent[0] and "2001:db8" not in sent[0]


def test_batch_of_only_protected_addresses_sends_nothing(monkeypatch):
    m, sent = _router(monkeypatch)
    assert m.block_ips_batch(["198.51.100.20"])[0] == 0 and sent == []


def test_an_unprotected_address_is_blocked(monkeypatch):
    m, sent = _router(monkeypatch)
    assert m.block_ip("203.0.113.9")[0] and sent


PROTECTED = {"45.33.7.7": "public address of this network", "9.9.9.9": "public DNS", "45.33.0.53": "resolver", "45.33.0.1": "gateway",
             "45.33.0.9": "address of this machine", "45.33.1.4": "trusted_proxies", "100.64.1.1": "100.64.0.0/10"}


def test_own_addresses_are_never_blocked_on_any_path(monkeypatch, tmp_path, dns_list=__import__("mikrotik").PUBLIC_DNS):
    import socket

    import app_core
    import blocks
    import conf
    m, sent = _router(monkeypatch)
    (tmp_path / "resolv").write_text("# x\nnameserver 45.33.0.53\nnameserver fe80::1%eth0\nnameserver\nsearch example.org\n")
    (tmp_path / "route").write_text("Iface\tDestination\tGateway\neth0\t00000000\t0100212D\neth0\t0000212D\t00000000\n")

    class Udp:
        def __init__(self, family, kind): assert kind == socket.SOCK_DGRAM
        def __enter__(self): return self
        def __exit__(self, *a): pass
        def connect(self, to): pass
        def getsockname(self): return ("45.33.0.9", 1)
    monkeypatch.setattr(m.socket, "socket", Udp)
    for name, value in (("PUBLIC_DNS", dns_list), ("_own", (float("-inf"), frozenset())), ("RESOLV_CONF", str(tmp_path / "resolv")), ("ROUTES", str(tmp_path / "route"))):
        monkeypatch.setattr(m, name, value)
    monkeypatch.setattr(app_core, "HOME_IP", "45.33.7.7")
    monkeypatch.setattr(conf, "TRUSTED_PROXIES", conf._networks("45.33.1.0/28"))
    for ip, why in PROTECTED.items():
        ok, said = m.block_ip(ip, "sentinel-honeypot", "")
        assert not ok and why in said, (ip, said)
        assert app_core._auto_block_ignored(ip)                         # automatic blocks, playbooks, the exported lists
    assert not m.block_ip("::ffff:45.33.7.7")[0]
    assert m.block_ips_batch(list(PROTECTED), "sentinel-bulk", "4w")[0] == 0 and sent == []
    for push in (True, False):                                          # without the push a block is only its record
        monkeypatch.setattr(conf, "MIKROTIK_PUSH", push)
        monkeypatch.setattr(conf, "FEED_ROUTER", True)
        assert m.block_ip("45.33.9.9", "x", "1w")[0]
        assert not m.block_ip("45.33.7.7", "x", "1w")[0]
    assert [b["ip"] for b in blocks.valid()] == ["45.33.9.9"]
