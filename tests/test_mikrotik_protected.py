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
