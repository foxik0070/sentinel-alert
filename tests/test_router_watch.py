"""Blocking on the router that keeps failing is reported, and again when it recovers."""
from datetime import datetime, timedelta

import pytest

import mikrotik
import router_watch

NOW = datetime(2026, 1, 1, 12, 0)


@pytest.fixture
def router(tmp_path, monkeypatch):
    key = tmp_path / "key"
    key.write_text("x")
    sent = []
    monkeypatch.setattr(router_watch, "STATE_PATH", str(tmp_path / "watch.json"))
    monkeypatch.setattr(router_watch, "_failing_since", None)
    monkeypatch.setattr(router_watch.alerts, "notify", lambda *a, **k: sent.append(a))
    for name, value in (("MIKROTIK_HOST", "192.0.2.1"), ("MIKROTIK_AUTO_BLOCK", True), ("MODE_TYPE", "home")):
        monkeypatch.setattr(router_watch.conf, name, value)
    monkeypatch.setattr(mikrotik, "_ssh_key", str(key))
    monkeypatch.setattr(mikrotik, "IGNORE", [])                  # other tests leave their whitelist there
    monkeypatch.setattr(mikrotik, "block_failures", None)
    monkeypatch.setitem(mikrotik.data_store, "connected", True)
    monkeypatch.setitem(mikrotik.data_store, "last_error", "")
    return key, sent


def run(minutes):
    router_watch.tick(None, NOW + timedelta(minutes=minutes))


def test_missing_key_is_reported_after_a_while_and_recovers(router, monkeypatch):
    key, sent = router
    run(0)
    assert router_watch.finding() is None
    key.unlink()
    monkeypatch.setitem(mikrotik.data_store, "connected", False)
    monkeypatch.setitem(mikrotik.data_store, "last_error", "Permission denied (publickey)")
    run(1)
    run(5)
    assert not sent
    run(11)
    run(12)
    assert len(sent) == 1 and router_watch.finding()["details"]["cause"] == "key"
    key.write_text("x")
    monkeypatch.setitem(mikrotik.data_store, "connected", True)
    monkeypatch.setitem(mikrotik.data_store, "last_error", "")
    run(13)
    assert len(sent) == 2 and router_watch.finding()["status"] == "ok"


def test_missing_key_with_a_working_default_key_is_no_alarm(router):
    key, sent = router
    key.unlink()                                                    # ssh falls back to its default identities
    run(0)
    run(10)
    assert not sent and router_watch.finding() is None


def test_refused_login(router, monkeypatch):
    monkeypatch.setitem(mikrotik.data_store, "connected", False)
    monkeypatch.setitem(mikrotik.data_store, "last_error", "Permission denied (publickey)")
    run(0)
    run(10)
    assert router_watch.finding()["details"]["cause"] == "connect"


def test_refused_block_commands_need_a_successful_block_to_recover(router, monkeypatch):
    monkeypatch.setattr(mikrotik, "_run", lambda *a, **k: (True, "failure: not enough permissions"))
    for _ in range(3):
        assert not mikrotik.block_ip("198.51.100.7")[0]
    run(0)
    run(10)
    assert router_watch.finding()["details"]["cause"] == "block"
    monkeypatch.setattr(mikrotik, "block_failures", None)           # a restart: nothing is known yet
    run(11)
    assert router_watch.finding()["status"] == "active"
    monkeypatch.setattr(mikrotik, "block_failures", 0)
    run(12)
    assert router_watch.finding()["status"] == "ok"


def test_switched_off_ends_the_alarm(router, monkeypatch):
    key, sent = router
    key.unlink()
    monkeypatch.setitem(mikrotik.data_store, "connected", False)
    monkeypatch.setitem(mikrotik.data_store, "last_error", "Permission denied (publickey)")
    run(0)
    run(10)
    monkeypatch.setattr(router_watch.conf, "MIKROTIK_AUTO_BLOCK", False)
    run(11)
    assert router_watch.finding()["status"] == "ok" and len(sent) == 2


def test_refused_batch_is_not_a_recovery(monkeypatch):
    import mikrotik
    monkeypatch.setattr(mikrotik, "block_failures", 3)
    monkeypatch.setattr(mikrotik, "is_whitelisted", lambda ip: False)     # other tests leave a whitelist
    monkeypatch.setattr(mikrotik, "_queue_add", lambda *a: None)
    monkeypatch.setattr(mikrotik, "_queue_discard", lambda *a: None)
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    monkeypatch.setattr(mikrotik, "_run", lambda *a, **k: (True, "failure: not enough permissions (9)"))
    mikrotik.block_ips_batch(["198.51.100.7"])
    assert mikrotik.block_failures == 4
    monkeypatch.setattr(mikrotik, "_run", lambda *a, **k: (True, "failure: already have such entry"))
    mikrotik.block_ips_batch(["198.51.100.7"])
    assert mikrotik.block_failures == 0
