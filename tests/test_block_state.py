"""Automatic blocking: what counts, what is remembered and where unban may connect."""
from unittest.mock import patch

from fastapi.testclient import TestClient

import app as alert_app
import app_core
import collector
import playbooks


def test_webhook_events_do_not_count_toward_blocking(monkeypatch):
    done = []
    monkeypatch.setattr(playbooks, "load_rules", lambda: [{"name": "r", "match": {"min_hits": 3}, "actions": ["block"]}])
    monkeypatch.setitem(playbooks._cb, "block", lambda ip, why: done.append(ip))
    playbooks._hits.clear()
    for _ in range(5):
        playbooks.evaluate({"src_ip": "8.8.8.8", "source": "webhook"})
    playbooks.evaluate({"src_ip": "8.8.8.8", "source": "honeypot"})
    assert done == []
    for _ in range(2):
        playbooks.evaluate({"src_ip": "8.8.8.8", "source": "honeypot"})
    assert done == ["8.8.8.8"]


def test_a_sent_block_is_forgotten_after_a_while(monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(app_core.time, "monotonic", lambda: now[0])
    seen = app_core._auto_blocked
    seen.add("8.8.4.4")
    assert "8.8.4.4" in seen
    now[0] += app_core._AUTO_BLOCKED_TTL + 1
    assert "8.8.4.4" not in seen


def test_unban_only_on_a_monitored_host(monkeypatch):
    called = []
    monkeypatch.setattr(collector, "discover_hosts", lambda: ["web1"])
    monkeypatch.setattr(collector, "fail2ban_unban", lambda h, j, i: (called.append(h), (True, ""))[1])
    with patch("routes.firewall._is_authed", lambda *a, **k: True), TestClient(alert_app.app) as client:
        bad = client.post("/api/fail2ban/unban", json={"host": "other.example.org", "jail": "sshd", "ip": "192.0.2.1"})
        good = client.post("/api/fail2ban/unban", json={"host": "web1", "jail": "sshd", "ip": "192.0.2.1"})
    assert bad.status_code == 400 and good.json()["ok"] and called == ["web1"]


def test_manual_unblock_holds_the_address_and_forgets_its_hits(monkeypatch):
    import mikrotik
    now = [1000.0]
    monkeypatch.setattr(app_core.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(mikrotik, "unblock_ip", lambda ip: (True, ""))
    app_core._auto_hits["8.8.4.4"] = 7
    with patch("routes.firewall._is_authed", lambda *a, **k: True), TestClient(alert_app.app) as client:
        client.post("/api/mikrotik/unblock", json={"ip": "8.8.4.4"})
    now[0] += app_core._AUTO_BLOCKED_TTL * 100
    assert "8.8.4.4" in app_core._auto_blocked and "8.8.4.4" not in app_core._auto_hits
    app_core._auto_blocked.discard("8.8.4.4")


def test_an_address_the_router_already_has_is_not_a_new_block(monkeypatch, tmp_path):
    import escalation
    import mikrotik
    done = []
    db = str(tmp_path / "e.db")
    assert escalation.next_timeout("8.8.4.4", ["1d", "1w"], db=db, record=False) == "1d"
    assert escalation.level("8.8.4.4", db) == 0
    monkeypatch.setattr(mikrotik, "_run", lambda cmd, **k: (True, "failure: already have such entry"))
    ok, out = mikrotik.block_ip("8.8.4.4", "sentinel-auto", "1w")
    assert ok and mikrotik.already_blocked(out)
    assert not mikrotik.already_blocked("")


def test_router_key_is_optional_and_falls_back_to_the_shared_one():
    import pathlib
    root = pathlib.Path(__file__).resolve().parent.parent
    assert '_s("mikrotik", "ssh_key",    "")' in (root / "conf.py").read_text()
    assert "ssh_key=conf.MIKROTIK_SSH_KEY or conf.SSH_KEY" in (root / "app.py").read_text()
