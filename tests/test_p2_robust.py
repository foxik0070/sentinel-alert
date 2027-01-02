"""Cached reputation and its quota, saved threat lists and the search in them, event queues over a restart, the missed
backup, metrics, --check, the daily look at security headers, the scanner's database work."""
import asyncio
import ipaddress
import os
import time

import pytest
from fastapi.testclient import TestClient

import app as app_module
import bridge
import conf
import intel_ext
import selfcheck_cli
import service_checks
import siem_export
import threatintel


def test_a_reputation_is_asked_once_a_day_and_a_used_up_quota_is_left_alone(monkeypatch):
    monkeypatch.setattr(intel_ext, "_cache", {})
    monkeypatch.setattr(intel_ext, "_paused", {})
    asked = []

    def abuseipdb(ip):
        asked.append(ip)
        return {"configured": True, "score": 1}

    assert intel_ext._lookup("abuseipdb", abuseipdb, "192.0.2.1")["score"] == 1
    assert intel_ext._lookup("abuseipdb", abuseipdb, "192.0.2.1")["cached"] is True and len(asked) == 1

    def full(ip):
        asked.append(ip)
        return {"configured": True, "error": "429", "quota": True}

    intel_ext._lookup("vt", full, "192.0.2.1")
    assert intel_ext._lookup("vt", full, "192.0.2.2")["quota"] is True and len(asked) == 2


def test_threat_lists_survive_a_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(threatintel, "_ips", set())
    monkeypatch.setattr(threatintel, "_nets", [])
    monkeypatch.setitem(threatintel._meta, "enabled", True)
    name = next(iter(threatintel.FEEDS))
    monkeypatch.setattr(threatintel, "_cache", {name: {"ips": {"192.0.2.9"}, "updated": "x",
                                                       "nets": [ipaddress.ip_network("198.51.100.0/24")]}})
    threatintel._save_cache()
    monkeypatch.setattr(threatintel, "_cache", {})
    threatintel._load_cache()
    assert threatintel.is_known_bad("192.0.2.9") and threatintel.is_known_bad("198.51.100.77")
    assert not threatintel.is_known_bad("198.51.101.1")


def test_the_search_in_networks_agrees_with_a_full_walk(monkeypatch):
    nets = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "10.1.0.0/16", "192.0.2.0/25", "192.0.2.128/25",
                                              "2001:db8::/32")]
    monkeypatch.setattr(threatintel, "_ips", set())
    monkeypatch.setattr(threatintel, "_nets", nets)
    monkeypatch.setitem(threatintel._meta, "enabled", True)
    for ip in ("9.255.255.255", "10.0.0.0", "10.255.255.255", "11.0.0.0", "192.0.2.127", "192.0.2.128", "192.0.3.0",
               "2001:db8::1", "2001:db9::1"):
        assert threatintel.is_known_bad(ip) is any(ipaddress.ip_address(ip) in n for n in nets), ip


@pytest.mark.asyncio
async def test_waiting_events_survive_a_restart(tmp_path, monkeypatch):
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path))
    monkeypatch.setattr(bridge, "SENTINEL_URL", "http://192.0.2.1/api")

    async def never():
        await asyncio.sleep(3600)

    monkeypatch.setattr(bridge, "_send_queued", never)
    bridge._reset_queue()
    bridge._queue.append({"plugin": "p"})
    bridge.save_queue()
    bridge._reset_queue()
    bridge.load_queue()
    assert list(bridge._queue) == [{"plugin": "p"}] and not os.path.exists(tmp_path / "bridge_queue.json")
    bridge._sender.cancel()
    bridge._reset_queue()

    monkeypatch.setattr(siem_export, "_enabled", True)
    siem_export.push({"a": 1})
    siem_export.save_queue()
    while not siem_export._q.empty():
        siem_export._q.get_nowait()
    siem_export.load_queue()
    assert siem_export._q.get_nowait() == {"a": 1}


def test_a_missed_backup_is_caught_up(tmp_path):
    assert app_module.backup_overdue(str(tmp_path)) is False            # a new installation
    p = tmp_path / "alerts-20000101-040000.db"
    p.write_text("x")
    assert app_module.backup_overdue(str(tmp_path)) is False
    assert app_module.backup_overdue(str(tmp_path), time.time() + 27 * 3600) is True


def test_metrics_say_blocks_trap_and_backup(tmp_path, monkeypatch):
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(app_module, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    with TestClient(app_module.app) as c:
        c.cookies.set(app_module._AUTH_COOKIE, app_module._make_token("a"))
        text = c.get("/metrics").text
    for line in ('sentinel_blocks{state="active"} 0', 'sentinel_blocks{state="queued"}', "sentinel_honeypot_ok "):
        assert line in text


def test_check_says_what_is_wrong(monkeypatch, capsys):
    monkeypatch.setattr(selfcheck_cli, "_config", lambda: ["[server] port: expected a number"])
    assert selfcheck_cli.main() == 1
    out = capsys.readouterr().out
    assert "FAIL  configuration: [server] port" in out and "web port" in out


@pytest.mark.asyncio
async def test_security_headers_are_looked_at_once_a_day(tmp_path, monkeypatch):
    monkeypatch.setattr(service_checks, "_SVC_PATH", str(tmp_path / "s.json"))
    svc = {"id": "s", "type": "http", "target": "https://example.org", "notify": False}
    service_checks._save_services([svc])
    asked = []

    async def look(url, verify=True):
        asked.append(url)
        return [{"name": "HSTS", "status": "ok", "detail": ""}]

    async def forward(ev):
        pass

    monkeypatch.setattr(service_checks, "_check_security", look)
    monkeypatch.setattr(service_checks, "_svc_db_store", lambda *a: None)
    monkeypatch.setattr(service_checks.bridge, "forward", forward)
    for _ in range(2):
        result = {"id": "s", "up": True}
        await service_checks._store_check_result(svc, result)
    assert len(asked) == 1 and result["security"][0]["name"] == "HSTS"
