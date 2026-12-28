"""Services: paused ones, reports of a service kept across a restart, the list computed off the event loop."""
import json
import sqlite3
import threading
import time
from unittest.mock import AsyncMock, patch

import pytest
from fastapi.testclient import TestClient

HOUR, DAY = 3600, 86400


@pytest.fixture(autouse=True)
def env(monkeypatch, tmp_path):
    import app
    import db_init
    import service_checks
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(app, "_SVC_PATH", str(tmp_path / "services.json"))
    monkeypatch.setattr(app, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    _restart(service_checks, 0)
    return service_checks


@pytest.fixture
def client(env):
    import app
    with TestClient(app.app) as c:
        c.cookies.set(app._AUTH_COOKIE, app._make_token("a"))
        yield c


def _restart(sc, seconds_ago):
    """Alert started again `seconds_ago`: nothing is left in the memory."""
    for d in (sc._heartbeat_last, sc._heartbeat_grace, sc._svc_prev_state, sc._svc_cache):
        d.clear()
    sc._START_MONO = time.monotonic() - seconds_ago


def _svc(sc, **kw):
    svc = {"id": "hb", "name": "Backup", "type": "heartbeat", "heartbeat_interval": DAY, "token": "t~1", "enabled": True, **kw}
    sc._save_services([svc])
    return svc


def _check(sc, sid, ago, status, age=None):
    """A check stored `ago` seconds ago; age: how old the last report was then."""
    db = sqlite3.connect(sc.DB_PATH)
    db.execute("INSERT INTO service_checks (service_id, ts, status, response_ms, message) VALUES (?,?,?,?,'')",
               (sid, int(time.time()) - ago, status, None if age is None else age * 1000))
    db.commit()
    db.close()


async def _store(sc, svc, result=None):
    sent = []
    with patch.object(sc.bridge, "forward", new=AsyncMock(side_effect=sent.append)):
        await sc._store_check_result(svc, result or await sc._run_check(svc))
    return [e["state"] for e in sent]


# ── paused ────────────────────────────────────────────────────────────────────

def test_a_paused_service_is_neither_checked_nor_reported(client, env):
    _svc(env, id="p", type="tcp", host="192.0.2.1", port=1, enabled=False, last_result={"up": False, "message": "timeout"})
    _check(env, "p", 60, "up")
    with patch.object(env.bridge, "forward", new=AsyncMock()) as sent:
        assert client.post("/api/services/check").json() == []
        assert client.post("/api/services/p/check").status_code == 409
    assert not sent.called
    (s,) = client.get("/api/services").json()
    assert s["enabled"] is False and len(s["spark"]) == 1


def test_enabled_is_always_told(client, env):
    svc = _svc(env)
    del svc["enabled"]
    env._save_services([svc, {**svc, "id": "z", "enabled": 0}])
    assert [s["enabled"] for s in client.get("/api/services").json()] == [True, False]


# ── reports across a restart ──────────────────────────────────────────────────

@pytest.mark.asyncio
async def test_the_last_report_survives_a_restart(env):
    svc = _svc(env)
    _check(env, "hb", 600, "up", age=5 * HOUR)
    _restart(env, 300)
    r = await env._check_heartbeat(svc)
    assert r["up"] and abs(r["response_ms"] / 1000 - 5 * HOUR - 600) < 3


@pytest.mark.asyncio
async def test_a_dead_service_is_down_on_time_after_a_short_restart(env):
    svc = _svc(env, heartbeat_interval=HOUR)
    _check(env, "hb", 4250, "up", age=1450)             # last report 95 minutes ago
    _restart(env, 4200)                                 # started 25 minutes after it: a lost one would be followed by another
    assert not (await env._check_heartbeat(svc))["up"]


@pytest.mark.asyncio
async def test_a_report_due_while_alert_was_off_is_no_false_alarm(env):
    svc = _svc(env)
    _check(env, "hb", 10 * DAY, "up", age=HOUR)
    _restart(env, 300)
    assert await _store(env, svc) == []
    assert (await env._check_heartbeat(svc))["up"]      # also after the first check stored its own record
    env._heartbeat_grace["hb"] -= 1.5 * DAY             # nothing came in the time it has after the start
    assert await _store(env, svc) == ["down"]


@pytest.mark.asyncio
async def test_the_time_after_the_start_is_given_once(env):
    """A dead daily service and a restart every day: it must not be waited for again and again."""
    svc = _svc(env)
    _check(env, "hb", 60, "up", age=2 * DAY)            # up only thanks to the previous start
    _restart(env, 30)
    assert await _store(env, svc) == ["down"]


@pytest.mark.asyncio
async def test_a_service_that_was_down_stays_down_without_a_second_alarm(env):
    svc = _svc(env)
    _check(env, "hb", 5 * DAY, "down", age=2 * DAY)
    _restart(env, 300)
    assert await _store(env, svc) == []
    assert env._svc_last("hb")["status"] == "down"


@pytest.mark.asyncio
async def test_never_reported_stays_down(env):
    svc = _svc(env)
    _check(env, "hb", 5 * DAY, "down")
    _restart(env, 300)
    assert "no heartbeat" in (await env._check_heartbeat(svc))["message"]


def test_reports_write_only_when_the_state_changes(client, env):
    _svc(env)
    _check(env, "hb", 60, "down", age=2 * DAY)
    with patch.object(env.bridge, "forward", new=AsyncMock()) as sent:
        for _ in range(5):
            assert client.post("/api/heartbeat/hb", headers={"X-Heartbeat-Token": "t~1"}).status_code == 200
    assert [r["status"] for r in env._svc_db_history("hb")] == ["down", "up"]
    assert [c.args[0]["state"] for c in sent.call_args_list] == ["up"]


def test_a_report_of_a_paused_service_is_not_announced(client, env):
    _svc(env, enabled=False)
    with patch.object(env.bridge, "forward", new=AsyncMock()) as sent:
        assert client.post("/api/heartbeat/hb", headers={"X-Heartbeat-Token": "t~1"}).status_code == 200
    assert not sent.called and env._svc_db_history("hb") == []
    assert env._heartbeat_last["hb"]


@pytest.mark.asyncio
async def test_a_change_while_alert_was_off_is_announced(env):
    svc = _svc(env, type="ping", host="192.0.2.1")
    _check(env, "hb", 3 * DAY, "up")
    assert await _store(env, svc, {"up": False, "message": "no response"}) == ["down"]


# ── the list ──────────────────────────────────────────────────────────────────

def test_the_list_is_computed_off_the_event_loop_and_once(client, env, monkeypatch):
    _svc(env)
    _check(env, "hb", 600, "up", age=1)
    threads = []
    real = env._svc_uptime
    monkeypatch.setattr(env, "_svc_uptime", lambda sid, h: threads.append(threading.current_thread()) or real(sid, h))
    loops = []
    load = env._load_services
    monkeypatch.setattr("routes.services._load_services", lambda: loops.append(threading.current_thread()) or load())
    first = client.get("/api/services").json()
    assert first[0]["uptime_24h"] == first[0]["uptime_30d"] == 100
    assert len(threads) == 2 and loops[0] not in threads
    assert client.get("/api/services").json() == first and len(threads) == 2, "nothing new, nothing to compute"
    _check(env, "hb", 0, "down", age=700)
    assert client.get("/api/services").json()[0]["uptime_24h"] == 50 and len(threads) == 4
    json.dumps(first)


def test_a_failed_write_keeps_the_list_of_services(env, tmp_path):
    env._save_services([{"id": "a"}])
    with pytest.raises(TypeError):
        env._save_services([{"id": "b", "bad": object()}])
    assert env._load_services() == [{"id": "a"}]
    assert [p.name for p in tmp_path.iterdir() if "services" in p.name] == ["services.json"]
