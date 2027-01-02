"""Websocket: without login the connection is not accepted (public globe removed).

The /ws/live websocket had NO authentication. Every event from the queue —
LAN inventory (`device`), state of watched machines (`host`: OS, kernel, CVE,
firewall), logs, service check results — went to anyone who connected.
That bypassed locking down /api/fsc/* and other REST paths: the same data flowed
through an open channel.
"""
import asyncio

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def tmp_data_dir(monkeypatch, tmp_path):
    import app as _app
    import db_init
    data = tmp_path / "data"
    data.mkdir()
    db_path = str(data / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db_path)
    monkeypatch.setattr(db_init, "DB_PATH", db_path)
    db_init.init()
    _app._log_buffer.clear()
    _app._log_buffer.append({"type": "log", "msg": "INTERNAL LOG", "level": "info"})
    return db_path


def _snapshot(logged_in):
    import app as _app
    with TestClient(_app.app) as c:
        if logged_in:
            c.cookies.set("sa_token", _app._make_token("a"))
        with c.websocket_connect("/ws/live") as ws:
            return ws.receive_json()


def test_anonymous_rejected():
    import app as _app
    from starlette.websockets import WebSocketDisconnect
    with TestClient(_app.app) as c:
        with pytest.raises(WebSocketDisconnect) as e:
            with c.websocket_connect("/ws/live") as ws:
                ws.receive_json()
    assert e.value.code == 4401


def test_logged_in_snapshot_with_logs():
    s = _snapshot(logged_in=True)
    assert any("INTERNAL LOG" in str(x) for x in s["logs"])


def test_only_attacks_and_bans_are_public():
    import app as _app
    assert _app._PUBLIC_EVENTS == frozenset({"attack", "ban"})
    for t in ("device", "host", "log", "service", "router", "dns",
              "tcp", "http", "ping", "heartbeat"):
        assert t not in _app._PUBLIC_EVENTS, t


class _FakeWS:
    def __init__(self):
        self.received = []

    async def send_json(self, ev):
        self.received.append(ev)


def _broadcast(events, public, logged_in):
    """Runs the broadcast logic over two clients."""
    import app as _app
    _app._clients.clear()
    _app._clients_auth.clear()
    _app._clients.update({public, logged_in})
    _app._clients_auth.add(logged_in)

    async def run_():
        for ev in events:
            await _app._broadcast_queue.put(ev)
        task = asyncio.ensure_future(_app._broadcaster())
        for _ in range(50):
            await asyncio.sleep(0)
            if _app._broadcast_queue.empty():
                break
        await asyncio.sleep(0.05)
        task.cancel()

    asyncio.new_event_loop().run_until_complete(run_())
    _app._clients.clear()
    _app._clients_auth.clear()


def test_broadcast_filters_by_login():
    import app as _app
    _app._broadcast_queue = asyncio.Queue()
    v, p = _FakeWS(), _FakeWS()
    events = [
        {"type": "attack", "src_ip": "203.0.113.5"},
        {"type": "device", "mac": "aa:bb", "ip": "192.168.77.10"},
        {"type": "host", "os": "Debian", "cve": 3},
        {"type": "log", "msg": "interni"},
        {"type": "ban", "ip": "203.0.113.6"},
    ]
    _broadcast(events, v, p)
    public_types = [e["type"] for e in v.received]
    private_types = [e["type"] for e in p.received]
    assert public_types == ["attack", "ban"], public_types
    assert set(private_types) >= {"attack", "device", "host", "log", "ban"}, private_types
