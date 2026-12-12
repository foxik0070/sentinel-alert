"""Websocket: bez prihlaseni se spojeni neprijme (verejny globus zrusen).

Websocket /ws/live nemel ZADNOU autentizaci. Kazda udalost z fronty —
inventar LAN (`device`), stav sledovanych stroju (`host`: OS, jadro, CVE,
firewall), logy, vysledky kontrol sluzeb — sla komukoli, kdo se pripojil.
Tim se obchazelo uzavreni /api/fsc/* a dalsich REST cest: tatáz data tekla
otevrenym kanalem.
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
    _app._log_buffer.append({"type": "log", "msg": "INTERNI LOG", "level": "info"})
    return db_path


def _snimek(prihlasen):
    import app as _app
    with TestClient(_app.app) as c:
        if prihlasen:
            c.cookies.set("sa_token", _app._make_token("a"))
        with c.websocket_connect("/ws/live") as ws:
            return ws.receive_json()


def test_neprihlaseny_odmitnut():
    import app as _app
    from starlette.websockets import WebSocketDisconnect
    with TestClient(_app.app) as c:
        with pytest.raises(WebSocketDisconnect) as e:
            with c.websocket_connect("/ws/live") as ws:
                ws.receive_json()
    assert e.value.code == 4401


def test_prihlaseny_snimek_s_logy():
    s = _snimek(prihlasen=True)
    assert any("INTERNI LOG" in str(x) for x in s["logs"])


def test_verejne_jsou_jen_utoky_a_bany():
    import app as _app
    assert _app._VEREJNE_UDALOSTI == frozenset({"attack", "ban"})
    for t in ("device", "host", "log", "service", "router", "dns",
              "tcp", "http", "ping", "heartbeat"):
        assert t not in _app._VEREJNE_UDALOSTI, t


class _FalesnyWS:
    def __init__(self):
        self.prijato = []

    async def send_json(self, ev):
        self.prijato.append(ev)


def _rozesli(udalosti, verejny, prihlaseny):
    """Projde rozesilaci logiku nad dvema klienty."""
    import app as _app
    _app._clients.clear()
    _app._clients_auth.clear()
    _app._clients.update({verejny, prihlaseny})
    _app._clients_auth.add(prihlaseny)

    async def beh():
        for ev in udalosti:
            await _app._broadcast_queue.put(ev)
        ukol = asyncio.ensure_future(_app._broadcaster())
        for _ in range(50):
            await asyncio.sleep(0)
            if _app._broadcast_queue.empty():
                break
        await asyncio.sleep(0.05)
        ukol.cancel()

    asyncio.new_event_loop().run_until_complete(beh())
    _app._clients.clear()
    _app._clients_auth.clear()


def test_rozesilani_filtruje_podle_prihlaseni():
    import app as _app
    _app._broadcast_queue = asyncio.Queue()
    v, p = _FalesnyWS(), _FalesnyWS()
    udalosti = [
        {"type": "attack", "src_ip": "203.0.113.5"},
        {"type": "device", "mac": "aa:bb", "ip": "192.168.2.10"},
        {"type": "host", "os": "Debian", "cve": 3},
        {"type": "log", "msg": "interni"},
        {"type": "ban", "ip": "203.0.113.6"},
    ]
    _rozesli(udalosti, v, p)
    typy_v = [e["type"] for e in v.prijato]
    typy_p = [e["type"] for e in p.prijato]
    assert typy_v == ["attack", "ban"], typy_v
    assert set(typy_p) >= {"attack", "device", "host", "log", "ban"}, typy_p
