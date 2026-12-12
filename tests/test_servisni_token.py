"""Service token for Sentinel: only MikroTik block / unblock / blocked list."""
import pytest
from fastapi.testclient import TestClient

TOK = "s" * 40


@pytest.fixture
def klient(monkeypatch, tmp_path):
    import app as _app
    import conf
    import db_init
    import mikrotik
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", TOK)
    volani = []
    monkeypatch.setattr(mikrotik, "block_ip", lambda ip, c, t: (volani.append(("block", ip, c, t)), (True, ""))[1])
    monkeypatch.setattr(mikrotik, "unblock_ip", lambda ip: (volani.append(("unblock", ip)), (True, ""))[1])
    monkeypatch.setitem(mikrotik.data_store, "lists", [])
    monkeypatch.setattr(_app.asyncio, "run_coroutine_threadsafe", lambda coro, loop: coro.close())
    with TestClient(_app.app) as k:
        yield k, volani


def test_token_blokuje_verejnou(klient):
    k, v = klient
    r = k.post("/api/mikrotik/block", json={"ip": "1.2.3.4", "comment": "sentinel-aegis", "timeout": "30d"},
               headers={"X-Service-Token": TOK})
    assert r.status_code == 200 and r.json()["ok"] and v[0] == ("block", "1.2.3.4", "sentinel-aegis", "30d")


def test_token_neblokuje_privatni(klient):
    k, v = klient
    r = k.post("/api/mikrotik/block", json={"ip": "192.168.1.5"}, headers={"X-Service-Token": TOK})
    assert r.status_code == 400 and not v


def test_spatny_token_ani_query(klient):
    k, v = klient
    assert k.post("/api/mikrotik/block", json={"ip": "1.2.3.4"}, headers={"X-Service-Token": "x"}).status_code == 401
    assert k.post("/api/mikrotik/block?token=" + TOK, json={"ip": "1.2.3.4"}).status_code == 401
    assert not v


def test_odblokovani_a_seznam(klient):
    k, v = klient
    assert k.post("/api/mikrotik/unblock", json={"ip": "1.2.3.4"}, headers={"X-Service-Token": TOK}).json()["ok"]
    assert k.get("/api/mikrotik/blocked", headers={"X-Service-Token": TOK}).status_code == 200


def test_token_neplati_jinde(klient):
    k, _ = klient
    assert k.get("/api/mikrotik/data", headers={"X-Service-Token": TOK}).status_code == 401
