"""Blocks Sentinel holds and Alert lost are added back quietly, except those a person removed here."""
import time

import pytest
from fastapi.testclient import TestClient

import app
import app_core
import blocks
import conf
import db_init
import mikrotik

A, B, C = "1.2.3.4", "1.2.3.5", "1.2.3.6"
HEAD = {"X-Service-Token": "t" * 40}


@pytest.fixture
def client(monkeypatch, tmp_path):
    db = str(tmp_path / "alerts.db")
    for m in (app, app_core, db_init, blocks):
        monkeypatch.setattr(m, "DB_PATH", db)
    db_init.init()
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", "t" * 40)
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", False)
    monkeypatch.setattr(conf, "FEED_ROUTER", True)
    monkeypatch.setattr(mikrotik, "IGNORE", [C])
    return TestClient(app.app)


def _send(client, *items):
    return client.post("/api/mikrotik/restore", headers=HEAD, json={"items": list(items)})


def _item(ip, since=-3600, until=86400):
    now = time.time()
    return {"ip": ip, "since": now + since, "until": now + until if until else 0, "comment": "sentinel-aegis-blacklist"}


def test_needs_the_service_token(client):
    assert client.post("/api/mikrotik/restore", json={"items": []}).status_code == 401


def test_adds_the_missing_and_keeps_the_present(client):
    blocks.record([A], "sentinel-auto", 100, seen=False)
    rev = blocks.rev()
    d = _send(client, _item(A), _item(B), _item(C), _item("192.168.1.1"), _item("1.2.3.7", until=-5), {"ip": "x"}).json()
    assert (d["added"], d["unblocked"]) == (1, [])
    have = {b["ip"]: b for b in blocks.valid()}
    assert set(have) == {A, B} and have[A]["comment"] == "sentinel-auto"
    assert have[B]["until"] == pytest.approx(time.time() + 86400, abs=30)
    assert blocks.rev() > rev
    assert _send(client, _item(B)).json()["added"] == 0


def test_an_expired_record_does_not_stand_in_the_way(client):
    with blocks._db() as conn, conn:
        conn.execute("INSERT INTO blocks VALUES (?,?,?,?,0)", (A, "short-auto", time.time() - 5, time.time() - 99))
    assert _send(client, _item(A)).json()["added"] == 1


def test_an_address_a_person_unblocked_stays_out(client):
    app_core._audit("192.0.2.9", "mikrotik_unblock", A)
    d = _send(client, _item(A)).json()
    assert (d["added"], d["unblocked"]) == (0, [A])
    assert _send(client, _item(A, since=60)).json()["added"] == 1      # blocked again later


def test_the_router_decides_with_the_ssh_push(client, monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    assert _send(client, _item(A)).json()["supported"] is False
    assert blocks.valid() == []
