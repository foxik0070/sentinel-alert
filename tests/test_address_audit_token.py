"""Sentinel reads what Alert knows about an address with the service token; nobody gets it without one."""
import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def client(monkeypatch, tmp_path):
    import app as _app
    import conf
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db)
    monkeypatch.setattr(db_init, "DB_PATH", db)
    db_init.init()
    monkeypatch.setattr(conf, "MIKROTIK_SERVICE_TOKEN", "s" * 40)
    with TestClient(_app.app) as k:
        yield k


def test_token_is_needed(client, monkeypatch):
    import intel_ext
    asked = []
    monkeypatch.setattr(intel_ext, "enrich_all", lambda ip: asked.append(ip) or {"abuseipdb": {"configured": False}})
    good, bad = {"X-Service-Token": "s" * 40}, {"X-Service-Token": "x" * 40}
    for path in ("/api/ip/8.8.4.4/intel", "/api/ip/8.8.4.4/enrich"):
        assert client.get(path).status_code == 401
        assert client.get(path, headers=bad).status_code == 401
        assert client.get(path, headers=good).status_code == 200
    assert asked == ["8.8.4.4"]


def test_private_address_is_not_sent_out(client, monkeypatch):
    import intel_ext
    monkeypatch.setattr(intel_ext, "enrich_all", lambda ip: pytest.fail("sent out"))
    assert client.get("/api/ip/10.0.0.1/enrich", headers={"X-Service-Token": "s" * 40}).status_code == 400
