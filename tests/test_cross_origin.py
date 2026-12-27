"""A page of another origin (a sibling subdomain is "same-site") must not act with the admin's login."""
import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import app
import app_core
import conf

SITE = "http://testserver"


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr("routes.live._query", lambda *a: [])            # the feed starts without a database
    c = TestClient(app.app)
    c.cookies.set(app_core._AUTH_COOKIE, app_core._make_token("a"))
    return c


@pytest.mark.parametrize("headers,allowed", [
    ({}, True),                                                         # not a browser
    ({"Origin": SITE}, True),
    ({"Sec-Fetch-Site": "same-origin", "Origin": "https://alert.example.org"}, True),   # proxy rewrites Host
    ({"Origin": "https://alert.example.org", "X-Forwarded-Host": "alert.example.org"}, False),  # peer is no proxy
    ({"Origin": "http://other.example.org"}, False),
    ({"Origin": "http://testserver:8443"}, True),                       # Host without a port: name only
    ({"Origin": "null"}, False),
    ({"Sec-Fetch-Site": "same-site"}, False),
])
def test_post_and_websocket(client, headers, allowed):
    assert (client.post("/api/logout-nonexistent", headers=headers).status_code != 403) is allowed
    if allowed:
        with client.websocket_connect("/ws/live", headers=headers) as ws:
            assert ws.receive_json()["type"] == "snapshot"
    else:
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("/ws/live", headers=headers) as ws:
                ws.receive_json()


def test_forwarded_host_from_a_trusted_proxy_and_allow_list(monkeypatch):
    c = TestClient(app.app, client=("127.0.0.1", 1))
    c.cookies.set(app_core._AUTH_COOKIE, app_core._make_token("a"))
    origin = {"Origin": "https://alert.example.org"}
    assert c.post("/api/x", headers=origin).status_code == 403
    assert c.post("/api/x", headers={**origin, "X-Forwarded-Host": "alert.example.org"}).status_code != 403
    monkeypatch.setattr(conf, "ALLOWED_ORIGINS", ["https://alert.example.org"])
    assert c.post("/api/x", headers=origin).status_code != 403


def test_without_a_login_nothing_changes():
    assert TestClient(app.app).post("/api/x", headers={"Origin": "http://other.example.org"}).status_code != 403
