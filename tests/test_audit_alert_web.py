"""Findings of the security audit in the web part of Alert."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_viewer_cannot_read_the_api_token():
    import app as _app
    import conf
    from fastapi.testclient import TestClient
    sample = os.urandom(8).hex()
    conf.AUTH_API_TOKEN = sample
    try:
        with TestClient(_app.app) as k:
            k.cookies.set("sa_token", _app._make_token("v"))
            r = k.get("/api/token")
            assert r.status_code == 401 and sample not in r.text
            k.cookies.set("sa_token", _app._make_token("a"))
            assert k.get("/api/token").json()["token"] == sample
    finally:
        conf.AUTH_API_TOKEN = ""


def test_api_schema_pages_are_not_published():
    import app as _app
    from fastapi.testclient import TestClient
    with TestClient(_app.app) as k:
        for path in ("/openapi.json", "/docs", "/redoc"):
            assert k.get(path).status_code == 404, path


def test_login_cookie_is_secure_only_over_https():
    import app as _app
    from types import SimpleNamespace
    from starlette.datastructures import Headers

    def req(scheme, peer, hdr=None):
        return SimpleNamespace(url=SimpleNamespace(scheme=scheme), client=SimpleNamespace(host=peer), headers=Headers(hdr or {}))
    assert _app._is_https(req("https", "198.51.100.4"))
    assert not _app._is_https(req("http", "198.51.100.4"))
    # X-Forwarded-Proto is believed only from the proxy on this machine
    assert _app._is_https(req("http", "127.0.0.1", {"X-Forwarded-Proto": "https"}))
    assert not _app._is_https(req("http", "198.51.100.4", {"X-Forwarded-Proto": "https"}))


def test_credentials_are_compared_in_constant_time():
    import pathlib
    src = (pathlib.Path(__file__).resolve().parent.parent / "routes" / "auth.py").read_text(encoding="utf-8")
    login = src.split('def login(')[1].split('@router.')[0]
    assert "== conf.AUTH_PASSWORD" not in login and "== conf.AUTH_VIEWER_PASSWORD" not in login
    assert login.count("_same(") + login.count("password_ok(") >= 4


def test_viewer_cannot_export_the_audit_log():
    import app as _app
    from fastapi.testclient import TestClient
    with TestClient(_app.app) as k:
        k.cookies.set("sa_token", _app._make_token("v"))
        assert k.get("/api/export/audit_log?fmt=json").status_code == 403
        k.cookies.set("sa_token", _app._make_token("a"))
        assert k.get("/api/export/audit_log?fmt=json").status_code != 403


def test_uvicorn_does_not_rewrite_the_client_address():
    """With proxy_headers uvicorn would replace the peer by the client's own X-Forwarded-For before _client_ip."""
    import pathlib
    src = (pathlib.Path(__file__).resolve().parent.parent / "app.py").read_text(encoding="utf-8")
    assert "proxy_headers=False" in src.split("uvicorn.run(")[1][:300]
