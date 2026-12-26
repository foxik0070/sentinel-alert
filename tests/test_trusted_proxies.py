"""[server] trusted_proxies: forwarded headers count from this machine and from the listed proxies only."""
from starlette.datastructures import Headers

import app as _app
import conf


class _Req:
    def __init__(self, peer, headers=None):
        self.client = type("C", (), {"host": peer})()
        self.headers = Headers({k.lower(): v for k, v in (headers or {}).items()})
        self.url = type("U", (), {"scheme": "http"})()
        self.cookies = {}


HDR = {"X-Forwarded-For": "192.0.2.66, 203.0.113.8", "X-Forwarded-Proto": "https"}


def test_unlisted_peer_is_not_believed(monkeypatch):
    monkeypatch.setattr(conf, "TRUSTED_PROXIES", [])
    assert _app._client_ip(_Req("198.51.100.4", HDR)) == "198.51.100.4"
    assert not _app._is_https(_Req("198.51.100.4", HDR))


def test_listed_proxy_and_network(monkeypatch):
    monkeypatch.setattr(conf, "TRUSTED_PROXIES", conf._networks("198.51.100.4, 192.0.2.0/28"))
    for peer in ("198.51.100.4", "192.0.2.3", "::ffff:198.51.100.4", "127.0.0.1"):
        assert _app._client_ip(_Req(peer, HDR)) == "203.0.113.8", peer
        assert _app._is_https(_Req(peer, HDR)), peer
    assert _app._client_ip(_Req("198.51.100.5", HDR)) == "198.51.100.5"
    both = {"X-Real-IP": "192.0.2.66", "X-Forwarded-For": "203.0.113.8"}
    assert _app._client_ip(_Req("198.51.100.4", both)) == "0.0.0.0"
    assert _app._client_ip(_Req("198.51.100.4")) == "198.51.100.4"


def test_a_listed_proxy_is_not_this_machine(monkeypatch):
    """The emergency account and the proxy's login header stay loopback only."""
    monkeypatch.setattr(conf, "TRUSTED_PROXIES", conf._networks("198.51.100.4"))
    monkeypatch.setattr(conf, "AUTH_TRUST_PROXY_HEADER", "x-forwarded-user")
    assert not _app._direct_from_localhost(_Req("198.51.100.4"))
    assert _app._request_role(_Req("198.51.100.4", {"X-Forwarded-User": "eve"})) is None


def test_wrong_entries_do_not_widen_the_trust():
    assert conf._networks("") == []
    assert conf._networks("0.0.0.0/0, ::/0, proxy.example.org, 192.0.2.5/24") == []


def test_second_forwarded_header_line_wins(monkeypatch):
    """HAProxy adds a new X-Forwarded-For line; the client's own line must not be believed."""
    from types import SimpleNamespace
    from starlette.datastructures import Headers

    import app_core
    monkeypatch.setattr(app_core, "_trusted_proxy", lambda peer: True)
    headers = Headers(raw=[(b"x-forwarded-for", b"203.0.113.9"), (b"x-forwarded-for", b"198.51.100.77")])
    request = SimpleNamespace(client=SimpleNamespace(host="192.0.2.10"), headers=headers)
    assert app_core._client_ip(request) == "198.51.100.77"
