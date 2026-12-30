"""Every route must have authentication or be on the list of public ones.

Writing endpoints without authentication are the worst case: among them were
paths that reconfigure the bridge to Sentinel or touch the firewall.
There were 49 unprotected routes, so a manual list is unreliable.

The test reads the source, not the running application — a new route is caught right at
commit time, not only in production.
"""
import os
import re

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The application code is split across app.py, the shared modules and routes/*.py.
_FILES = [os.path.join(_ROOT, f) for f in (
    "app.py", "app_core.py", "runtime.py", "service_checks.py")] + sorted(
    os.path.join(_ROOT, "routes", f) for f in os.listdir(os.path.join(_ROOT, "routes"))
    if f.endswith(".py"))


def _all_source() -> str:
    return "\n".join(open(f, encoding="utf-8").read() for f in _FILES)

# Paths that MUST be public. Adding to this list is a deliberate
# decision and should be visible in the diff.
PUBLIC = {
    ("POST", "/api/login"),          # login form
    ("POST", "/api/logout"),
    ("GET", "/api/auth/status"),     # check whether I am logged in
    ("GET", "/sso"),                 # single sign-on: the signed one-time ticket is the authentication
    ("POST", "/api/sso/revoke"),       # Sentinel ends sessions; a signed one-time ticket, see sso.py
    # the globe in the phone application: its own ticket and session, see test_embed_globe.py (page, ended, address hold no data)
    ("GET", "/sso/globe"),
    ("GET", "/embed/globe"),
    ("GET", "/embed/globe/ended"),
    ("GET", "/embed/globe/address"),
    ("GET", "/embed/globe/state"),
    ("GET", "/embed/globe/places"),
    ("GET", "/api/phone/{name}"),    # Sentinel only: the service token in the header, see test_phone_views.py
    ("GET", "/"),                    # SPA
    ("GET", "/no-role"),             # the notice for an LDAP account without a role; needs its own signed cookie
    ("GET", "/sw.js"),               # service worker
    ("GET", "/manifest.webmanifest"),
    ("POST", "/api/webhook/{token}"),  # authentication is the token in the path
    ("POST", "/api/webhook"),          # the same token in the header X-API-Token
    ("POST", "/api/heartbeat/{sid}"),  # authentication is the service token in the header
    ("POST", "/api/mikrotik/restore"),  # Sentinel only: the service token in the header, see test_block_restore.py
    # the router's own list ([feed] router, off by default): a token of the "router" kind in the header
    ("GET", "/feed/router/version"),
    ("GET", "/feed/router"),
    ("GET", "/feed/router/ack"),
}


def _routes():
    """[(method, path, has_auth)] from the application sources (each file on its own)."""
    found = []
    for f in _FILES:
        found += _routes_in(open(f, encoding="utf-8").read().split("\n"))
    return found


def _routes_in(lines):
    found = []
    i = 0
    while i < len(lines):
        m = re.match(r'@(?:app|router)\.(get|post|put|delete|patch)\("([^"]+)"',
                     lines[i].strip())
        if not m:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and not re.match(r"\s*(async )?def ", lines[j]):
            j += 1
        k = j + 1
        body = []
        while k < len(lines) and not lines[k].strip().startswith(("@app.", "@router.")):
            body.append(lines[k])
            k += 1
        found.append((m.group(1).upper(), m.group(2),
                      "_is_authed" in "\n".join(body)))
        i = k
    return found


def test_some_routes_were_found():
    """Safeguard against the regex breaking and the test passing vacuously."""
    assert len(_routes()) > 50


@pytest.mark.parametrize("method,path", [
    (m, p) for m, p, authed in _routes() if not authed
])
def test_route_without_auth_is_listed(method, path):
    assert (method, path) in PUBLIC, (
        f"{method} {path} has no _is_authed and is not on the list of public paths. "
        "Either add authentication or deliberately add it to PUBLIC.")


def test_no_write_outside_list():
    """Writing without authentication is the worst case — checked separately."""
    bad = [(m, p) for m, p, a in _routes()
           if not a and m != "GET" and (m, p) not in PUBLIC]
    assert bad == [], f"writing routes without authentication: {bad}"


def test_mikrotik_and_bridge_require_admin():
    """For the firewall and the bridge to Sentinel neither a viewer nor the read-only token is enough."""
    src = _all_source()
    for path in ("/api/mikrotik/block", "/api/mikrotik/unblock",
                 "/api/mikrotik/rule/toggle", "/api/sentinel/configure",
                 "/api/sentinel/reset"):
        idx = src.index(f'"{path}"')
        window = src[idx:idx + 600]
        assert "require_admin=True" in window, f"{path} nevyzaduje admina"
