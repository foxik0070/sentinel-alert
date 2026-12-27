"""Single sign-on from Sentinel: verification of the signed one-time ticket.

Sentinel signs a ticket (who, role, expiry, unique id) with a secret shared with this server and redirects the browser
to `/sso?ticket=…`. The signature is checked here without any call to Sentinel; the ticket id is remembered, so a ticket
works once. Format `v1.<payload>.<signature>` (base64url, HMAC-SHA256 over `v1.<payload>`), the same as `sso.py` in
Sentinel; change both together. The remembered ids live in memory only: a restart within the ticket's minute of life is
the one case where a copied ticket could be replayed, and it is closed by the ticket's own expiry.
"""
import base64
import hashlib
import hmac
import json
import threading
import time

VERSION = "v1"
AUDIENCE = "sentinel-alert"
REVOKE_AUDIENCE = "sentinel-alert-revoke"       # "end the sessions of this account": `u` only, no role
SKEW = 30
MIN_SECRET = 32
MAX_TICKET = 2048

_used: dict = {}            # jti -> expiry (unix time)
_lock = threading.Lock()


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def verify(ticket, secret, now=None, aud=AUDIENCE):
    """The payload of a valid ticket, otherwise None (does not consume it; see accept())."""
    try:
        if not isinstance(ticket, str) or len(ticket) > MAX_TICKET or not isinstance(secret, str) or len(secret) < MIN_SECRET:
            return None
        head, body, sig = ticket.split(".")
        if head != VERSION:
            return None
        want = hmac.new(secret.encode(), (head + "." + body).encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(want, _unb64(sig)):
            return None
        d = json.loads(_unb64(body))
        now = int(time.time() if now is None else now)
        if d.get("aud") != aud or int(d["exp"]) + SKEW < now or int(d["iat"]) - SKEW > now:
            return None
        if not d.get("u") or not d.get("jti") or (aud == AUDIENCE and d.get("r") not in ("admin", "viewer")):
            return None
        return d
    except Exception:
        return None


def accept(ticket, secret, now=None, aud=AUDIENCE):
    """verify() plus the one-time rule: the same ticket id is accepted once. -> payload or None."""
    d = verify(ticket, secret, now, aud)
    if not d:
        return None
    now = int(time.time() if now is None else now)
    with _lock:
        for k in [k for k, v in _used.items() if v < now]:
            del _used[k]
        if d["jti"] in _used:
            return None
        _used[d["jti"]] = int(d["exp"]) + SKEW
    return d
