"""Single sign-on from Sentinel: verification of the signed one-time ticket.

Sentinel signs a ticket (who, role, expiry, unique id) with a secret shared with this server and redirects the browser
to `/sso?ticket=…`. The signature is checked here without any call to Sentinel; the ticket id is kept in the database
before the session starts, so a ticket works once, also after a restart. Format `v1.<payload>.<signature>` (base64url,
HMAC-SHA256 over `v1.<payload>`), the same as `sso.py` in Sentinel; change both together.
"""
import base64
import hashlib
import hmac
import json
import time

import app_core

VERSION = "v1"
AUDIENCE = "sentinel-alert"
REVOKE_AUDIENCE = "sentinel-alert-revoke"       # "end the sessions of this account": `u` only, no role
GLOBE_AUDIENCE = "sentinel-alert-globe"         # only the embedded globe (routes/embed.py): `u` only, no role
SKEW = 30
MIN_SECRET = 32
MAX_TICKET = 2048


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
    """verify() plus the one-time rule and the ended accounts: a sign-in ticket signed before Sentinel ended the sessions of
    its account is refused. -> payload or None."""
    d = verify(ticket, secret, now, aud)
    if not d:
        return None
    who = {} if aud == REVOKE_AUDIENCE else {"user": str(d["u"]), "issued": int(d["iat"])}
    return d if app_core._use_ticket(str(d["jti"]), int(d["exp"]), **who) else None
