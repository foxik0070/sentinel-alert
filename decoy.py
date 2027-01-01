"""Who took the bait: the token of an agent's decoy file and the reports to Sentinel."""
import asyncio
import base64
import hashlib
import hmac
import os
import re
import sqlite3
import time
from contextlib import closing
from datetime import datetime

import bridge
import conf

DB_PATH = os.path.join(conf.DATA_DIR, "alerts.db")
_MASK = b"recovery-api"
_last: dict = {}
PLAYED_EVERY = 6 * 3600      # internet players: one report in this time, the finding stays open for a person anyway
TOKEN_EVERY = 3600           # the same host and address
TOKEN_PER_HOUR = 10          # all token reports together: a token can be forged, a flood must not push out the rest
_recent: list = []


def _unmix(encoded: str):
    """Returns the host's own bytes (unmasked) and the decoded host string - the HMAC in an rk2_ token is over
    these bytes, the same ones decoy_token() in the agent signs, not the still-masked bytes on the wire."""
    mixed = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    raw = bytes(b ^ _MASK[i % len(_MASK)] for i, b in enumerate(mixed))
    return raw, raw.decode("ascii")


def host_of(token: str) -> str:
    """The host whose decoy file holds this token (the agent writes it, see sentinel-agent checks/decoy.py); "" otherwise.

    rk2_<host>.<tag>: the tag is an HMAC of the host, checked against conf.HONEYPOT_DECOY_SECRET - the same mask
    alone (_MASK, a fixed constant, no secret) decodes any syntactically valid string, so a forged token is
    otherwise indistinguishable from a real one. Without a configured secret an rk2_ token cannot be verified and
    is never trusted. A plain rk_ token is accepted only without a secret here, or with decoy_accept_unsigned."""
    if token.startswith("rk2_"):
        secret = conf.HONEYPOT_DECOY_SECRET
        if not secret:
            return ""
        encoded, _, tag = token[4:].partition(".")
        if not tag:
            return ""
        try:
            raw, host = _unmix(encoded)
        except (ValueError, UnicodeDecodeError):
            return ""
        expected = hmac.new(secret.encode("utf-8"), raw, hashlib.sha256).hexdigest()[:32]
        if not hmac.compare_digest(tag.encode("utf-8"), expected.encode("ascii")):   # str would raise on non-ASCII
            return ""
        return host if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}", host) else ""
    if not token.startswith("rk_"):
        return ""
    if conf.HONEYPOT_DECOY_SECRET and not conf.HONEYPOT_DECOY_ACCEPT_UNSIGNED:
        return ""       # with a secret, a token without a tag proves nothing
    try:
        _, host = _unmix(token[3:])
    except (ValueError, UnicodeDecodeError):
        return ""
    return host if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,80}", host) else ""


def _due(key, every) -> bool:
    now = time.monotonic()
    if key in _last and now - _last[key] < every:
        return False
    while len(_last) >= 1000:
        _last.pop(next(iter(_last)))        # the oldest only: clearing all would lift every limit at once
    _last[key] = now
    return True


async def _deliver(event, key) -> None:
    if not await bridge.send_event(event):
        _last.pop(key, None)                # not delivered: the next hit tries again


def _send(event, key) -> None:
    try:
        asyncio.get_running_loop().create_task(_deliver(event, key))
    except RuntimeError:
        _last.pop(key, None)


def _count_token(ip: str) -> None:
    """For the statistics of the game in the application (routes/phone.py)."""
    try:
        with closing(sqlite3.connect(DB_PATH)) as conn:
            conn.execute("INSERT INTO decoy_tokens (ts, src_ip) VALUES (?,?)", (datetime.now().isoformat(), ip))
            conn.commit()
    except sqlite3.Error as e:
        print(f"decoy: token not counted: {e}", flush=True)


def token_used(host: str, ip: str) -> None:
    now = time.monotonic()
    _recent[:] = [t for t in _recent if now - t < 3600]
    key = ("token", host, ip)
    if len(_recent) < TOKEN_PER_HOUR and _due(key, TOKEN_EVERY):
        _recent.append(now)
        _send({"plugin": "sentinel_alert_decoy", "check_name": "token", "status": "active", "severity": "high",
               "message": "The decoy key from host %s was used from %s: somebody read that file." % (host, ip),
               "details": {"decoy_host": host, "src_ip": ip}}, key)
        try:
            asyncio.get_running_loop().run_in_executor(None, _count_token, ip)
        except RuntimeError:
            pass


def played(ip: str) -> None:
    if _due("played", PLAYED_EVERY):
        _send({"plugin": "sentinel_alert_maze", "check_name": "maze", "status": "active",
               "message": "An attacker took the bait and is playing the decoy game (first seen from %s)." % ip,
               "details": {"src_ip": ip}}, "played")
