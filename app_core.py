"""Shared state and helpers of the application: configuration constants, the
HOME location, WebSocket client sets, DB query helper, token handling,
request authentication and the audit log. Imported by the routers and runtime."""

import asyncio
import base64
import bridge
import conf
import ldapauth
import geoip
import hashlib
import hmac
import ipaddress
import json as _json_mod
import mikrotik
import os
import secrets
import sqlite3
import tempfile
import threading
import time
from fastapi import Request, WebSocket
from starlette.requests import HTTPConnection
from urllib.parse import urlsplit
from fastapi.responses import Response
from typing import Set
from datetime import datetime, timedelta, timezone
from collections import deque
from contextlib import closing


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


STATIC_DIR = os.path.join(BASE_DIR, "static")


DB_PATH = os.path.join(conf.DATA_DIR, "alerts.db")


# Priority: env var > conf file > auto-detect
_env_lat = os.environ.get("SENTINEL_HOME_LAT")


_env_lon = os.environ.get("SENTINEL_HOME_LON")


_lat = float(_env_lat) if _env_lat else conf.HOME_LAT


_lon = float(_env_lon) if _env_lon else conf.HOME_LON


HOME_LAT = _lat if _lat else 50.0


HOME_LON = _lon if _lon else 10.0


HOME_IP = os.environ.get("SENTINEL_HOME_IP") or conf.HOME_IP or None


HOME_COUNTRY = None


HOME_ISP = None


HOME_AUTODETECT = not (_lat and _lon)


async def _detect_home():
    """Public-IP lookup → GeoIP → set HOME_*. Env values win when both set."""
    global HOME_IP, HOME_LAT, HOME_LON, HOME_COUNTRY, HOME_ISP
    # The services are asked for the address only: with `[home] ip` set there is nothing to ask.
    if not HOME_IP and conf.HOME_LOOKUP:
        try:
            import httpx
            async with httpx.AsyncClient(timeout=5.0) as client:
                for url in ("https://api.ipify.org?format=json",
                            "https://ifconfig.co/json"):
                    try:
                        r = await client.get(url)
                        ip = (r.json() or {}).get("ip")
                        if ip:
                            HOME_IP = ip
                            break
                    except Exception:
                        continue
        except Exception as e:
            print(f"home: public-IP lookup failed: {e}")
            return
    if not HOME_IP:
        print("home: the public address of this network is not known, so it is not protected from blocking: set [home] ip")
        return
    lat, lon, country, isp = geoip.lookup(HOME_IP)
    HOME_COUNTRY, HOME_ISP = country, isp
    if HOME_AUTODETECT and (lat or lon):
        HOME_LAT, HOME_LON = lat, lon
    print(f"HOME = {HOME_IP} ({HOME_COUNTRY}) @ {HOME_LAT},{HOME_LON}")


_clients: Set[WebSocket] = set()


# Logged-in clients are told apart because the websocket HAD NO authentication:
# every event from the queue — LAN inventory (`device`), state of watched machines
# (`host`: OS, kernel, CVE, firewall), logs, service check results — went
# to anyone who connected. That bypassed locking down /api/fsc/* and other
# REST paths: the same data flowed through an open channel.
_clients_auth: Set[WebSocket] = set()


# What a logged-out client may see: only what the public globe draws.
_PUBLIC_EVENTS = frozenset({"attack", "ban"})


# What the globe draws of an event; the rest of it (what the attacker sent, tried passwords) stays with logged-in clients.
_GLOBE_FIELDS = ("type", "ts", "src_ip", "dst_port", "protocol", "country", "lat", "lon", "isp", "source")


def _globe_event(ev: dict) -> dict:
    return {k: ev[k] for k in _GLOBE_FIELDS if k in ev}


_broadcast_queue: asyncio.Queue = asyncio.Queue(maxsize=2048)


_log_buffer: deque = deque(maxlen=400)


_proxy_attack_history: deque = deque(maxlen=500)  # last 24h proxy attacks


_loop: asyncio.AbstractEventLoop | None = None


def _query(sql, params=()):
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]
    finally:
        conn.close()


_AUTO_BLOCKED_TTL = 3600


class _Recent:
    """Addresses sent to MikroTik lately. They are forgotten, so that one attacking again after its block has
    expired (or was never stored) is sent again; the router treats a repeated block as done."""

    def __init__(self):
        self._until = {}
        self._short = set()

    def add(self, ip, ttl=_AUTO_BLOCKED_TTL, short=False):
        (self._short.add if short else self._short.discard)(ip)
        now = time.monotonic()
        if len(self._until) > 5000:
            self._until = {k: v for k, v in self._until.items() if v > now}
            self._short &= set(self._until)
        self._until[ip] = now + ttl

    def discard(self, ip):
        self._until.pop(ip, None)
        self._short.discard(ip)

    def may(self, ip, short):
        """May a block of this length be sent? A short block does not stand in the way of a normal one."""
        return ip not in self or (not short and ip in self._short)

    def __contains__(self, ip):
        return self._until.get(ip, 0) > time.monotonic()


_auto_blocked = _Recent()


_auto_hits: dict = {}        # ip -> times of the last attacks (for the auto_block threshold)
_solid: dict = {}            # ip -> None: sent something a web page cannot, so its block is not the short one


def _auto_block_ignored(ip: str) -> bool:
    """An address from a network in [mikrotik] auto_block_ignore is not blocked (whitelist)."""
    mikrotik.IGNORE = conf.MIKROTIK_AUTO_BLOCK_IGNORE
    return mikrotik.is_whitelisted(ip)


def _is_public_ip(ip: str) -> bool:
    import ipaddress
    if "%" in ip:           # an IPv6 zone is free text and no public address has one
        return False
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast)
    except ValueError:
        return False


_START_TIME = time.time()


# ── Auth helpers ──────────────────────────────────────────────────────────────
_AUTH_COOKIE = "sa_token"


_TOKEN_TTL   = 86400 * 7  # 7 days
# An administrator signed in from Sentinel: Alert does not see that the account there was deleted or lost its role, so
# the session is short, and Sentinel can end it at once (/api/sso/revoke).
_SSO_ADMIN_TTL = 3600 * 8


def _sign(payload: str) -> str:
    return hmac.new(conf.AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()


def _b64(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")


def _unb64(text: str) -> str:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)).decode()


def _signed_part(role: str, payload: str) -> str:
    # Viewer tokens from before roles were required carry no name, so their owner cannot be checked: the prefix
    # makes them invalid. The same for administrator tokens without a name from before SSO ones had it ("r3.").
    if role == "v":
        return "r2." + payload
    fields = payload.split(".")
    return payload if len(fields) == 4 and not fields[3].startswith("~") else "r3." + payload


def _make_token(role: str = "a", ldap_user: str = "", sso_user: str = "") -> str:
    # The random part makes every login unique: two logins in the same second used to get
    # the same token, so logging one out would have revoked the other.
    ts = str(int(time.time()))
    payload = f"{ts}.{role}.{secrets.token_hex(8)}"
    if ldap_user:       # the role of an LDAP account is read from the configuration at every request
        payload += "." + _b64(ldap_user)
    elif sso_user:      # "~" is no base64 character: never taken for an LDAP name
        payload += ".~" + _b64(sso_user)
    return f"{payload}.{_sign(_signed_part(role, payload))}"


def _token_ttl(token: str) -> int:
    parts = token.split(".")
    return _SSO_ADMIN_TTL if len(parts) == 5 and parts[3].startswith("~") and parts[1] == "a" else _TOKEN_TTL


def _token_role(token: str | None) -> str | None:
    """Returns the role ('a'=admin, 'v'=viewer) of a valid token, otherwise None."""
    if not token:
        return None
    try:
        parts = token.split(".")
        payload, sig = token.rsplit(".", 1)
        ts_str = parts[0]
        # backward compatibility: old format ts.sig (without role) = admin
        role = "a" if len(parts) == 2 else parts[1]
        age = int(time.time()) - int(ts_str)
        if len(parts) > 5 or age > _TOKEN_TTL or age < -300:
            return None
        if not hmac.compare_digest(_sign(_signed_part(role, payload)), sig):
            return None
        if len(parts) == 5 and parts[3].startswith("~"):
            if not conf.SSO_ENABLED or age > _token_ttl(token) or _sso_revoked(_unb64(parts[3][1:]), int(ts_str)):
                return None
        elif len(parts) == 5:
            role = ldapauth._role_from_config(_unb64(parts[3])) if ldapauth.is_enabled() else None
        return None if _token_revoked(sig) else role
    except Exception:
        return None


# ── The globe inside the phone application ────────────────────────────────────
# Not a login: a cookie of its own that no permission check above reads, sent only to /embed/globe (routes/embed.py).
_GLOBE_COOKIE = "sa_globe"
_GLOBE_PATH = "/embed/globe"
_GLOBE_TTL = 1800


def _make_globe_session(user: str) -> str:
    payload = f"{int(time.time())}.{_b64(user)}.{secrets.token_hex(8)}"
    return f"{payload}.{_sign('globe.' + payload)}"


def _globe_user(conn: HTTPConnection) -> str | None:
    """The account of a valid globe session, otherwise None."""
    try:
        payload, sig = conn.cookies.get(_GLOBE_COOKIE, "").rsplit(".", 1)
        ts, user, _ = payload.split(".")
        age = int(time.time()) - int(ts)
        if (not conf.SSO_ENABLED or not -300 <= age <= _GLOBE_TTL
                or not hmac.compare_digest(_sign("globe." + payload).encode(), sig.encode())):
            return None
        user = _unb64(user)
        return None if _sso_revoked(user, int(ts)) else user
    except Exception:
        return None


# ── LDAP account without a role ───────────────────────────────────────────────
# Not a session: a cookie of its own that no permission check reads. It only opens the /no-role page.
_NOROLE_COOKIE = "sa_norole"
_NOROLE_TTL = 3600


def _make_norole(user: str) -> str:
    payload = f"{int(time.time())}.{_b64(user)}"
    return f"{payload}.{_sign('norole.' + payload)}"


def _norole_user(value: str | None) -> str | None:
    try:
        ts, user, sig = (value or "").split(".")
        if int(time.time()) - int(ts) > _NOROLE_TTL or not hmac.compare_digest(_sign(f"norole.{ts}.{user}"), sig):
            return None
        return _unb64(user)
    except Exception:
        return None


# Tokens are signed, not stored, so logout has to remember the ones it ended —
# otherwise a copied cookie stays valid for the whole TTL. Kept in the DB (survives a restart)
# until the token would expire anyway.
_revoked_cache: dict = {}


def _revoked_conn():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.execute("CREATE TABLE IF NOT EXISTS revoked_tokens (sig TEXT PRIMARY KEY, until REAL)")
    return conn


def _token_revoked(sig: str) -> bool:
    if sig in _revoked_cache:
        return True
    try:
        conn = _revoked_conn()
        try:
            row = conn.execute("SELECT until FROM revoked_tokens WHERE sig = ?", (sig,)).fetchone()
        finally:
            conn.close()
    except Exception as e:
        print(f"auth: ended sessions cannot be read, the request is refused: {e}", flush=True)
        return True                     # not noted in the cache: valid again as soon as the database answers
    if row:
        _revoked_cache[sig] = row[0]
        return True
    return False


def _sso_revoked(user: str, issued: int) -> bool:
    """Did Sentinel end the sessions of this account after this one was started? An unreadable database is no yes."""
    try:
        conn = _revoked_conn()
        try:
            row = conn.execute("SELECT until FROM revoked_tokens WHERE sig = ?", ("sso:" + user.casefold(),)).fetchone()
        finally:
            conn.close()
    except Exception:
        return False
    return bool(row) and issued <= row[0] - _TOKEN_TTL


_LATE_SIGN_IN = 90       # seconds a ticket signed just before the removal may still open a session: its life and the tolerance


def _revoke_sso_user(user: str, when: int | None = None, issued: int | None = None, ago=0) -> None:
    """Ends every session of a Sentinel account started until `when` (our clock, now when not given) and refuses its tickets
    signed until `issued` (the clock of Sentinel, the same one that is in the tickets). A request that comes late says how many
    seconds `ago` the account was removed: who signed in again since then stays. An odd value counts as 0, which ends more.
    What a newer request has stored is never moved back."""
    conn = _revoked_conn()
    try:
        conn.execute("BEGIN IMMEDIATE")
        if when is None:
            when = int(time.time())       # only now: a sign-in may have finished while this waited for the database
            if type(ago) is int and 0 < ago <= 86400:
                when = min(when, when - ago + _LATE_SIGN_IN)
        for key, t in (("sso:", when), ("ticket:", when if issued is None else issued)):
            conn.execute("INSERT INTO revoked_tokens (sig, until) VALUES (?, ?) "
                         "ON CONFLICT(sig) DO UPDATE SET until = MAX(until, excluded.until)", (key + user.casefold(), t + _TOKEN_TTL))
        conn.commit()
    finally:
        conn.close()


def _use_ticket(jti: str, expires: int, user: str = "", issued: int = 0) -> bool:
    """Notes a one-time ticket as used, True only for the first time. In the database, so a restart does not forget it;
    what cannot be written is refused. Kept a day longer than the ticket is valid, so a clock set back does not matter.
    With `user` also False when Sentinel ended the sessions of the account in the second the ticket was signed or later."""
    now = time.time()
    try:
        conn = _revoked_conn()
        try:
            conn.execute("DELETE FROM revoked_tokens WHERE sig >= 'used:' AND sig < 'used;' AND until < ?", (now,))
            new = conn.execute("INSERT OR IGNORE INTO revoked_tokens (sig, until) VALUES (?, ?)",
                               ("used:" + jti, max(now, expires) + 86400)).rowcount == 1
            ended = user and conn.execute("SELECT until FROM revoked_tokens WHERE sig = ?", ("ticket:" + user.casefold(),)).fetchone()
            if ended and issued <= ended[0] - _TOKEN_TTL:
                new = False
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        print(f"[!] SSO: the ticket could not be noted as used, sign-in refused: {e}", flush=True)
        return False
    return new


def _revoke_token(token: str | None) -> bool:
    """Ends a session. False = only until a restart, the database did not take it."""
    if not token or _token_role(token) is None:
        return True
    return _end_signature(token.rsplit(".", 1)[-1])


def _end_signature(sig: str) -> bool:
    until = time.time() + _TOKEN_TTL
    _revoked_cache[sig] = until
    try:
        conn = _revoked_conn()
        try:
            conn.execute("DELETE FROM revoked_tokens WHERE until < ?", (time.time(),))
            conn.execute("INSERT OR REPLACE INTO revoked_tokens (sig, until) VALUES (?, ?)", (sig, until))
            conn.commit()
        finally:
            conn.close()
        return True
    except Exception as e:
        print(f"auth: the end of a session was not stored: {e}", flush=True)
        return False


# ── Active sessions ───────────────────────────────────────────────────────────
# Tokens are signed, not stored; for the overview each sign-in is noted (signature only, no usable token).

def _sessions_conn():
    conn = _revoked_conn()
    conn.execute("CREATE TABLE IF NOT EXISTS sessions (sig TEXT PRIMARY KEY, user TEXT, role TEXT, ip TEXT, "
                 "created REAL, until REAL)")
    return conn


def _session_id(sig: str) -> str:
    return hashlib.sha256(sig.encode()).hexdigest()[:16]


def _remember_session(token: str, user: str, ip: str) -> None:
    now = time.time()
    try:
        with closing(_sessions_conn()) as conn, conn:
            conn.execute("DELETE FROM sessions WHERE until < ?", (now,))
            conn.execute("INSERT OR REPLACE INTO sessions VALUES (?, ?, ?, ?, ?, ?)",
                         (token.rsplit(".", 1)[-1], user[:128], _token_role(token), ip, now, now + _token_ttl(token)))
    except sqlite3.Error as e:
        print(f"auth: the session is not in the overview: {e}", flush=True)


def _sessions(current: str | None) -> list:
    """The sign-ins that still work, newest first."""
    mine = (current or "").rsplit(".", 1)[-1]
    with closing(_sessions_conn()) as conn, conn:
        rows = conn.execute(
            "SELECT sig, user, role, ip, created, until FROM sessions WHERE until > ? "
            "AND sig NOT IN (SELECT sig FROM revoked_tokens) ORDER BY created DESC LIMIT 200", (time.time(),)).fetchall()
    return [{"id": _session_id(sig), "user": user, "role": "admin" if role == "a" else "viewer", "ip": ip,
             "created": int(created), "until": int(until), "current": sig == mine}
            for sig, user, role, ip, created, until in rows
            if not (user and _sso_revoked(user, int(created)))]


def _end_session(session_id: str) -> bool | None:
    """Ends one session of the overview. None = no such session, False = only until a restart."""
    with closing(_sessions_conn()) as conn:
        sigs = [r[0] for r in conn.execute("SELECT sig FROM sessions WHERE until > ?", (time.time(),))]
    sig = next((s for s in sigs if _session_id(s) == session_id), None)
    return None if sig is None else _end_signature(sig)


def _verify_token(token: str | None) -> bool:
    return _token_role(token) is not None


def _has_api_token(request: Request) -> bool:
    """Read-only API token from the X-API-Token header or query ?token=."""
    if not conf.AUTH_API_TOKEN:
        return False
    tok = request.headers.get("X-API-Token") or request.query_params.get("token") or ""
    return bool(tok) and _same(tok, conf.AUTH_API_TOKEN)


def _has_service_token(request: Request) -> bool:
    """Sentinel service token (header X-Service-Token): only MikroTik block, unblock, the blocked list,
    adding blocks lost here, reading what is known about one address and the summaries for the phone application
    (routes/phone.py). Never accepted in the query string."""
    if not conf.MIKROTIK_SERVICE_TOKEN:
        return False
    tok = request.headers.get("X-Service-Token") or ""
    return bool(tok) and _same(tok, conf.MIKROTIK_SERVICE_TOKEN)


def _request_role(request: Request) -> str | None:
    """Role of the requester: cookie token, reverse-proxy trust header, or API token (viewer)."""
    role = _token_role(request.cookies.get(_AUTH_COOKIE))
    if role:
        return role
    # Trust reverse-proxy auth (oauth2-proxy/OIDC behind a proxy)
    # Trust the proxy header only when the request came from a private/loopback IP (the reverse
    # proxy is local) — otherwise the header could be spoofed by accessing the port directly.
    if conf.AUTH_TRUST_PROXY_HEADER and request.headers.get(conf.AUTH_TRUST_PROXY_HEADER):
        import ipaddress as _ip
        peer = request.client.host if request and request.client else ""
        try:
            # Only a proxy on this machine: from any private address the header could
            # be sent straight to the port by anyone on the LAN.
            if _ip.ip_address(peer).is_loopback:
                return "a"
        except ValueError:
            pass
    return None


def _is_authed(request: Request, allow_token: bool = True, require_admin: bool = False) -> bool:
    """Full access via session cookie / trust proxy. The viewer role is read-only.
    The read-only API token is valid only for GET and only where allow_token (not backup/config)."""
    role = _request_role(request)
    if role == "a":
        return True
    if role == "v" and not require_admin and request.method == "GET":
        return True  # viewer: read only
    if allow_token and request.method == "GET" and _has_api_token(request):
        return True
    return False


def _trusted_proxy(peer: str) -> bool:
    """A peer whose forwarded headers count: this machine, or an address in [server] trusted_proxies."""
    if peer in ("127.0.0.1", "::1"):
        return True
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    addr = getattr(addr, "ipv4_mapped", None) or addr
    return any(addr in net for net in conf.TRUSTED_PROXIES)


def _cross_origin(conn: HTTPConnection) -> bool:
    """True when a browser says the request (or websocket handshake) comes from a page of another origin. SameSite=Lax
    does not stop a sibling subdomain. Clients that send neither Sec-Fetch-Site nor Origin are not browsers."""
    site = conn.headers.get("sec-fetch-site", "").lower()
    origin = conn.headers.get("origin", "").lower()
    if (origin and origin in conf.ALLOWED_ORIGINS) or site in ("same-origin", "none"):
        return False
    if site:
        return True
    if not origin:
        return False
    hosts = [conn.headers.get("host", "")]
    if _trusted_proxy(conn.client.host if conn.client else ""):
        hosts.append(conn.headers.get("x-forwarded-host", "").split(",")[-1].strip())
    try:
        o = urlsplit(origin)
        for host in filter(None, hosts):
            h = urlsplit("//" + host)
            # A Host without a port (nginx `proxy_set_header Host $host`) is compared by name only.
            if o.hostname == h.hostname and h.port in (None, o.port or (443 if o.scheme == "https" else 80)):
                return False
    except ValueError:
        pass
    return True


def _client_ip(request: Request) -> str:
    """Client address. Behind a reverse proxy on this machine every request comes
    from 127.0.0.1, so the login limit would be shared by everyone (and anyone could
    lock everyone out) — the forwarded address is used, but only from a trusted proxy (_trusted_proxy)."""
    peer = request.client.host if request and request.client else "?"
    if _trusted_proxy(peer):
        # A proxy APPENDS the address it saw to X-Forwarded-For; everything before it is the client's own text.
        real = (request.headers.get("x-real-ip") or "").strip()
        # A proxy may add its own header line instead of appending to the client's one.
        appended = ",".join(request.headers.getlist("x-forwarded-for")).split(",")[-1].strip()
        if real and appended and real != appended:
            return "0.0.0.0"          # the two disagree: neither is believed
        if real or appended:
            return (real or appended)[:64]
    return peer


def _init_audit_logger():
    """Structured JSON audit log with rotation (5×2 MB) next to the DB."""
    import logging
    from logging.handlers import RotatingFileHandler
    lg = logging.getLogger("sentinel.audit")
    lg.setLevel(logging.INFO)
    lg.propagate = False
    if not lg.handlers:
        try:
            os.makedirs(conf.DATA_DIR, exist_ok=True)
            # delay=True: the file is opened only on the first write (test-friendly)
            h = RotatingFileHandler(
                os.path.join(conf.DATA_DIR, "audit.log"),
                maxBytes=2_000_000, backupCount=5, delay=True)
            h.setFormatter(logging.Formatter("%(message)s"))
            lg.addHandler(h)
        except Exception:
            pass
    return lg


_audit_log = _init_audit_logger()


# Anyone can cause these without logging in: repeats within an hour become one row with a count, and only so many
# such rows are kept. Everything else is written row by row and stays.
_NOISE_ACTIONS = ("login_fail", "login_totp_fail", "login_ratelimited", "sso_fail", "sso_ratelimited",
                  "feed_auth_fail")
NOISE_WINDOW = 3600
NOISE_MAX_ROWS = 5000
NOISE_PRUNE_EVERY = 100
_noise: dict = {}       # (ip, action) -> [row id, count, first time, first detail]
_noise_lock = threading.Lock()
_noise_inserts = 0


def _prune_audit_noise(conn, days=None):
    """Drop noise rows over NOISE_MAX_ROWS and, with `days`, the old ones."""
    marks = ",".join("?" * len(_NOISE_ACTIONS))
    conn.execute(f"DELETE FROM audit_log WHERE action IN ({marks}) AND id <= "
                 f"(SELECT id FROM audit_log WHERE action IN ({marks}) ORDER BY id DESC LIMIT 1 OFFSET ?)",
                 (*_NOISE_ACTIONS, *_NOISE_ACTIONS, NOISE_MAX_ROWS))
    if days:
        conn.execute(f"DELETE FROM audit_log WHERE action IN ({marks}) AND ts < ?",
                     (*_NOISE_ACTIONS, (datetime.now() - timedelta(days=days)).isoformat()))


def _count_noise(ip: str, action: str) -> bool:
    """True when this repeats a recent row and was counted there."""
    seen = _noise.get((ip, action))
    if not seen or time.time() - seen[2] >= NOISE_WINDOW:
        return False
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        n = conn.execute("UPDATE audit_log SET detail=? WHERE id=?", (f"{seen[3]} (×{seen[1] + 1})", seen[0])).rowcount
        conn.commit()
    finally:
        conn.close()
    seen[1] += 1
    return n == 1


def _audit(ip: str, action: str, detail: str = ""):
    """Audit log of actions (login, block, config…) into the DB + JSON file. Must not break the caller."""
    if action not in _NOISE_ACTIONS:
        _audit_write(ip, action, detail)
        return
    with _noise_lock:
        try:
            if _count_noise(ip, action):
                return
        except Exception:
            pass
        row = _audit_write(ip, action, detail)
        if row:
            if len(_noise) >= NOISE_MAX_ROWS:
                _noise.clear()
            _noise[(ip, action)] = [row, 1, time.time(), str(detail)[:480]]


def _audit_write(ip: str, action: str, detail: str):
    """One new row; returns its id."""
    global _noise_inserts
    try:
        _audit_log.info(_json_mod.dumps({
            "ts": datetime.now().isoformat(), "ip": ip, "action": action, "detail": str(detail)[:500]}))
    except Exception:
        pass
    try:
        conn = sqlite3.connect(DB_PATH, timeout=10)
        conn.execute(
            "CREATE TABLE IF NOT EXISTS audit_log ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, ts DATETIME, ip TEXT, action TEXT, detail TEXT)")
        row = conn.execute(
            "INSERT INTO audit_log (ts, ip, action, detail) VALUES (?,?,?,?)",
            (datetime.now().isoformat(), ip, action, str(detail)[:500])).lastrowid
        if action in _NOISE_ACTIONS:
            _noise_inserts += 1
            if _noise_inserts % NOISE_PRUNE_EVERY == 0:
                _prune_audit_noise(conn)
        conn.commit()
        conn.close()
        return row
    except Exception:
        pass


def _direct_from_localhost(request: Request) -> bool:
    """The local (emergency) account is allowed only for a client connected DIRECTLY from loopback.

    A request through a reverse proxy also comes from 127.0.0.1, but carries
    X-Forwarded-For / X-Real-IP — such a request does not count, otherwise the emergency account
    would be reachable from the whole internet.
    """
    import ipaddress
    host = (request.client.host if request.client else "") or ""
    try:
        lo = ipaddress.ip_address(host).is_loopback
    except ValueError:
        lo = False
    via_proxy = any(h in request.headers for h in ("x-forwarded-for", "x-real-ip", "forwarded"))
    return lo and not via_proxy


_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1}


def hash_password(password: str) -> str:
    """The form in which setup.sh keeps a password of the local account: scrypt:<salt>:<hash>."""
    salt = os.urandom(16)
    return f"scrypt:{salt.hex()}:{hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT).hex()}"


def password_ok(given, stored: str) -> bool:
    """`stored` is a hash of hash_password(), or the password itself in files written before."""
    given = str(given or "")
    if not stored:
        return False
    if not stored.startswith("scrypt:"):
        return _same(given, stored)
    if given == "admin":                    # never the default, hashed or not
        return False
    try:
        _, salt, digest = stored.split(":")
        return _same(hashlib.scrypt(given.encode(), salt=bytes.fromhex(salt), **_SCRYPT).hex(), digest)
    except ValueError:
        return False


def _local_account_allowed(request: Request, password: str) -> bool:
    """Login goes through LDAP. The local account from the config is for emergencies only: directly
    from localhost (e.g. an SSH tunnel) and never with the default password admin."""
    return bool(password) and password != "admin" and _direct_from_localhost(request)


def _is_https(request: Request) -> bool:
    """HTTPS to the browser: directly, or behind a trusted proxy that says so."""
    if request.url.scheme == "https":
        return True
    peer = request.client.host if request.client else ""
    return (_trusted_proxy(peer)
            and request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https")


def _set_auth_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(_AUTH_COOKIE, token, max_age=_TOKEN_TTL, httponly=True, samesite="lax",
                        secure=_is_https(request))


def _same(a, b) -> bool:
    """Constant-time comparison of two strings (credentials)."""
    return hmac.compare_digest(str(a or "").encode(), str(b or "").encode())


def _set_conf_value(section: str, key: str, value: str):
    """Stores a setting made in the UI (one of conf.UI_KEYS) in conf.UI_SETTINGS_PATH, mode 600, atomically."""
    if (section, key) not in conf.UI_KEYS:
        raise ValueError(f"not a UI setting: [{section}] {key}")
    c = conf._ui_settings()
    if not c.has_section(section):
        c.add_section(section)
    c.set(section, key, value)
    path = conf.UI_SETTINGS_PATH
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".ui-settings-")
    try:
        with os.fdopen(fd, "w") as f:
            c.write(f)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


async def _notify_block(ip: str, comment: str, timeout: str):
    """Send block event to Sentinel bridge + broadcast to WS clients."""
    # Look up attacker info from DB
    rows = _query(
        "SELECT country, isp, lat, lon, protocol, dst_port, ts FROM attacks "
        "WHERE src_ip = ? ORDER BY ts DESC LIMIT 1", (ip,)
    )
    info = rows[0] if rows else {}
    ev = {
        "type":     "log",
        "level":    "warn",
        "source":   "mikrotik",
        "ts":       datetime.now(timezone.utc).isoformat(),
        "msg":      f"BLOCKED {ip} on MikroTik ({comment}, {timeout or 'permanent'})"
                    + (f" — {info.get('country','')} {info.get('isp','')}" if info else ""),
        "ip":       ip,
        "comment":  comment,
        "timeout":  timeout,
        "country":  info.get("country", ""),
        "isp":      info.get("isp", ""),
        "lat":      info.get("lat", 0),
        "lon":      info.get("lon", 0),
        "protocol": info.get("protocol", ""),
        "dst_port": info.get("dst_port", 0),
        "attacker_last_seen": info.get("ts", ""),
    }
    try:
        _broadcast_queue.put_nowait(ev)
    except asyncio.QueueFull:
        pass
    await bridge.forward(ev)
