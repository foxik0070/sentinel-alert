"""Shared state and helpers of the application: configuration constants, the
HOME location, WebSocket client sets, DB query helper, token handling,
request authentication and the audit log. Imported by the routers and runtime."""

import asyncio
import bridge
import conf
import geoip
import hashlib
import hmac
import json as _json_mod
import mikrotik
import os
import secrets
import sqlite3
import time
from fastapi import Request, WebSocket
from fastapi.responses import Response
from typing import Set
from datetime import datetime, timezone
from collections import deque


BASE_DIR = os.path.dirname(os.path.abspath(__file__))


STATIC_DIR = os.path.join(BASE_DIR, "static")


DB_PATH = os.path.join(conf.DATA_DIR, "alerts.db")


# Priority: env var > conf file > auto-detect
_env_lat = os.environ.get("SENTINEL_HOME_LAT")


_env_lon = os.environ.get("SENTINEL_HOME_LON")


_lat = float(_env_lat) if _env_lat else conf.HOME_LAT


_lon = float(_env_lon) if _env_lon else conf.HOME_LON


HOME_LAT = _lat if _lat else 49.8209


HOME_LON = _lon if _lon else 18.2625


HOME_IP = os.environ.get("SENTINEL_HOME_IP") or conf.HOME_IP or None


HOME_COUNTRY = None


HOME_ISP = None


HOME_AUTODETECT = not (_lat and _lon)


async def _detect_home():
    """Public-IP lookup → GeoIP → set HOME_*. Env values win when both set."""
    global HOME_IP, HOME_LAT, HOME_LON, HOME_COUNTRY, HOME_ISP
    try:
        import httpx
        async with httpx.AsyncClient(timeout=5.0) as client:
            for url in ("https://api.ipify.org?format=json",
                        "https://ifconfig.co/json"):
                try:
                    r = await client.get(url)
                    ip = (r.json() or {}).get("ip")
                    if ip:
                        HOME_IP = HOME_IP or ip
                        break
                except Exception:
                    continue
    except Exception as e:
        print(f"home: public-IP lookup failed: {e}")
        return
    if not HOME_IP:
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


_auto_blocked: set = set()   # IPs already sent to MikroTik in this session


_auto_hits: dict = {}        # ip -> attack count (for the auto_block threshold)


def _auto_block_ignored(ip: str) -> bool:
    """An address from a network in [mikrotik] auto_block_ignore is not blocked (whitelist)."""
    mikrotik.IGNORE = conf.MIKROTIK_AUTO_BLOCK_IGNORE
    return mikrotik.is_whitelisted(ip)


def _is_public_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast)
    except ValueError:
        return False


_START_TIME = time.time()


# ── Auth helpers ──────────────────────────────────────────────────────────────
_AUTH_COOKIE = "sa_token"


_TOKEN_TTL   = 86400 * 7  # 7 days


def _make_token(role: str = "a") -> str:
    # The random part makes every login unique: two logins in the same second used to get
    # the same token, so logging one out would have revoked the other.
    ts = str(int(time.time()))
    payload = f"{ts}.{role}.{secrets.token_hex(8)}"
    sig = hmac.new(conf.AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def _token_role(token: str | None) -> str | None:
    """Returns the role ('a'=admin, 'v'=viewer) of a valid token, otherwise None."""
    if not token:
        return None
    try:
        parts = token.split(".")
        # backward compatibility: old format ts.sig (without role) = admin
        if len(parts) == 2:
            ts_str, sig = parts
            payload, role = ts_str, "a"
        elif len(parts) == 3:
            ts_str, role, sig = parts[0], parts[1], parts[2]
            payload = f"{ts_str}.{role}"
        else:
            ts_str, role, nonce, sig = parts[0], parts[1], parts[2], parts[3]
            payload = f"{ts_str}.{role}.{nonce}"
        if int(time.time()) - int(ts_str) > _TOKEN_TTL:
            return None
        expected = hmac.new(conf.AUTH_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, sig):
            return None
        return None if _token_revoked(sig) else role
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
    except Exception:
        return False
    if row:
        _revoked_cache[sig] = row[0]
        return True
    return False


def _revoke_token(token: str | None):
    if not token or _token_role(token) is None:
        return
    sig = token.rsplit(".", 1)[-1]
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
    except Exception:
        pass


def _verify_token(token: str | None) -> bool:
    return _token_role(token) is not None


def _has_api_token(request: Request) -> bool:
    """Read-only API token from the X-API-Token header or query ?token=."""
    if not conf.AUTH_API_TOKEN:
        return False
    tok = request.headers.get("X-API-Token") or request.query_params.get("token") or ""
    return bool(tok) and hmac.compare_digest(tok, conf.AUTH_API_TOKEN)


def _has_service_token(request: Request) -> bool:
    """Sentinel service token (header X-Service-Token): only MikroTik block,
    unblock and the blocked list. Never accepted in the query string."""
    if not conf.MIKROTIK_SERVICE_TOKEN:
        return False
    tok = request.headers.get("X-Service-Token") or ""
    return bool(tok) and hmac.compare_digest(tok, conf.MIKROTIK_SERVICE_TOKEN)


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


def _client_ip(request: Request) -> str:
    """Client address. Behind a reverse proxy on this machine every request comes
    from 127.0.0.1, so the login limit would be shared by everyone (and anyone could
    lock everyone out) — the forwarded address is used, but only from a loopback peer."""
    peer = request.client.host if request and request.client else "?"
    if peer in ("127.0.0.1", "::1"):
        fwd = (request.headers.get("x-real-ip")
               or (request.headers.get("x-forwarded-for") or "").split(",")[0]).strip()
        if fwd:
            return fwd[:64]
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


def _audit(ip: str, action: str, detail: str = ""):
    """Audit log of actions (login, block, config…) into the DB + JSON file. Must not break the caller."""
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
        conn.execute(
            "INSERT INTO audit_log (ts, ip, action, detail) VALUES (?,?,?,?)",
            (datetime.now().isoformat(), ip, action, str(detail)[:500]))
        conn.commit()
        conn.close()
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


def _local_account_allowed(request: Request, password: str) -> bool:
    """Login goes through LDAP. The local account from the config is for emergencies only: directly
    from localhost (e.g. an SSH tunnel) and never with the default password admin."""
    return bool(password) and password != "admin" and _direct_from_localhost(request)


def _is_https(request: Request) -> bool:
    """HTTPS to the browser: directly, or behind a proxy on this machine that says so."""
    if request.url.scheme == "https":
        return True
    peer = request.client.host if request.client else ""
    return (peer in ("127.0.0.1", "::1")
            and request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower() == "https")


def _set_auth_cookie(response: Response, request: Request, token: str) -> None:
    response.set_cookie(_AUTH_COOKIE, token, max_age=_TOKEN_TTL, httponly=True, samesite="lax",
                        secure=_is_https(request))


def _same(a, b) -> bool:
    """Constant-time comparison of two strings (credentials)."""
    return hmac.compare_digest(str(a or "").encode(), str(b or "").encode())


def _set_conf_value(section: str, key: str, value: str):
    """Writes one value into the INI configuration (persistent)."""
    import configparser
    c = configparser.ConfigParser(interpolation=None)
    c.read(conf.CONF_PATH)
    if not c.has_section(section):
        c.add_section(section)
    c.set(section, key, value)
    os.makedirs(os.path.dirname(conf.CONF_PATH), exist_ok=True)
    with open(conf.CONF_PATH, "w") as f:
        c.write(f)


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
