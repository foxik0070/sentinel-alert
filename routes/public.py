"""Health check, SPA shell, public/auth-gated configuration, Sentinel bridge
and status routes."""

import errno
import blocklist
import bridge
import conf
import geoip
import os
import pihole
import re
import sqlite3
import stat
import time
import workmode
from fastapi import Body, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse, Response
from fastapi import APIRouter

import app_core
from app_core import DB_PATH, STATIC_DIR, _START_TIME, _audit, _client_ip, _clients, _is_authed, _query
from app_core import _NOROLE_COOKIE, _norole_user
from runtime import _selftest


router = APIRouter()

@router.get("/healthz")
def healthz(request: Request):
    """Health check for monitoring. Without login only the status (ok/degraded),
    details (counts, modules) only after login or with an API token."""
    db_ok = False
    attacks = devices = 0
    try:
        rows = _query("SELECT (SELECT COUNT(*) FROM attacks) AS a, "
                      "(SELECT COUNT(*) FROM devices) AS d")
        attacks, devices = rows[0]["a"], rows[0]["d"]
        db_ok = True
    except Exception:
        pass
    ph = pihole.data_store.get("instances", {})
    ph_connected = sum(1 for i in ph.values() if i.get("connected"))
    ok = db_ok
    if not _is_authed(request):
        return JSONResponse({"status": "ok" if ok else "degraded"}, status_code=200 if ok else 503)
    return JSONResponse(
        {
            "status": "ok" if ok else "degraded",
            "uptime_s": int(time.time() - _START_TIME),
            "db": {"ok": db_ok, "attacks": attacks, "devices": devices},
            "modules": {
                "honeypot": conf.HONEYPOT_ENABLED,
                "pihole_instances": len(ph),
                "pihole_connected": ph_connected,
                "mikrotik": conf.router_blocking(),
                "ws_clients": len(_clients),
            },
            "selftest": _selftest,
        },
        status_code=200 if ok else 503,
    )


# Scripts and styles were loaded without a version and static files have no Cache-Control,
# so the browser could keep an old version from the heuristic cache — the device then
# ran code from before the fix and it looked like "the fix does not work".
# The version is therefore inserted into the URL only when the page is sent; files on disk
# stay unchanged.
_ASSET_RX = re.compile(r'(?P<attr>src|href)="(?P<path>/static/[^"?]+\.(?:js|css))"')


@router.get("/")
def index(request: Request):
    if _norole_user(request.cookies.get(_NOROLE_COOKIE)) and not _is_authed(request):
        return RedirectResponse("/no-role", status_code=302)
    path = os.path.join(STATIC_DIR, "index.html")
    try:
        html = open(path, encoding="utf-8").read()
        html = _ASSET_RX.sub(
            lambda m: f'{m.group("attr")}="{m.group("path")}?v={conf.VERSION}"', html)
        # Version in the header: hardcoded in the HTML it went stale (it showed 2026.11.006).
        html = html.replace("__VERSION__", conf.VERSION)
        return Response(content=html, media_type="text/html",
                        headers={"Cache-Control": "no-cache"})
    except Exception:
        # Better a page without cache busting than none.
        return FileResponse(path)


@router.get("/sw.js")
def service_worker():
    # The SW must run from the root scope to cover the whole application
    # The cache name carries the version so the old shell is dropped on release. Otherwise the
    # service worker would serve old scripts even after a package upgrade.
    try:
        js = open(os.path.join(STATIC_DIR, "sw.js"), encoding="utf-8").read()
        js = re.sub(r"const CACHE = '[^']*'", f"const CACHE = 'sentinel-shell-{conf.VERSION}'", js, count=1)
        return Response(content=js, media_type="application/javascript",
                        headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})
    except Exception:
        return FileResponse(os.path.join(STATIC_DIR, "sw.js"), media_type="application/javascript",
                            headers={"Cache-Control": "no-cache", "Service-Worker-Allowed": "/"})


@router.get("/manifest.webmanifest")
def manifest():
    return FileResponse(os.path.join(STATIC_DIR, "manifest.webmanifest"),
                        media_type="application/manifest+json")


@router.get("/api/public/config")
def get_public_config(request: Request):
    """For the public globe: only the home location, rounded to 0.1° (~11 km,
    anyone can read that much from the IP address via GeoIP). No IP and no settings."""
    def _r(v):
        try:
            return round(float(v), 1)
        except (TypeError, ValueError):
            return 0.0
    # Nothing without login: the public globe is removed, everything is behind login.
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"home_lat": _r(app_core.HOME_LAT), "home_lon": _r(app_core.HOME_LON),
            "home_country": app_core.HOME_COUNTRY, "work_mode": workmode.is_work()}


@router.get("/api/config")
def get_config(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    s = bridge.status()
    return {
        "home_lat": app_core.HOME_LAT, "home_lon": app_core.HOME_LON,
        "home_ip": app_core.HOME_IP, "home_country": app_core.HOME_COUNTRY, "home_isp": app_core.HOME_ISP,
        "sentinel_configured": s["configured"],
        "sentinel_enabled": s["enabled"],
        "sentinel_url": s["url"],
        "sentinel_web_url": bridge.web_url(s["url"], conf.SENTINEL_PUBLIC_URL),
        "sentinel_hostname": s["hostname"],
        "sentinel_token_set": s["token_set"],
        # Feature flags for tab visibility
        "scanner_enabled": conf.SCANNER_ENABLED,
        "sniproxy_enabled": bool(conf.PROXY_SERVER),
        "mikrotik_enabled": conf.router_blocking(),
        # Aegis is optional: Sentinel blocks for it through the service token,
        # so without the token nothing about Aegis is shown.
        "aegis_enabled":    bool(conf.router_blocking() and conf.MIKROTIK_SERVICE_TOKEN),
        "pihole_enabled":   bool(conf.PIHOLE_HOSTS),
        "blocklist_enabled": bool(conf.BLOCKLIST_FILE or conf.MODE_IPS_FILE),
        "blocklist_stats": blocklist.stats(),
        # Work mode
        "work_mode": workmode.is_work(),
        "who_enabled": bool(conf.MODE_WHO_FILE),
        "cluster_order": conf.MODE_CLUSTER_ORDER,
        "geo_dbip": geoip.dbip_used(),
    }


@router.get("/api/who")
def get_who(request: Request):
    """Work mode: return users from WHO file."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return workmode.get_users()


@router.get("/api/active_users")
def get_active_users(request: Request):
    """Work mode: return active users from DB (populated externally by who-collector)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _query("SELECT * FROM active_users ORDER BY timestamp DESC")


@router.post("/api/sentinel/configure")
async def sentinel_configure(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    bridge.configure(
        url=payload.get("url"),
        token=payload.get("token"),
        hostname=payload.get("hostname"),
    )
    ok, code, msg = await bridge.ping()
    return {"ok": ok, "status": code, "detail": msg, "config": bridge.status()}


@router.post("/api/sentinel/test")
async def sentinel_test(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    ok, code, msg = await bridge.ping()
    return {"ok": ok, "status": code, "detail": msg}


@router.get("/api/sentinel/debug")
def sentinel_debug(request: Request):
    """Debug endpoint - show current config (safe, no secrets)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {
        "url": bridge.SENTINEL_URL,
        "url_len": len(bridge.SENTINEL_URL or ""),
        "hostname": bridge.SENTINEL_HOSTNAME,
        "hostname_len": len(bridge.SENTINEL_HOSTNAME or ""),
        "token_set": bool(bridge.SENTINEL_TOKEN),
        "token_len": len(bridge.SENTINEL_TOKEN or "") if bridge.SENTINEL_TOKEN else 0,
    }


@router.post("/api/sentinel/reset")
def sentinel_reset(request: Request):
    """Reset Sentinel configuration."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    bridge.configure(url=None, token=None, hostname=None)
    return {"ok": True, "config": bridge.status()}


# Whoever has these makes a session of any account, or the 2FA code, also after losing the own one: they are neither shown
# nor changed over the network.
_SIGNING_KEYS = (("auth", "secret"), ("sso", "secret"), ("auth", "totp_secret"))
_SECRET_KEY = re.compile(r"\s*((?!ssh_key|ssl_key)\w*(?:secret|password|pass|token|webhook|_key))\s*[=:]\s*\S", re.I)


def _without_secrets(text: str) -> str:
    """The config file with every secret value left out; comments and the order stay."""
    out, skipping = [], False
    for line in text.splitlines():
        if skipping and line[:1] in (" ", "\t") and line.strip():        # the value goes on
            continue
        m = _SECRET_KEY.match(line)
        skipping = bool(m)
        out.append(f"# {m.group(1)} = (secret, not exported)" if m else line)
    return "\n".join(out) + "\n"


@router.get("/api/config/full")
def config_full(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import configparser
    c = configparser.ConfigParser(interpolation=None)
    c.read(conf.CONF_PATH)
    result = {}
    for section in c.sections():
        result[section] = {k: v for k, v in c.items(section) if (section, k) not in _SIGNING_KEYS}
    # [alerts] offer in the UI even when it is not in the conf file yet
    _a = result.setdefault("alerts", {})
    for k, v in {"enabled": "false", "ntfy_url": "", "telegram_token": "",
                 "telegram_chat": "", "slack_webhook": "", "discord_webhook": "",
                 "rocketchat_webhook": "", "smtp_host": "", "smtp_to": "",
                 "syslog_host": ""}.items():
        _a.setdefault(k, v)
    _in = result.setdefault("integrations", {})
    for k in ("abuseipdb_key", "virustotal_key", "shodan_key", "greynoise_key",
              "misp_url", "misp_key"):
        _in.setdefault(k, "")
    _si = result.setdefault("siem", {})
    for k, v in {"url": "", "index": "sentinel-attacks", "user": "", "password": ""}.items():
        _si.setdefault(k, v)
    _mq = result.setdefault("mqtt", {})
    for k, v in {"host": "", "port": "1883", "user": "", "password": "", "prefix": "sentinel"}.items():
        _mq.setdefault(k, v)
    result.setdefault("mikrotik", {}).setdefault("auto_block_threshold", "3")
    _au = result.setdefault("auth", {})
    for k in ("viewer_username", "viewer_password", "trust_proxy_header"):
        _au.setdefault(k, "")
    _au.setdefault("api_rate_limit", "0")
    result.setdefault("db", {}).setdefault("backup_rsync_target", "")
    _t = result.setdefault("threat", {})
    _t.setdefault("intel_enabled", "false")
    _t.setdefault("intel_autoblock", "false")
    return result


def _write_in_place(path, text):
    """Overwrites an existing regular file; a link under its name is refused, not followed."""
    fd = os.open(path, os.O_WRONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "not a regular file")
        f.write(text)
        f.truncate()


@router.post("/api/config/update")
async def config_update(request: Request, payload: dict = Body(...)):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    import configparser
    import io
    c = configparser.ConfigParser(interpolation=None)
    c.read(conf.CONF_PATH)
    changes = []
    for section, keys in payload.items():
        if not isinstance(keys, dict):
            return JSONResponse({"ok": False, "error": "a section is an object of keys"}, status_code=400)
        for key, value in keys.items():
            key, value = key.strip().lower(), str(value)
            if (section, key) in _SIGNING_KEYS:
                return JSONResponse({"ok": False, "error": "signing keys are changed in the config file only"}, status_code=400)
            old = c.get(section, key, fallback=None)
            if (section, key) not in conf.KNOWN and old is None:
                return JSONResponse({"ok": False, "error": f"unknown setting: [{section[:40]!r}] {key[:40]!r}"}, status_code=400)
            if value != old and not value.isprintable():       # a new line would begin a setting or a section of its own
                return JSONResponse({"ok": False, "error": f"[{section}] {key}: control characters are not allowed"}, status_code=400)
            changes.append((section, key, value))
    _audit(_client_ip(request), "config_update", ", ".join(payload.keys()))
    for section, key, value in changes:
        if not c.has_section(section):
            c.add_section(section)
        c.set(section, key, value)
    try:
        path = os.path.realpath(conf.CONF_PATH)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        before = os.stat(path) if os.path.exists(path) else None
        text = io.StringIO()
        c.write(text)
        try:
            conf.write_data(path, text.getvalue())      # a full disk leaves the old file whole
        except OSError as e:
            if not before or e.errno not in (errno.EACCES, errno.EPERM, errno.EROFS, errno.EBUSY):
                raise
            _write_in_place(path, text.getvalue())      # only the file is writable, its mode and owner stay
            return {"ok": True, "note": "Restart service for changes to take effect."}
        if before:
            os.chmod(path, before.st_mode & 0o777)
            try:
                os.chown(path, before.st_uid, before.st_gid)
            except PermissionError:
                pass
        return {"ok": True, "note": "Restart service for changes to take effect."}
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)}, status_code=500)


@router.get("/api/config/export")
def config_export(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    if os.path.exists(conf.CONF_PATH):
        with open(conf.CONF_PATH, encoding="utf-8", errors="replace") as f:
            text = _without_secrets(f.read())
        _audit(_client_ip(request), "config_export", "")
        return Response(text, media_type="text/plain",
                        headers={"Content-Disposition": 'attachment; filename="sentinel-alert.conf"'})
    return JSONResponse({"error": "config file not found"}, status_code=404)


@router.get("/api/status")
def system_status(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    import os as _os
    geoip_ok  = _os.path.exists(geoip.GEOIP_PATH)
    asn_ok    = _os.path.exists(geoip.ASN_PATH)
    db_size   = _os.path.getsize(DB_PATH) if _os.path.exists(DB_PATH) else 0
    counts    = {}
    try:
        conn = sqlite3.connect(DB_PATH)
        counts["attacks"]     = conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
        counts["bans"]        = conn.execute("SELECT COUNT(*) FROM ban_history").fetchone()[0]
        counts["devices"]     = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        counts["unknown_isp"] = conn.execute(
            "SELECT COUNT(*) FROM attacks WHERE isp='Unknown'"
            " UNION ALL SELECT COUNT(*) FROM ban_history WHERE isp='Unknown'"
        ).fetchall()
        counts["unknown_isp"] = sum(r[0] for r in counts["unknown_isp"])
        conn.close()
    except Exception:
        pass
    sentinel = bridge.get_status() if hasattr(bridge, "get_status") else {}
    conf_path_exists = _os.path.exists(conf.CONF_PATH)
    isp_cache_size = len(geoip._isp_cache)
    return {
        "geoip": {
            "city_db":  "ok" if geoip_ok  else "missing",
            "asn_db":   "ok" if asn_ok    else "missing",
            "isp_cache": isp_cache_size,
            "age": geoip.db_status(),
            "dbip": geoip.dbip_used(),
            "unknown_isp_records": counts.get("unknown_isp", 0),
        },
        "database": {
            "path":    DB_PATH,
            "size_kb": round(db_size / 1024, 1),
            "attacks": counts.get("attacks", 0),
            "bans":    counts.get("bans", 0),
            "devices": counts.get("devices", 0),
        },
        "modules": {
            "scanner":         conf.SCANNER_ENABLED,
            "sniproxy":        bool(conf.PROXY_SERVER),
            "blocklist":       bool(conf.BLOCKLIST_FILE),
            "sentinel":        bool(conf.SENTINEL_URL),
        },
        "config_file": {
            "path":   conf.CONF_PATH,
            "exists": conf_path_exists,
        },
        "sentinel": sentinel,
    }
