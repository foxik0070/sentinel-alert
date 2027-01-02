"""Health check, SPA shell, public/auth-gated configuration, Sentinel bridge
and status routes."""

import errno
import blocklist
import alerts
import bridge
import conf
import geoip
import json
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
        if _is_authed(request):
            rows = _query("SELECT (SELECT COUNT(*) FROM attacks) AS a, "
                          "(SELECT COUNT(*) FROM devices) AS d")
            attacks, devices = rows[0]["a"], rows[0]["d"]
        else:           # anyone may ask, often: only that the database answers
            _query("SELECT 1 FROM attacks LIMIT 1")
            _query("SELECT 1 FROM devices LIMIT 1")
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
        page = open(os.path.join(STATIC_DIR, "index.html"), encoding="utf-8").read()
        shell = ["/", "/static/manifest.webmanifest", "/static/vendor/icon-192.png"]
        shell += [f"{m.group('path')}?v={conf.VERSION}" for m in _ASSET_RX.finditer(page)]
        js = re.sub(r"const SHELL = \[.*?\];", lambda m: f"const SHELL = {json.dumps(shell)};", js, count=1, flags=re.S)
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
        "sentinel_source": s["source"],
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


@router.get("/api/alerts/status")
def alerts_status(request: Request):
    """Configured push channels and what happened with the last message of each."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    return alerts.status()


@router.post("/api/alerts/test")
def alerts_test(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    _audit(_client_ip(request), "alerts_test", "")
    return {"ok": True, "channels": alerts.test()}


@router.post("/api/sentinel/reset")
def sentinel_reset(request: Request):
    """Reset Sentinel configuration."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    bridge.discard()
    _audit(_client_ip(request), "sentinel_reset", "")
    return {"ok": True, "config": bridge.status()}


# Whoever has these makes a session of any account, or the 2FA code, also after losing the own one: they are neither shown
# nor changed over the network.
_SIGNING_KEYS = (("auth", "secret"), ("sso", "secret"), ("auth", "totp_secret"))
_SECRET_NAME = r"(?!ssh_key|ssl_key)\w*(?:secret|password|pass|token|webhook|_key)"
_SECRET_KEY = re.compile(rf"\s*({_SECRET_NAME})\s*[=:]\s*\S", re.I)
_SECRET_SET = "__set__"             # stands for a secret that is set; sent back it changes nothing


def _is_secret(key: str) -> bool:
    return key == "key" or bool(re.fullmatch(_SECRET_NAME, key, re.I))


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
    for k, v in {"smtp_port": "587", "smtp_user": "", "smtp_pass": "", "smtp_ca": "", "syslog_port": "514",
                 "enabled": "false", "ntfy_url": "", "telegram_token": "",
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
    refresh = result.get("geoip", {}).get("asn_refresh") or "true"
    for section, keys in (*_UI_DEFAULTS, ("geoip", {"asn_refresh": "true", "city_refresh": refresh})):
        for k, v in keys.items():
            result.setdefault(section, {}).setdefault(k, v)
    _t = result.setdefault("threat", {})
    _t.setdefault("intel_enabled", "false")
    _t.setdefault("intel_autoblock", "false")
    for keys in result.values():
        for k, v in keys.items():
            if v and _is_secret(k):
                keys[k] = _SECRET_SET
    return result


# Sections the settings window offers also when the configuration file does not have them, with the values in force then
_UI_DEFAULTS = (
    ("siem", {"verify_tls": "true", "ca_bundle": ""}),
    ("db", {"retention_days": "90", "audit_retention_days": "365", "backup_dir": "", "backup_rsync_target": "",
            "backup_public_key": ""}),
    ("ldap", {"enabled": "false", "host": "", "port": "389", "use_ssl": "false", "verify_tls": "true", "ca_cert": "",
              "base_dn": "", "search_user_dn": "", "user_login_attr": "uid", "bind_dn": "", "bind_password": "",
              "admins": "", "viewers": "", "default_role": "", "role_request_contact": ""}),
    ("feed", {"enabled": "false", "router": "false", "ttl_days": "30", "min_hits": "3", "min_services": "2",
              "rate_per_min": "30", "cache_seconds": "300"}),
)


@router.get("/api/config/types")
def config_types(request: Request):
    """Which settings are switches and which numbers, for the fields of the settings window."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    names = {bool: "bool", "switch": "bool", int: "number", float: "number"}
    return {f"{s}.{k}": names[t] for (s, k), t in conf.TYPES.items()}


def _edit_ini(text: str, changes) -> str:
    """The text of an INI file with these (section, key, value) set; every other line stays as it was."""
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    comment = ("#", ";")
    for section, key, value in changes:
        current, found, end = None, False, None          # end: after the last setting of the section
        for i, line in enumerate(lines):
            bare = line.strip()
            if not bare or bare.startswith(comment):
                continue
            header = re.match(r"\[(.+)\]", bare)
            if header and not line[:1].isspace():
                current = header.group(1)
                if current == section:
                    end = i + 1
                continue
            if current != section:
                continue
            end = i + 1
            m = re.match(r"(\s*)([^=:]*?)(\s*[=:][ \t]*)", line.rstrip("\r\n"))
            if not m or m.group(2).strip().lower() != key:
                continue
            indent, more = len(m.group(1)), []
            for j in range(i + 1, len(lines)):           # further lines of the value are indented more
                rest = lines[j].strip()
                if not rest or rest.startswith(comment):
                    continue
                if len(lines[j]) - len(lines[j].lstrip()) <= indent:
                    break
                more.append(j)
            lines[i] = f"{m.group(1)}{m.group(2)}{m.group(3)}{value}\n"
            for j in reversed(more):
                del lines[j]
            found = True
            break
        if found:
            continue
        new = f"{key} = {value}\n"
        if end is None:
            lines += (["\n"] if lines else []) + [f"[{section}]\n", new]
        else:
            lines.insert(end, new)
    return "".join(lines)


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
            if value == old or value.strip() == old or (old is None and value == "") or (value == _SECRET_SET and _is_secret(key)):
                continue                                                # nothing to write
            problem = conf.value_problem(section, key, value)
            if problem:
                return JSONResponse({"ok": False, "error": f"[{section}] {key}: {problem}"}, status_code=400)
            changes.append((section, key, value.strip()))
    note = {"ok": True, "note": "Restart service for changes to take effect.",
            "restart": [f"[{s}] {k}" for s, k, _ in changes]}
    if not changes:
        return note
    _audit(_client_ip(request), "config_update", ", ".join(f"[{s}] {k}" for s, k, _ in changes))
    try:
        path = os.path.realpath(conf.CONF_PATH)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        old_text = ""
        if os.path.exists(path):
            with open(path, encoding="utf-8", newline="") as f:
                old_text = f.read()
        new_text = _edit_ini(old_text, changes)
        for section, key, value in changes:
            if not c.has_section(section):
                c.add_section(section)
            c.set(section, key, value)
        check = configparser.ConfigParser(interpolation=None)
        check.read_string(new_text)                     # never leave a file that reads differently than meant
        if {n: dict(check[n]) for n in check} != {n: dict(c[n]) for n in c}:
            raise ValueError("this file cannot be edited from here, edit it by hand")
        before = os.stat(path) if os.path.exists(path) else None
        try:
            conf.write_data(path, new_text)      # a full disk leaves the old file whole
        except OSError as e:
            if not before or e.errno not in (errno.EACCES, errno.EPERM, errno.EROFS, errno.EBUSY):
                raise
            _write_in_place(path, new_text)             # only the file is writable, its mode and owner stay
            return note
        if before:
            os.chmod(path, before.st_mode & 0o777)
            try:
                os.chown(path, before.st_uid, before.st_gid)
            except PermissionError:
                pass
        return note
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


@router.get("/api/setup")
def setup_state(request: Request):
    """What still has to be set up after the installation; section and key name the field in the settings."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    channel = conf.ALERTS_ENABLED and any((
        conf.ALERTS_NTFY_URL, conf.ALERTS_TELEGRAM_TOKEN, conf.ALERTS_SLACK_WEBHOOK, conf.ALERTS_DISCORD_WEBHOOK,
        conf.ALERTS_ROCKETCHAT_WEBHOOK, conf.ALERTS_SMTP_HOST))
    geo = geoip.db_status()
    down = [c["name"] for c in _selftest["checks"] if not c["ok"]]
    items = [("password", conf.AUTH_PASSWORD != "admin", "auth", "password", ""),
             ("geoip", all(d["state"] == "ok" for d in geo.values()), "geoip", "",
              ", ".join(f"{n}: {d['state']}" for n, d in geo.items() if d["state"] != "ok")),
             ("router", conf.router_blocking(), "mikrotik", "host", ""),
             ("channel", bool(channel), "alerts", "enabled", ""),
             ("backup", bool(conf.BACKUP_PUBLIC_KEY), "", "", ""),
             ("selftest", not down, "", "", ", ".join(down))]
    return {"items": [dict(zip(("id", "ok", "section", "key", "detail"), i)) for i in items]}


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
    sentinel = bridge.status()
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
