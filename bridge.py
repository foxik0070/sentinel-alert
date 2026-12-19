"""Sentinel Bridge — forwards events to Sentinel /api/v1/agent/ingest.

URL/token/hostname can be set via env vars (SENTINEL_URL, SENTINEL_TOKEN,
SENTINEL_AGENT_HOSTNAME) or at runtime via configure(). Settings are
persisted in data/sentinel.json so they survive restarts.
"""
import json
import os
import socket
from pathlib import Path

import conf as _conf

BASE_DIR = Path(__file__).resolve().parent
CFG_PATH = Path(_conf.DATA_DIR) / "sentinel.json"


def _load():
    if CFG_PATH.exists():
        try:
            return json.loads(CFG_PATH.read_text())
        except Exception:
            return {}
    return {}


_disk = _load()

SENTINEL_URL = (os.environ.get("SENTINEL_URL") or _disk.get("url") or _conf.SENTINEL_URL or "").rstrip("/") or None
SENTINEL_TOKEN = os.environ.get("SENTINEL_TOKEN") or _disk.get("token") or _conf.SENTINEL_TOKEN
SENTINEL_HOSTNAME = (os.environ.get("SENTINEL_AGENT_HOSTNAME")
                     or _disk.get("hostname")
                     or _conf.SENTINEL_HOSTNAME
                     or socket.gethostname())


def web_url(url, public_url=None):
    """Sentinel web UI address for links in the browser, or None when it is not known.

    `public_url` wins. Otherwise the origin of the ingest URL is used, but not when it is a
    loopback address: the browser would then open its own machine, not Sentinel."""
    from urllib.parse import urlsplit
    for candidate in (public_url, url):
        if not candidate:
            continue
        try:
            u = urlsplit(str(candidate).strip())
        except ValueError:
            continue
        if u.scheme not in ("http", "https") or not u.hostname:
            continue
        if candidate is url and u.hostname in ("localhost", "127.0.0.1", "::1"):
            continue
        return f"{u.scheme}://{u.netloc}"
    return None


def _verify():
    """TLS verification: Sentinel's own CA ([sentinel] ca_bundle), otherwise the system CAs."""
    if _conf.SENTINEL_CA:
        import ssl
        return ssl.create_default_context(cafile=_conf.SENTINEL_CA)
    return True


def configure(url: str | None, token: str | None, hostname: str | None = None):
    """Update runtime config and persist to disk. Empty url disables."""
    global SENTINEL_URL, SENTINEL_TOKEN, SENTINEL_HOSTNAME
    SENTINEL_URL = (url or "").rstrip("/") or None
    SENTINEL_TOKEN = token or None
    if hostname:
        SENTINEL_HOSTNAME = hostname
    CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
    CFG_PATH.write_text(json.dumps({
        "url": SENTINEL_URL or "",
        "token": SENTINEL_TOKEN or "",
        "hostname": SENTINEL_HOSTNAME,
    }, indent=2))


def adopt_issued_token(response):
    """Sentinel answers the shared registration token with a token of its own for this agent (`issued_token`).
    Every request made with the shared token gets a NEW one and invalidates the previous, so the issued token must be
    kept and used from then on; otherwise about half of the requests fail with 401."""
    global SENTINEL_TOKEN
    try:
        tok = (response.json() or {}).get("issued_token")
    except Exception:
        return False
    if not tok or not isinstance(tok, str) or tok == SENTINEL_TOKEN:
        return False
    SENTINEL_TOKEN = tok
    try:
        CFG_PATH.parent.mkdir(parents=True, exist_ok=True)
        cfg = _load()
        cfg.update({"url": SENTINEL_URL or "", "token": tok, "hostname": SENTINEL_HOSTNAME})
        CFG_PATH.write_text(json.dumps(cfg, indent=2))
        os.chmod(CFG_PATH, 0o600)
    except OSError as e:
        print(f"bridge: could not save the token issued by Sentinel: {e!r}")
    print("bridge: using the token issued by Sentinel from now on")
    return True


def status():
    return {"url": SENTINEL_URL, "hostname": SENTINEL_HOSTNAME,
            "token_set": bool(SENTINEL_TOKEN), "enabled": bool(SENTINEL_URL),
            "configured": bool(SENTINEL_URL)}


async def ping():
    """Send a tiny health event; return (ok, status_code, message)."""
    if not SENTINEL_URL:
        return False, 0, "URL not set"
    try:
        import httpx
        import json as json_module

        headers = {
            "Authorization": f"Bearer {SENTINEL_TOKEN}" if SENTINEL_TOKEN else "",
            "Content-Type": "application/json"
        }
        payload = {
            "hostname": SENTINEL_HOSTNAME,
            "events": [{
                "plugin": "sentinel_alert",
                "check_name": "connectivity_test",
                "status": "ok",
                "message": "sentinel-alert connectivity test"
            }]
        }

        async with httpx.AsyncClient(timeout=5.0, verify=_verify()) as client:
            r = await client.post(SENTINEL_URL, json=payload, headers=headers)
            adopt_issued_token(r)

            # Expect HTTP 200 with {"status":"success","processed":1}
            if r.status_code == 200:
                try:
                    resp_json = r.json()
                    if resp_json.get("status") == "success":
                        return True, 200, f"OK - {resp_json.get('processed', 1)} events processed"
                except:
                    pass
                return True, 200, "OK"
            elif r.status_code == 401:
                return False, 401, "Unauthorized - check hostname or token"
            elif r.status_code == 400:
                return False, 400, "Bad request - invalid JSON or missing fields"
            else:
                return False, r.status_code, f"HTTP {r.status_code}: {r.text[:200]}"

    except Exception as e:
        return False, 0, f"Connection error: {str(e)}"


# What "unusual" means for a honeypot hit. A plain connection or port scan
# is expected noise. NOTE: EVERY capture has a `payload` — even a bare protocol
# banner ("SSH-2.0-libssh_0.9.6"), so its mere presence means nothing.
# It gets interesting only when the attacker ACHIEVES something: enters credentials, runs a command,
# downloads a file — or when the hit comes from inside the network.
_INTERACTION_MARKERS = (
    "wget ", "curl ", "chmod ", "/bin/sh", "/bin/bash", "busybox",
    "base64", "nc ", "perl ", "python -c", "rm -rf", "cat /etc",
    "uname -", "passwd", "authorized_keys",
)
# A bare banner looks like this — it is not an interaction, just the client's greeting.
_BANNER_PREFIXES = ("ssh-", "[ssh=", "http/", "get ", "head ", "post ")


def _payload_is_interaction(payload) -> bool:
    text = str(payload or "").strip().lower()
    if not text:
        return False
    if any(m in text for m in _INTERACTION_MARKERS):
        return True
    # The rest: banners and short greetings are left alone.
    first = text.split("\n", 1)[0]
    if first.startswith(_BANNER_PREFIXES):
        return False
    return len(text) > 200


def _is_private_ip(ip: str) -> bool:
    try:
        import ipaddress
        return ipaddress.ip_address(str(ip)).is_private
    except ValueError:
        return False


def _is_notable(event: dict) -> bool:
    if event.get("credentials") or event.get("commands"):
        return True
    if _payload_is_interaction(event.get("payload")):
        return True
    if _is_private_ip(event.get("src_ip")):
        return True  # a hit from our own network is not ordinary internet noise
    return False


def _translate(event: dict):
    t = event.get("type")
    if t == "attack":
        return {
            "plugin": "fail2ban_honeypot",
            "check_name": "honeypot_hit",
            "status": "active",
            "severity": (_conf.SENTINEL_NOTABLE_SEVERITY if _is_notable(event)
                         else _conf.SENTINEL_HIT_SEVERITY),
            "message": (f"{(event.get('protocol') or '?').upper()} hit :"
                        f"{event.get('dst_port')} from {event.get('src_ip')} "
                        f"({event.get('country','?')}, {event.get('isp','?')})"),
            "details": event,
        }
    if t == "ban":
        return {
            "plugin": "fail2ban",
            "check_name": "fail2ban_ban",
            "status": "active",
            "message": (f"banned {event.get('src_ip')} on "
                        f"{event.get('source_host','?')} "
                        f"({event.get('country','?')})"),
            "details": event,
        }
    if t == "service":
        state = event.get("state", "down")
        name = event.get("service_name", event.get("service_id", "?"))
        target = event.get("target") or event.get("host", "")
        stype = event.get("service_type", "http")
        return {
            "plugin": "service_monitor",
            "check_name": f"{stype}_check",
            "status": "ok" if state == "up" else "active",
            "message": f"service {name} ({target}) is {state.upper()}",
            "details": event,
        }
    if t == "device":
        state = event.get("state")
        mac = (event.get("mac") or "").lower()
        # Check per-device notification preferences before forwarding.
        if mac and state in ("online", "offline", "new"):
            try:
                import json as _json
                settings_path = Path(_conf.DATA_DIR) / "net_settings.json"
                if settings_path.exists():
                    cfg = (_json.loads(settings_path.read_text())
                           .get("devices", {}).get(mac, {}))
                    if state == "online"  and not cfg.get("notify_connect",    True): return None
                    if state == "offline" and not cfg.get("notify_disconnect",  True): return None
                    if state == "new"     and not cfg.get("notify_new",         True): return None
            except Exception:
                pass
        ports = ",".join(str(p) for p in (event.get("ports") or [])) or "none"
        name = event.get("hostname") or event.get("ip")
        if state == "new":
            return {"plugin": "port_security", "check_name": "lan_inventory",
                    "status": "active",
                    "message": f"NEW host {name} ({event.get('ip')}) ports={ports}",
                    "details": event}
        if state == "online":
            return {"plugin": "port_security", "check_name": "lan_inventory",
                    "status": "ok",
                    "message": f"host back online: {name} ({event.get('ip')})",
                    "details": event}
        if state == "offline":
            return {"plugin": "port_security", "check_name": "lan_inventory",
                    "status": "active",
                    "message": f"host offline: {name} ({event.get('ip')})",
                    "details": event}
    return None


def geoip_event():
    """Finding about the GeoLite2 databases: the City one is required (missing or older than 60 days = active), the ASN one is
    optional and only reported when it is there and old. The age is in details, the message stays the same."""
    import geoip
    s = geoip.db_status()
    bad = [n for n, d in s.items() if d["state"] == "old" or (n == "city" and d["state"] == "missing")]
    if bad:
        msg = f"GeoLite2 database missing or older than {geoip.STALE_DAYS} days: {', '.join(sorted(bad))}"
        return {"plugin": "sentinel_alert_geoip_db", "check_name": "geoip_db", "status": "active", "message": msg, "details": s}
    return {"plugin": "sentinel_alert_geoip_db", "check_name": "geoip_db", "status": "ok", "message": "GeoLite2 databases are current", "details": s}


def backup_event():
    """Finding about the last nightly backup check; None until a backup has been made since the start. Its own plugin name,
    because Sentinel keys a finding by plugin and the heartbeat would close it every minute otherwise."""
    from routes import data
    v = dict(data.LAST_VERIFY)
    if not v:
        return None
    if v.get("ok"):
        return {"plugin": "sentinel_alert_backup", "check_name": "backup", "status": "ok",
                "message": "Alert backup verified", "details": {"checked": v["ts"]}}
    return {"plugin": "sentinel_alert_backup", "check_name": "backup", "status": "active",
            "message": "The last Alert backup cannot be restored: " + "; ".join(v["problems"])[:200], "details": {"checked": v["ts"]}}


async def send_heartbeat():
    """Send heartbeat ping to keep agent ONLINE in Sentinel. Call every 60 seconds."""
    if not SENTINEL_URL:
        return
    event = {
        "plugin": "sentinel_alert",
        "check_name": "heartbeat",
        "status": "ok",
        "message": "Sentinel-Alert heartbeat"
    }
    try:
        extra = [e for e in (geoip_event(), backup_event()) if e]
    except Exception:                                  # noqa: BLE001 - the heartbeat must go out whatever this says
        extra = []
    try:
        import httpx
        headers = {
            "Authorization": f"Bearer {SENTINEL_TOKEN}" if SENTINEL_TOKEN else "",
            "Content-Type": "application/json"
        }
        payload = {
            "hostname": SENTINEL_HOSTNAME,
            "partial": True,  # one event at a time, not the full state
            "events": [event, *extra]
        }
        async with httpx.AsyncClient(timeout=5.0, verify=_verify()) as client:
            r = await client.post(SENTINEL_URL, json=payload, headers=headers)
            adopt_issued_token(r)
            if r.status_code == 200:
                print(f"bridge: heartbeat OK - agent {SENTINEL_HOSTNAME} is ONLINE")
            else:
                print(f"bridge: heartbeat failed: HTTP {r.status_code}")
    except Exception as e:
        print(f"bridge: heartbeat failed: {e!r}")


async def forward(event: dict):
    if not SENTINEL_URL:
        return
    payload = _translate(event)
    if not payload:
        return
    try:
        import httpx
        headers = {
            "Authorization": f"Bearer {SENTINEL_TOKEN}" if SENTINEL_TOKEN else "",
            "Content-Type": "application/json"
        }
        ingest_payload = {
            "hostname": SENTINEL_HOSTNAME,
            "partial": True,  # one event at a time, not the full state
            "events": [payload]
        }
        async with httpx.AsyncClient(timeout=5.0, verify=_verify()) as client:
            r = await client.post(SENTINEL_URL, json=ingest_payload, headers=headers)
            adopt_issued_token(r)
            if r.status_code != 200:
                print(f"bridge: forward failed: HTTP {r.status_code}")
                if r.status_code == 401:
                    print("  → Check hostname and token in settings")
                elif r.status_code == 400:
                    print(f"  → Invalid payload: {payload}")
    except Exception as e:
        print(f"bridge: forward failed: {e!r}")
