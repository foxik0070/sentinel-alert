"""Sentinel Bridge — forwards events to Sentinel /api/v1/agent/ingest.

URL/token/hostname can be set via env vars (SENTINEL_URL, SENTINEL_TOKEN,
SENTINEL_AGENT_HOSTNAME) or at runtime via configure(). Settings are
persisted in data/sentinel.json so they survive restarts.

Events go through a bounded queue in memory: one sender, several events per request, repeated while Sentinel
refuses or does not answer. A restart loses what waits.
"""
import asyncio
import json
import os
import socket
import time
from collections import deque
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
    _conf.write_data(CFG_PATH, json.dumps({
        "url": SENTINEL_URL or "",
        "token": SENTINEL_TOKEN or "",
        "hostname": SENTINEL_HOSTNAME,
    }, indent=2))


def discard():
    """Forget what is saved in sentinel.json: the environment and the configuration file apply again."""
    global SENTINEL_URL, SENTINEL_TOKEN, SENTINEL_HOSTNAME, _disk
    CFG_PATH.unlink(missing_ok=True)
    _disk = {}
    SENTINEL_URL = (os.environ.get("SENTINEL_URL") or _conf.SENTINEL_URL or "").rstrip("/") or None
    SENTINEL_TOKEN = os.environ.get("SENTINEL_TOKEN") or _conf.SENTINEL_TOKEN
    SENTINEL_HOSTNAME = os.environ.get("SENTINEL_AGENT_HOSTNAME") or _conf.SENTINEL_HOSTNAME or socket.gethostname()


def _source(env: str, key: str) -> str:
    """Where the value in use comes from: env, saved (sentinel.json) or config."""
    if os.environ.get(env):
        return "env"
    return "saved" if _load().get(key) else "config"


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
        _conf.write_data(CFG_PATH, json.dumps(cfg, indent=2))
    except OSError as e:
        print(f"bridge: could not save the token issued by Sentinel: {e!r}")
    print("bridge: using the token issued by Sentinel from now on")
    return True


def status():
    return {"url": SENTINEL_URL, "hostname": SENTINEL_HOSTNAME,
            "token_set": bool(SENTINEL_TOKEN), "enabled": bool(SENTINEL_URL),
            "configured": bool(SENTINEL_URL),
            "source": {"url": _source("SENTINEL_URL", "url"), "token": _source("SENTINEL_TOKEN", "token")}}


async def ping():
    """Send a tiny health event; return (ok, status_code, message)."""
    if not SENTINEL_URL:
        return False, 0, "URL not set"
    try:
        import httpx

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
        if mac and state in ("online", "offline", "new", "new_port"):
            try:
                import json as _json
                settings_path = Path(_conf.DATA_DIR) / "net_settings.json"
                if settings_path.exists():
                    cfg = (_json.loads(settings_path.read_text())
                           .get("devices", {}).get(mac, {}))
                    if state == "online"  and not cfg.get("notify_connect",    True): return None
                    if state == "offline" and not cfg.get("notify_disconnect",  True): return None
                    if state == "new_port" and not cfg.get("notify_new",       True): return None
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
        if state == "new_port":
            # its own plugin: "host back online" of the inventory must not close it
            listed = ",".join(str(p) for p in event.get("new_ports") or [])
            return {"plugin": "sentinel_alert_new_port", "check_name": "new_port", "status": "active",
                    "message": f"new open port on {name} ({event.get('ip')}): {listed}", "details": event}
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
            "message": ("Alert backup was not written: " if v.get("not_written") else "The last Alert backup cannot be restored: ")
                       + "; ".join(v["problems"])[:300], "details": {"checked": v["ts"]}}


LOW_DISK_BYTES = 500 * 1024 * 1024
_jobs: dict = {}                      # daily job -> "" or why it failed, since the start


def job_result(job: str, error: str):
    _jobs[job] = error


def jobs_event():
    """Finding about the daily jobs (database maintenance, report); None until one ran since the start."""
    if not _jobs:
        return None
    failed = {k: v for k, v in _jobs.items() if v}
    return {"plugin": "sentinel_alert_jobs", "check_name": "daily_jobs", "status": "active" if failed else "ok",
            "message": ("daily job failed: " + ", ".join(sorted(failed))) if failed else "daily jobs ran", "details": dict(_jobs)}


def disk_event():
    """Finding about the free space where the data are: a full disk stops the records and the blocks."""
    s = os.statvfs(_conf.DATA_DIR)
    free = s.f_bavail * s.f_frsize
    low = free < LOW_DISK_BYTES
    return {"plugin": "sentinel_alert_disk", "check_name": "data_disk", "status": "active" if low else "ok",
            "message": "little free space for the data of sentinel-alert" if low else "enough free space for the data",
            "details": {"free_mb": free // (1024 * 1024)}}


def honeypot_watch_event():
    """Finding of Alert watching its honeypot; None until something was wrong."""
    import honeypot_watch
    return honeypot_watch.finding()


def router_watch_event():
    """Finding of Alert watching its blocking on the router; None until something was wrong."""
    import router_watch
    return router_watch.finding()


def router_pull_event():
    """Finding of a router that stopped fetching its list; None until one did."""
    import router_watch
    return router_watch.pull_finding()


def router_full_event():
    """Finding of a block list longer than the router can fetch; None until it was."""
    import router_watch
    return router_watch.full_finding()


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
        extra = [e for e in (geoip_event(), backup_event(), honeypot_watch_event(), router_watch_event(), router_pull_event(),
                             router_full_event(), jobs_event(), disk_event()) if e]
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


async def send_event(event: dict):
    """Send one ready-made event (a finding of Alert's own) to Sentinel."""
    if not SENTINEL_URL:
        return True
    try:
        import httpx
        headers = {"Authorization": f"Bearer {SENTINEL_TOKEN}" if SENTINEL_TOKEN else "", "Content-Type": "application/json"}
        body = {"hostname": SENTINEL_HOSTNAME, "partial": True, "events": [event]}
        async with httpx.AsyncClient(timeout=5.0, verify=_verify()) as client:
            r = await client.post(SENTINEL_URL, json=body, headers=headers)
            adopt_issued_token(r)
            if r.status_code != 200:
                print(f"bridge: event {event.get('plugin')} failed: HTTP {r.status_code}")
            return r.status_code == 200
    except Exception as e:
        print(f"bridge: event {event.get('plugin')} failed: {e!r}")
        return False


QUEUE_MAX = 500         # events waiting at most (a few MB at worst); the oldest is dropped first
BATCH_MAX = 25          # events in one request
MIN_INTERVAL = 3.0      # seconds between requests: Sentinel takes 30 a minute per machine, the heartbeat needs some too
BACKOFF_FIRST = 5.0
BACKOFF_MAX = 60.0
RETRY_AFTER_MAX = 300.0
ERROR_500_MAX = 10      # after this many, the batch itself is taken to be what Sentinel fails on
_NEVER_ACCEPTED = (400, 413, 415, 422)

_queue: deque = deque()
_sender = None
_dropped = 0
_dropped_said = 0.0
_sleep = asyncio.sleep


def _reset_queue():
    global _sender, _dropped, _dropped_said
    _queue.clear()
    _sender, _dropped, _dropped_said = None, 0, 0.0


def _queue_path() -> str:
    return os.path.join(_conf.DATA_DIR, "bridge_queue.json")


def save_queue():
    """Events waiting for Sentinel survive a restart (an update while Sentinel is away)."""
    try:
        if _queue:
            _conf.write_data(_queue_path(), json.dumps(list(_queue)[-QUEUE_MAX:], default=str))
        elif os.path.exists(_queue_path()):
            os.unlink(_queue_path())
    except (OSError, TypeError, ValueError) as e:
        print(f"bridge: waiting events not saved: {e}")


def load_queue():
    """Puts back what waited at the last stop; must be called in the event loop."""
    global _sender
    try:
        with open(_queue_path(), encoding="utf-8") as f:
            events = json.load(f)
        os.unlink(_queue_path())
    except (OSError, ValueError):
        return
    if not SENTINEL_URL or not isinstance(events, list):
        return
    _queue.extend(e for e in events if isinstance(e, dict))
    _trim()
    if _queue:
        _sender = asyncio.create_task(_send_queued())


def _say_dropped(now_anyway=False):
    """One line with the number of dropped events, at most one a minute."""
    global _dropped, _dropped_said
    now = time.monotonic()
    if _dropped and (now_anyway or not _dropped_said or now - _dropped_said >= 60):
        print(f"bridge: queue full, {_dropped} oldest event(s) dropped")
        _dropped, _dropped_said = 0, now


def _trim():
    global _dropped
    while len(_queue) > QUEUE_MAX:
        _queue.popleft()
        _dropped += 1
    _say_dropped()


async def forward(event: dict):
    """Queue an event for Sentinel. Returns at once: the trap and web requests never wait for Sentinel."""
    global _sender
    if not SENTINEL_URL:
        return
    payload = _translate(event)
    if not payload:
        return
    _queue.append(payload)
    _trim()
    if _sender is None or _sender.done() or _sender.get_loop() is not asyncio.get_running_loop():
        _sender = asyncio.create_task(_send_queued())


async def _post(batch):
    """(None, None) when Sentinel took the batch, else (why, response or None)."""
    import httpx
    headers = {
        "Authorization": f"Bearer {SENTINEL_TOKEN}" if SENTINEL_TOKEN else "",
        "Content-Type": "application/json"
    }
    body = {
        "hostname": SENTINEL_HOSTNAME,
        "partial": True,  # some events, not the full state
        "events": batch
    }
    async with httpx.AsyncClient(timeout=10.0, verify=_verify()) as client:
        r = await client.post(SENTINEL_URL, json=body, headers=headers)
    adopt_issued_token(r)
    if r.status_code != 200:
        return f"HTTP {r.status_code}", r
    try:
        if r.json().get("status") == "pending_approval":     # answered, but nothing was accepted
            return "waiting for approval in Sentinel", r
    except (ValueError, AttributeError):
        pass
    return None, None


async def _send_queued():
    """Runs while something waits."""
    backoff, errors_500 = BACKOFF_FIRST, 0
    while _queue:
        if not SENTINEL_URL:        # switched off meanwhile
            _queue.clear()
            break
        batch = [_queue.popleft() for _ in range(min(BATCH_MAX, len(_queue)))]
        drop = False
        try:
            why, r = await _post(batch)
        except (TypeError, ValueError) as e:        # cannot even be encoded: never will be
            why, r, drop = repr(e), None, True
        except Exception as e:
            why, r = repr(e), None
        if r is not None:
            errors_500 = errors_500 + 1 if r.status_code == 500 else 0
            drop = r.status_code in _NEVER_ACCEPTED or errors_500 >= ERROR_500_MAX
        if why is None or drop:
            if drop:
                print(f"bridge: forward failed: {why}, {len(batch)} event(s) given up")
            backoff, errors_500 = BACKOFF_FIRST, 0
            _say_dropped()
            await _sleep(MIN_INTERVAL)
            continue
        _queue.extendleft(reversed(batch))
        _trim()
        delay = backoff
        if r is not None:
            try:
                delay = min(max(float(r.headers["Retry-After"]), MIN_INTERVAL), RETRY_AFTER_MAX)
            except (KeyError, ValueError):
                pass
        backoff = min(backoff * 2, BACKOFF_MAX)
        hint = " (check hostname and token in settings)" if r is not None and r.status_code == 401 else ""
        print(f"bridge: forward failed: {why}{hint}, {len(_queue)} event(s) waiting, next try in {delay:.0f} s")
        await _sleep(delay)
    _say_dropped(now_anyway=True)
