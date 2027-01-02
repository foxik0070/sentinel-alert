"""Service monitoring: storage of service definitions and results, the
HTTP/TCP/ping/DNS/heartbeat checks and the background check loop."""

import asyncio
import alerts
import bridge
import conf
import texts
import windows
import json as _json_mod
import netguard
import os
import socket
import sqlite3
import ssl
import tempfile
import time
from datetime import datetime, timezone

from app_core import DB_PATH

# ── Service Monitor ───────────────────────────────────────────────────────────

import uuid as _uuid_mod

_SVC_PATH     = os.path.join(conf.DATA_DIR, "services.json")


_SVC_SETTINGS_PATH = os.path.join(conf.DATA_DIR, "svc_settings.json")


def _load_svc_settings() -> dict:
    try:
        with open(_SVC_SETTINGS_PATH) as f:
            return _json_mod.load(f)
    except Exception:
        return {}


def _save_svc_settings(cfg: dict):
    conf.write_data(_SVC_SETTINGS_PATH, _json_mod.dumps(cfg, indent=2))


_svc_cfg = _load_svc_settings()


_svc_interval: int = int(_svc_cfg.get("interval_min", 5)) * 60


def _load_services() -> list:
    if os.path.exists(_SVC_PATH):
        try:
            with open(_SVC_PATH) as f:
                return _json_mod.load(f)
        except Exception:
            return []
    # Migrate from old domains.json
    old_path = os.path.join(os.path.dirname(_SVC_PATH), "domains.json")
    if os.path.exists(old_path):
        try:
            with open(old_path) as f:
                old = _json_mod.load(f)
            services = [_migrate_domain(d) for d in old]
            _save_services(services)
            return services
        except Exception:
            pass
    return []


def _migrate_domain(d: dict) -> dict:
    url = d.get("url", "")
    return {
        "id": str(_uuid_mod.uuid4()), "name": d.get("name", url),
        "type": "http", "target": url, "host": "", "port": None,
        "method": "GET", "expected_status": 200, "expected_text": "",
        "dns_query": "", "dns_server": "", "heartbeat_interval": 300,
        "ssl_verify": True, "enabled": True,
    }


def _save_services(services: list):
    os.makedirs(os.path.dirname(_SVC_PATH), exist_ok=True)
    # Written aside and renamed: a stop in the middle must not leave a broken file (it would read as an empty list).
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(_SVC_PATH), prefix=".services-")
    try:
        with os.fdopen(fd, "w") as f:
            _json_mod.dump(services, f, indent=2)
        os.replace(tmp, _SVC_PATH)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def _svc_db_store(service_id: str, status: str, response_ms, message: str = ""):
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "INSERT INTO service_checks (service_id, ts, status, response_ms, message) VALUES (?,?,?,?,?)",
            (service_id, int(time.time()), status, response_ms, message),
        )
        cutoff = int(time.time()) - 30 * 86400
        cur.execute("DELETE FROM service_checks WHERE service_id=? AND ts<?", (service_id, cutoff))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"svc_db_store: {e}")


def _svc_db_drop(service_id: str = None) -> None:
    """Forget the history of one service, or (None) of every service that no longer exists."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        if service_id is not None:
            conn.execute("DELETE FROM service_checks WHERE service_id=?", (service_id,))
        else:
            ids = [s["id"] for s in _load_services()]
            if ids:                      # an unreadable list reads as empty: nothing is dropped then
                conn.execute(f"DELETE FROM service_checks WHERE service_id NOT IN ({','.join('?' * len(ids))})", ids)
        conn.commit()
    except sqlite3.OperationalError:
        pass                             # no table yet
    finally:
        conn.close()


def _svc_db_history(service_id: str, limit: int = 50) -> list:
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "SELECT ts, status, response_ms FROM service_checks WHERE service_id=? ORDER BY ts DESC, id DESC LIMIT ?",
            (service_id, limit),
        )
        rows = cur.fetchall()
        conn.close()
        return [{"ts": r[0], "status": r[1], "response_ms": r[2]} for r in reversed(rows)]
    except Exception:
        return []


def _svc_uptime(service_id: str, hours: int) -> float | None:
    try:
        cutoff = int(time.time()) - hours * 3600
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "SELECT COUNT(*), SUM(status='up') FROM service_checks WHERE service_id=? AND ts>=?",
            (service_id, cutoff),
        )
        n, up = cur.fetchone()
        conn.close()
        return round(up / n * 100, 1) if n else None
    except Exception:
        return None


def _svc_last(service_id: str) -> dict | None:
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute(
            "SELECT ts, status, response_ms, message FROM service_checks WHERE service_id=? ORDER BY ts DESC LIMIT 1",
            (service_id,),
        )
        row = cur.fetchone()
        conn.close()
        if not row:
            return None
        return {"ts": row[0], "status": row[1], "response_ms": row[2], "message": row[3]}
    except Exception:
        return None


def _svc_outages(service_id: str) -> dict:
    """For the overview: since when the service has been failing (None when it works), how many separate outages it had
    in the last 24 hours, and when and why it failed last (None when neither). never_up: no successful check is on
    record (30 days are kept), so down_since is only the oldest record and the outage may be longer."""
    out = {"down_since": None, "never_up": False, "outages_24h": 0, "last_down": None}
    try:
        conn = sqlite3.connect(DB_PATH)
        cur = conn.cursor()
        cur.execute("SELECT status FROM service_checks WHERE service_id=? AND ts>=? ORDER BY ts",
                    (service_id, int(time.time()) - 86400))
        prev = "up"
        for (status,) in cur.fetchall():
            out["outages_24h"] += status != "up" and prev == "up"
            prev = status
        cur.execute("SELECT ts FROM service_checks WHERE service_id=? AND status='up' ORDER BY ts DESC LIMIT 1", (service_id,))
        up = cur.fetchone()
        cur.execute("SELECT MIN(ts) FROM service_checks WHERE service_id=? AND ts>?", (service_id, up[0] if up else 0))
        out["down_since"] = cur.fetchone()[0]
        out["never_up"] = bool(out["down_since"]) and not up
        if out["down_since"] or out["outages_24h"]:     # a healthy service would mean reading its whole history
            cur.execute("SELECT ts, message FROM service_checks WHERE service_id=? AND status<>'up' ORDER BY ts DESC LIMIT 1",
                        (service_id,))
            row = cur.fetchone()
            out["last_down"] = {"ts": row[0], "message": row[1]} if row else None
        conn.close()
    except Exception as e:
        print(f"svc_outages: {e}")
    return out


_svc_cache: dict[str, tuple] = {}


def _svc_overview(service_id: str) -> dict:
    """What the list shows from the history. Reads a month of checks: call it in a thread. Computed again only after
    a new check, or in the next hour (the windows move)."""
    last = _svc_last(service_id)
    key = (last, int(time.time()) // 3600)
    hit = _svc_cache.get(service_id)
    if not hit or hit[0] != key:
        hit = _svc_cache[service_id] = (key, {
            "last_check_db": last,
            "uptime_24h": _svc_uptime(service_id, 24),
            "uptime_30d": _svc_uptime(service_id, 720),
            "spark": _svc_db_history(service_id, 50),
            **_svc_outages(service_id),
        })
    return hit[1]


# ── Check functions ────────────────────────────────────────────────────────────

def _parse_der(der: bytes) -> dict:
    """The fields of ssl's getpeercert() that are used here, read from the certificate itself."""
    from cryptography import x509
    cert = x509.load_der_x509_certificate(der)

    def when(name):
        value = getattr(cert, name + "_utc", None) or getattr(cert, name)
        return value.strftime("%b %d %H:%M:%S %Y GMT")

    def names(subject):
        keys = {"2.5.4.3": "commonName", "2.5.4.10": "organizationName"}
        return [((keys[a.oid.dotted_string], a.value),) for a in subject if a.oid.dotted_string in keys]

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        sans = [("DNS", v) for v in san.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        sans = []
    return {"notBefore": when("not_valid_before"), "notAfter": when("not_valid_after"),
            "issuer": names(cert.issuer), "subject": names(cert.subject), "subjectAltName": sans}


def _check_ssl_sync(hostname: str, port: int = 443, verify: bool = True) -> dict:
    ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
    try:
        with socket.create_connection((hostname, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                der = None if verify else ssock.getpeercert(binary_form=True)
                tls_version = ssock.version()
                cipher_name = ssock.cipher()[0] if ssock.cipher() else ""
        if not verify:                  # without verification Python gives no parsed certificate
            cert = _parse_der(der)
        not_after = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        not_before = datetime.strptime(cert["notBefore"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (not_after - datetime.now(timezone.utc)).days
        issuer = dict(x[0] for x in cert.get("issuer", []))
        subject = dict(x[0] for x in cert.get("subject", []))
        sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
        return {
            "valid": days_left >= 0, "days_left": days_left,
            "not_before": not_before.strftime("%Y-%m-%d"),
            "not_after": not_after.strftime("%Y-%m-%d"),
            "issuer_org": issuer.get("organizationName", ""),
            "issuer_cn": issuer.get("commonName", ""),
            "subject_cn": subject.get("commonName", ""),
            "sans": sans[:8],
            "tls_version": tls_version,
            "cipher": cipher_name,
        }
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "error": str(e)}
    except Exception as e:
        return {"valid": False, "error": str(e)}


BODY_MAX = 256 * 1024


async def _check_http(svc: dict) -> dict:
    import urllib.request, urllib.error
    import ssl as _ssl_mod
    from urllib.parse import urlparse as _up
    url = (svc.get("target") or "").rstrip("/")
    method = (svc.get("method") or "GET").upper()
    exp_status = int(svc.get("expected_status") or 200)
    exp_text = svc.get("expected_text") or ""
    ssl_verify = svc.get("ssl_verify", True)
    result: dict = {"id": svc["id"], "type": svc.get("type", "http")}
    t0 = time.monotonic()
    try:
        loop = asyncio.get_running_loop()
        def _do():
            ctx = None if ssl_verify else _ssl_mod._create_unverified_context()
            req = urllib.request.Request(url, headers={"User-Agent": "sentinel-monitor/1.0"}, method=method)
            open_ = netguard.urlopen
            if 300 <= exp_status < 400:         # a redirect that is expected is the answer: do not follow it
                class _Stay(urllib.request.HTTPRedirectHandler):
                    def redirect_request(self, *a, **kw):
                        return None
                netguard.check_url(url)
                opener = urllib.request.build_opener(_Stay, urllib.request.HTTPSHandler(context=ctx))
                open_ = lambda r, timeout, context: opener.open(r, timeout=timeout)
            try:
                resp = open_(req, timeout=10, context=ctx)
            except urllib.error.HTTPError as e:
                if e.code != exp_status:
                    raise
                resp = e                        # the expected status, also 3xx, 4xx or 5xx
            with resp:
                # only a searched text needs more than the start of the page
                body = resp.read(BODY_MAX if exp_text else 8192).decode("utf-8", errors="replace")
                svr = resp.headers.get("Server", "")
                xpb = resp.headers.get("X-Powered-By", "")
                return resp.status, resp.url, body, svr, xpb
        status_code, final_url, body, svr, xpb = await loop.run_in_executor(None, _do)
        result["status_code"] = status_code
        result["redirect_url"] = final_url if final_url != url else None
        status_ok = status_code == exp_status
        text_ok = (not exp_text) or (exp_text in body)
        result["up"] = status_ok and text_ok
        if not text_ok:
            result["message"] = f"text '{exp_text}' not found in body"
        elif not status_ok:
            result["message"] = f"expected {exp_status}, got {status_code}"
        else:
            result["message"] = f"HTTP {status_code}"
        result["server"] = svr
        result["x_powered_by"] = xpb
    except urllib.error.HTTPError as e:
        result["status_code"] = e.code
        result["up"] = False
        result["message"] = f"HTTP {e.code}"
        if e.headers:
            result["server"] = e.headers.get("Server", "")
            result["x_powered_by"] = e.headers.get("X-Powered-By", "")
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    try:
        p = _up(url)
        if p.scheme == "https":
            loop = asyncio.get_running_loop()
            result["ssl"] = await loop.run_in_executor(None, _check_ssl_sync, p.hostname, p.port or 443, ssl_verify)
    except Exception:
        pass
    return result


async def _check_security(url: str, ssl_verify: bool = True) -> list:
    """Check HTTP security headers and best practices. Returns [{name, status, detail}]."""
    import urllib.request, urllib.error
    import ssl as _ssl_mod
    from urllib.parse import urlparse as _up
    loop = asyncio.get_running_loop()

    def _fetch():
        ctx = None if ssl_verify else _ssl_mod._create_unverified_context()
        req = urllib.request.Request(url, headers={"User-Agent": "sentinel-security/1.0"}, method="GET")
        try:
            with netguard.urlopen(req, timeout=10, context=ctx) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return hdrs, resp.status, resp.url
        except urllib.error.HTTPError as e:
            hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
            return hdrs, e.code, url

    try:
        hdrs, status, final_url = await loop.run_in_executor(None, _fetch)
    except Exception as e:
        return [{"name": "Connection", "status": "fail", "detail": str(e)}]

    findings = []
    is_https = _up(url).scheme == "https"

    # HTTPS redirect check (for http:// URLs)
    if not is_https:
        if final_url.startswith("https://"):
            findings.append({"name": "HTTPS Redirect", "status": "ok", "detail": f"→ {final_url}"})
        else:
            findings.append({"name": "HTTPS Redirect", "status": "fail", "detail": "no redirect to HTTPS"})

    # HSTS (only meaningful on HTTPS)
    hsts = hdrs.get("strict-transport-security", "")
    if is_https:
        if hsts:
            max_age = 0
            for part in hsts.split(";"):
                p = part.strip()
                if p.lower().startswith("max-age="):
                    try: max_age = int(p.split("=")[1])
                    except: pass
            st = "ok" if max_age >= 31536000 else "warn"
            findings.append({"name": "HSTS", "status": st, "detail": hsts[:80]})
        else:
            findings.append({"name": "HSTS", "status": "fail", "detail": "missing"})

    # X-Frame-Options
    xfo = hdrs.get("x-frame-options", "")
    csp_val = hdrs.get("content-security-policy", "")
    if xfo:
        findings.append({"name": "X-Frame-Options", "status": "ok", "detail": xfo})
    elif "frame-ancestors" in csp_val:
        findings.append({"name": "X-Frame-Options", "status": "ok", "detail": "covered by CSP frame-ancestors"})
    else:
        findings.append({"name": "X-Frame-Options", "status": "warn", "detail": "missing"})

    # X-Content-Type-Options
    xcto = hdrs.get("x-content-type-options", "")
    if "nosniff" in xcto.lower():
        findings.append({"name": "X-Content-Type-Options", "status": "ok", "detail": "nosniff"})
    else:
        findings.append({"name": "X-Content-Type-Options", "status": "warn", "detail": "missing"})

    # Content-Security-Policy
    if csp_val:
        findings.append({"name": "CSP", "status": "ok", "detail": csp_val[:100] + ("…" if len(csp_val) > 100 else "")})
    else:
        findings.append({"name": "CSP", "status": "warn", "detail": "missing"})

    # Referrer-Policy
    rp = hdrs.get("referrer-policy", "")
    if rp:
        findings.append({"name": "Referrer-Policy", "status": "ok", "detail": rp})
    else:
        findings.append({"name": "Referrer-Policy", "status": "warn", "detail": "missing"})

    # Server header (version disclosure)
    srv = hdrs.get("server", "")
    if srv:
        import re as _re
        if _re.search(r"\d+\.\d+", srv):
            findings.append({"name": "Server Header", "status": "warn", "detail": f"version exposed: {srv}"})
        else:
            findings.append({"name": "Server Header", "status": "ok", "detail": srv})

    # X-Powered-By (info disclosure)
    xpb = hdrs.get("x-powered-by", "")
    if xpb:
        findings.append({"name": "X-Powered-By", "status": "warn", "detail": f"exposes tech: {xpb}"})

    # Permissions-Policy
    pp = hdrs.get("permissions-policy", "") or hdrs.get("feature-policy", "")
    if pp:
        findings.append({"name": "Permissions-Policy", "status": "ok", "detail": pp[:80]})
    else:
        findings.append({"name": "Permissions-Policy", "status": "warn", "detail": "missing"})

    return findings


async def _check_tcp(svc: dict) -> dict:
    host = svc.get("host") or svc.get("target") or ""
    port = int(svc.get("port") or 80)
    result: dict = {"id": svc["id"], "type": "tcp"}
    t0 = time.monotonic()
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=5)
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        result["up"] = True
        result["message"] = f"port {port} open"
    except asyncio.TimeoutError:
        result["up"] = False
        result["message"] = "timeout"
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    return result


def _is_option(*values: str) -> bool:
    """dig and ping would take it for an option (dig -f reads a file, +... and @... steer dig)."""
    return any(v.startswith(("-", "+", "@")) for v in values)


async def _end(proc) -> None:
    """A check that ran out of time stops waiting, the program goes on: stop it and collect it."""
    if proc is not None and proc.returncode is None:
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        await proc.wait()


async def _check_ping(svc: dict) -> dict:
    host = svc.get("host") or svc.get("target") or ""
    result: dict = {"id": svc["id"], "type": "ping"}
    if _is_option(host):
        return {**result, "up": False, "message": "host not allowed", "response_ms": 0}
    t0 = time.monotonic()
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "ping", "-c", "1", "-W", "2", host,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        ret = await asyncio.wait_for(proc.wait(), timeout=6)
        result["up"] = (ret == 0)
        result["message"] = "reachable" if ret == 0 else "no response"
    except asyncio.TimeoutError:
        result["up"] = False
        result["message"] = "timeout"
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    finally:
        await _end(proc)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    return result


async def _check_dns(svc: dict) -> dict:
    query = svc.get("dns_query") or svc.get("host") or svc.get("target") or ""
    dns_server = svc.get("dns_server") or ""
    result: dict = {"id": svc["id"], "type": "dns"}
    if _is_option(query, dns_server):
        return {**result, "up": False, "message": "query or server not allowed", "response_ms": 0}
    t0 = time.monotonic()
    proc = None
    try:
        if dns_server:
            proc = await asyncio.create_subprocess_exec(
                "dig", "+short", f"@{dns_server}", query,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.DEVNULL,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=5)
            # dig writes its errors to stdout as ";;" lines: they are not an answer
            out = [line for line in stdout.decode(errors="replace").splitlines() if line and not line.startswith(";")]
            result["up"] = proc.returncode == 0 and bool(out)
            result["message"] = out[0][:80] if result["up"] else "no answer"
        else:
            loop = asyncio.get_running_loop()
            addrs = await asyncio.wait_for(
                loop.run_in_executor(None, socket.getaddrinfo, query, None), timeout=5
            )
            result["up"] = bool(addrs)
            result["message"] = addrs[0][4][0] if addrs else "no answer"
    except asyncio.TimeoutError:
        result["up"] = False
        result["message"] = "timeout"
    except Exception as e:
        result["up"] = False
        result["message"] = str(e)
    finally:
        await _end(proc)
    result["response_ms"] = round((time.monotonic() - t0) * 1000)
    return result


_START_MONO = time.monotonic()
_heartbeat_last: dict[str, float] = {}
_heartbeat_grace: dict[str, float] = {}     # a report may have been lost while Alert was off: wait from this time


def _heartbeat_restore(svc_id: str, interval: int):
    """After a restart: the last report as the last stored check knew it (its response time is the age of the report),
    so nothing extra is written. Alert may have missed a report while it was off (or killed right after one). The next
    one then comes in time only if the start was within half the interval; otherwise the service gets its usual time again,
    counted from the start. Only once: a service already late at the last check gets nothing."""
    row = _svc_last(svc_id)
    if not row or row["response_ms"] is None:
        return
    last = _heartbeat_last[svc_id] = row["ts"] - row["response_ms"] / 1000
    start = time.time() - (time.monotonic() - _START_MONO)      # the clock may have been set after the start
    if row["ts"] <= last + interval * 1.5 and start >= last + interval / 2:
        _heartbeat_grace[svc_id] = start


async def _check_heartbeat(svc: dict) -> dict:
    svc_id = svc["id"]
    interval = int(svc.get("heartbeat_interval") or 300)
    result: dict = {"id": svc_id, "type": "heartbeat"}
    if svc_id not in _heartbeat_last:
        _heartbeat_restore(svc_id, interval)
    last = _heartbeat_last.get(svc_id)
    if last:
        age = int(time.time() - last)
        result["up"] = time.time() - max(last, _heartbeat_grace.get(svc_id, 0)) <= interval * 1.5
        result["message"] = f"last ping {age}s ago (max {int(interval * 1.5)}s)"
        result["response_ms"] = age * 1000
    else:
        result["up"] = False
        result["message"] = "no heartbeat received yet"
        result["response_ms"] = None
    return result


async def _run_check(svc: dict) -> dict:
    t = svc.get("type", "http")
    if t in ("tcp", "ping") and await asyncio.to_thread(netguard.forbidden, svc.get("host") or svc.get("target") or ""):
        return {"id": svc["id"], "type": t, "up": False, "message": netguard.REFUSED, "response_ms": 0}
    if t in ("http", "https"):
        return await _check_http(svc)
    if t == "tcp":
        return await _check_tcp(svc)
    if t == "ping":
        return await _check_ping(svc)
    if t == "dns":
        return await _check_dns(svc)
    if t == "heartbeat":
        return await _check_heartbeat(svc)
    return {"id": svc["id"], "up": False, "message": f"unknown type: {t}"}


_svc_prev_state: dict[str, str] = {}
SECURITY_EVERY = 86400      # seconds between two looks at the security headers of a service

SVC_ALERT_AFTER = 3         # failures in a row before a push: one lost packet is not an outage
CERT_ALERT_DAYS = 14
_cert_told: dict = {}       # service id -> day of the last push about its certificate


def _failures_before(svc_id: str, limit: int = SVC_ALERT_AFTER) -> int:
    """Failed checks in a row stored for the service (counted from the database, so a restart does not repeat a push)."""
    n = 0
    for h in reversed(_svc_db_history(svc_id, limit + 1)):      # oldest first
        if h["status"] != "down":
            break
        n += 1
    return n


def _alert_after(svc: dict) -> int:
    return int(svc.get("alert_after") or SVC_ALERT_AFTER)


def _quiet_reason(svc: dict, services: list) -> str:
    """Why a failure of this service is not reported now: "maintenance", "parent" (what it depends on is down) or ""."""
    if windows.active(svc.get("maintenance", "")):
        return "maintenance"
    by_id = {s["id"]: s for s in services}
    seen, parent = {svc["id"]}, by_id.get(svc.get("depends_on"))
    while parent and parent["id"] not in seen:
        seen.add(parent["id"])
        if parent.get("enabled", True) and (_svc_last(parent["id"]) or {}).get("status") == "down":
            return "parent"
        parent = by_id.get(parent.get("depends_on"))
    return ""


def _depth(svc: dict, by_id: dict) -> int:
    """How many services stand above this one: they are stored first, so that a failed parent is already known."""
    seen = {svc["id"]}
    parent = by_id.get(svc.get("depends_on"))
    while parent and parent["id"] not in seen:
        seen.add(parent["id"])
        parent = by_id.get(parent.get("depends_on"))
    return len(seen) - 1


def _interval(svc: dict) -> int:
    """Seconds between two checks of the service: its own interval, else the common one."""
    return int(svc.get("interval_min") or 0) * 60 or _svc_interval


def _push_service(svc: dict, result: dict, before: int) -> None:
    name = svc.get("name") or svc["id"]
    after = _alert_after(svc)
    if not result.get("up", False):
        if before + 1 == after:
            why = str(result.get("message") or "?")[:200]
            alerts.notify(texts.t("svc_down_title"), texts.t("svc_down_body", name=name, n=after, why=why),
                          kind="service", critical=True)
    elif before >= after:
        alerts.notify(texts.t("svc_up_title"), texts.t("svc_up_body", name=name), kind="service", critical=True)
    days = (result.get("ssl") or {}).get("days_left")
    today = time.strftime("%Y-%m-%d")
    if days is not None and days < CERT_ALERT_DAYS and _cert_told.get(svc["id"]) != today:
        _cert_told[svc["id"]] = today
        alerts.notify(texts.t("svc_cert_title"), texts.t("svc_cert_body", name=name, n=days), kind="service")


def _remember_result(svc_id: str, result: dict) -> None:
    """Keeps last_result in services.json."""
    services = _load_services()
    for s in services:
        if s["id"] == svc_id:
            s["last_result"] = {k: v for k, v in result.items() if k != "id"}
            s["last_checked"] = int(time.time())
            break
    _save_services(services)


async def _store_check_result(svc: dict, result: dict):
    svc_id = svc["id"]
    up = result.get("up", False)
    status = "up" if up else "down"
    msg = result.get("message") or ""
    rms = result.get("response_ms")
    prev = _svc_prev_state.get(svc_id) or (_svc_last(svc_id) or {}).get("status")   # after a restart: the last stored one
    quiet = "" if up else _quiet_reason(svc, _load_services())
    if quiet:
        # Not stored and not reported: failures are counted from the end of the maintenance or of the parent's outage.
        result["quiet"] = quiet
        _remember_result(svc_id, result)
        return
    before = _failures_before(svc_id, _alert_after(svc))
    _svc_db_store(svc_id, status, rms, msg)
    if svc.get("notify", True):
        _push_service(svc, result, before)
    # Security scan for HTTP/HTTPS services (stored in last_result.security), once a day is enough
    last = next((s.get("last_result") for s in _load_services() if s["id"] == svc_id), None) or {}
    if last.get("security") and time.time() - last.get("security_at", 0) < SECURITY_EVERY:
        result["security"], result["security_at"] = last["security"], last["security_at"]
    elif svc.get("type") in ("http", "https") and up and svc.get("target"):
        try:
            result["security"] = await _check_security(svc["target"], bool(svc.get("ssl_verify", True)))
            if not any(f["name"] == "Connection" for f in result["security"]):
                result["security_at"] = int(time.time())
        except Exception as _sec_err:
            print(f"security scan failed for {svc.get('target')}: {_sec_err}")
    _remember_result(svc_id, result)
    # Bridge notification on state change
    if prev is not None and prev != status:
        await bridge.forward({
            "type": "service",
            "service_id": svc_id,
            "service_name": svc.get("name", svc_id),
            "service_type": svc.get("type", "http"),
            "target": svc.get("target") or svc.get("host", ""),
            "state": status,
            "message": msg,
        })
    _svc_prev_state[svc_id] = status


FIRST_CHECK_AFTER = 30      # seconds after the start


_last_run: dict = {}        # service id -> when it was checked last (monotonic)


async def _check_due(services: list) -> None:
    """Checks the services whose interval has passed and stores the results, parents before their dependants."""
    now = time.monotonic()
    due = [s for s in services if s.get("enabled", True)
           and now - _last_run.get(s["id"], float("-inf")) >= _interval(s) - 5]
    if not due:
        return
    for s in due:
        _last_run[s["id"]] = now
    results = await asyncio.gather(*[_run_check(s) for s in due], return_exceptions=True)
    by_id = {s["id"]: s for s in services}
    for svc, res in sorted(zip(due, results), key=lambda pair: _depth(pair[0], by_id)):
        if isinstance(res, Exception):
            res = {"id": svc["id"], "up": False, "message": str(res)}
        await _store_check_result(svc, res)


async def _svc_bg_loop():
    wait = min(FIRST_CHECK_AFTER, _svc_interval)       # not a whole interval after a restart
    while True:
        await asyncio.sleep(wait)
        services = []
        try:
            services = _load_services()
            await _check_due(services)
        except Exception as e:
            print(f"svc_bg_loop: {e}")
        wait = min([_svc_interval] + [_interval(s) for s in services if s.get("enabled", True)])
