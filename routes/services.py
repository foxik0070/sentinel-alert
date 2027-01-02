"""Service monitoring routes and the PiHole data route."""

import asyncio
import hmac
import netguard
import pihole
import secrets
import time
import uuid as _uuid_mod
import windows
from fastapi import Body, Request
from fastapi.responses import JSONResponse
from fastapi import APIRouter
from urllib.parse import urlsplit

import service_checks
from app_core import _audit, _client_ip, _is_authed, _request_role
from service_checks import _cert_told, _check_heartbeat, _heartbeat_restore, _check_security, _heartbeat_grace, _heartbeat_last, _load_services, _load_svc_settings, _run_check, _save_services, _save_svc_settings, _store_check_result, _svc_cache, _svc_db_drop, _svc_overview, _svc_prev_state


router = APIRouter()

@router.get("/api/pihole/data")
def pihole_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return pihole.data_store


# ── Service API ───────────────────────────────────────────────────────────────

# Service checks: read for admin/viewer/token, write admin only. Previously
# all paths were open, so anyone on the network could delete checks.
@router.get("/api/services")
async def services_list(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    admin = _request_role(request) == "a"
    history = await asyncio.to_thread(lambda: [_svc_overview(s["id"]) for s in services])
    out = []
    for s, h in zip(services, history):
        entry = {**s, **h, "enabled": bool(s.get("enabled", True))}
        if not admin:
            entry.pop("token", None)   # heartbeat token only for the admin
        out.append(entry)
    return out


def _definition(payload: dict) -> dict:
    """What a service checks, as given by the form. Raises ValueError with the message for it."""
    stype = (payload.get("type") or "http").lower()
    name  = (payload.get("name") or "").strip()
    if stype in ("http", "https"):
        target = (payload.get("target") or "").strip()
        if not target:
            raise ValueError("target required")
        if not target.startswith(("http://", "https://")):
            target = f"{stype}://" + target
        payload["target"] = target
    elif stype in ("tcp", "ping", "dns"):
        if not (payload.get("host") or "").strip():
            raise ValueError("host required")
    if stype in ("http", "https", "tcp", "ping") and netguard.forbidden(
            (urlsplit(payload["target"]).hostname if stype in ("http", "https") else payload.get("host")) or ""):
        raise ValueError(netguard.REFUSED)
    try:
        expected = int(payload.get("expected_status") or 200)
        interval = int(payload.get("heartbeat_interval") or 300)
    except (TypeError, ValueError):
        raise ValueError("expected status and interval must be numbers") from None
    try:
        interval_min = int(payload.get("interval_min") or 0)
        alert_after = int(payload.get("alert_after") or 0)
    except (TypeError, ValueError):
        raise ValueError("interval and number of failures must be numbers") from None
    if not (0 <= interval_min <= 1440 and 0 <= alert_after <= 20):
        raise ValueError("interval up to 1440 minutes, 1 to 20 failures")
    maintenance = str(payload.get("maintenance") or "").strip()[:500]
    windows.parse(maintenance)
    return {
        "interval_min": interval_min, "alert_after": alert_after, "maintenance": maintenance,
        "depends_on": str(payload.get("depends_on") or "")[:64],
        "name": name or payload.get("target") or payload.get("host", ""),
        "type": stype, "target": payload.get("target", ""), "host": payload.get("host", ""),
        "port": payload.get("port"), "method": payload.get("method", "GET"),
        "expected_status": expected,
        "expected_text": payload.get("expected_text", ""),
        "dns_query": payload.get("dns_query", ""), "dns_server": payload.get("dns_server", ""),
        "heartbeat_interval": interval,
        "ssl_verify": bool(payload.get("ssl_verify", True)),
        "notify": bool(payload.get("notify", True)),
    }


@router.post("/api/services")
async def services_add(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        svc = {"id": str(_uuid_mod.uuid4()), **_definition(payload), "enabled": True}
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    if svc["type"] == "heartbeat":
        svc["token"] = secrets.token_urlsafe(24)
    services = _load_services()
    services.append(svc)
    _save_services(services)
    _audit(_client_ip(request), "service_add", f"{svc['type']} {svc['name']}"[:200])
    return {"ok": True, "id": svc["id"]}


@router.put("/api/services/{sid}")
async def services_edit(sid: str, request: Request, payload: dict = Body(...)):
    """Changes a service; its id, history, heartbeat token and pause stay."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    svc = next((s for s in services if s["id"] == sid), None)
    if not svc:
        return JSONResponse({"error": "not found"}, status_code=404)
    try:
        new = _definition(payload)
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=400)
    # the form sends only the fields of the chosen type
    new = {k: v for k, v in new.items() if k == "name" or k in payload}
    checked = ("type", "target", "host", "port", "method", "expected_status", "expected_text", "dns_query",
               "dns_server", "ssl_verify")
    if any(k in new and new[k] != svc.get(k) for k in checked):
        svc.pop("last_result", None)        # it describes what was checked before
        svc.pop("last_checked", None)
        _cert_told.pop(sid, None)
    svc.update(new)
    _audit(_client_ip(request), "service_edit", str(svc.get("name"))[:200])
    if svc["type"] == "heartbeat" and not svc.get("token"):
        svc["token"] = secrets.token_urlsafe(24)
    _save_services(services)
    return {"ok": True, "id": sid}


@router.post("/api/services/{sid}/enabled")
async def services_enabled(sid: str, request: Request, payload: dict = Body(...)):
    """Pauses or resumes the checks of one service."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not isinstance(payload.get("enabled"), bool):
        return JSONResponse({"error": "enabled must be true or false"}, status_code=400)
    services = _load_services()
    svc = next((s for s in services if s["id"] == sid), None)
    if not svc:
        return JSONResponse({"error": "not found"}, status_code=404)
    if payload["enabled"] and not svc.get("enabled", True) and svc.get("type") == "heartbeat":
        # reports were not watched while paused: the service gets its usual time again
        if sid not in _heartbeat_last:
            _heartbeat_restore(sid, int(svc.get("heartbeat_interval") or 300))
        _heartbeat_grace[sid] = time.time()
    svc["enabled"] = payload["enabled"]
    _save_services(services)
    _audit(_client_ip(request), "service_resume" if svc["enabled"] else "service_pause", str(svc.get("name"))[:200])
    return {"ok": True, "enabled": svc["enabled"]}


@router.post("/api/services/preview")
async def services_preview(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    """Run check + security scan on a service definition without saving."""
    stype = (payload.get("type") or "http").lower()
    target = (payload.get("target") or "").strip()
    if stype in ("http", "https") and target and not target.startswith(("http://", "https://")):
        target = f"{stype}://" + target
    svc = {
        "id": "preview",
        "name": payload.get("name", "preview"),
        "type": stype,
        "target": target,
        "host": (payload.get("host") or "").strip(),
        "port": payload.get("port"),
        "method": (payload.get("method") or "GET").upper(),
        "expected_status": int(payload.get("expected_status") or 200),
        "expected_text": payload.get("expected_text") or "",
        "dns_query": (payload.get("dns_query") or "").strip(),
        "dns_server": (payload.get("dns_server") or "").strip(),
        "heartbeat_interval": int(payload.get("heartbeat_interval") or 300),
        "ssl_verify": bool(payload.get("ssl_verify", True)),
        "enabled": True,
    }
    check_result = await _run_check(svc)
    security = []
    if stype in ("http", "https") and target:
        security = await _check_security(target, svc["ssl_verify"])
    return {"check": check_result, "security": security}


@router.delete("/api/services/{sid}")
async def services_delete(sid: str, request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    new = [s for s in services if s["id"] != sid]
    if len(new) == len(services):
        return JSONResponse({"error": "not found"}, status_code=404)
    _save_services(new)
    _audit(_client_ip(request), "service_delete", str(next(s for s in services if s["id"] == sid).get("name"))[:200])
    _svc_prev_state.pop(sid, None)
    _heartbeat_last.pop(sid, None)
    _heartbeat_grace.pop(sid, None)
    _svc_cache.pop(sid, None)
    _svc_db_drop(sid)
    return {"ok": True}


@router.post("/api/services/{sid}/notify")
async def services_notify(sid: str, request: Request, payload: dict = Body(...)):
    """Push notifications of one service on or off."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    svc = next((s for s in services if s["id"] == sid), None)
    if not svc:
        return JSONResponse({"error": "not found"}, status_code=404)
    svc["notify"] = bool(payload.get("notify", True))
    _save_services(services)
    _audit(_client_ip(request), "service_notify", f"{'on' if svc['notify'] else 'off'} {svc.get('name')}"[:200])
    return {"ok": True, "notify": svc["notify"]}


@router.post("/api/services/check")
async def services_check_all(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    enabled = [s for s in services if s.get("enabled", True)]
    results = await asyncio.gather(*[_run_check(s) for s in enabled], return_exceptions=True)
    out = []
    for svc, res in zip(enabled, results):
        if isinstance(res, Exception):
            res = {"id": svc["id"], "up": False, "message": str(res)}
        await _store_check_result(svc, res)
        out.append(res)
    return out


@router.post("/api/services/{sid}/check")
async def services_check_one(sid: str, request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = _load_services()
    svc = next((s for s in services if s["id"] == sid), None)
    if not svc:
        return JSONResponse({"error": "not found"}, status_code=404)
    if not svc.get("enabled", True):
        return JSONResponse({"error": "paused"}, status_code=409)
    res = await _run_check(svc)
    await _store_check_result(svc, res)
    return res


@router.get("/api/services/settings")
async def svc_settings_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    cfg = _load_svc_settings()
    return {"interval_min": int(cfg.get("interval_min", 5))}


@router.post("/api/services/settings")
async def svc_settings_post(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    cfg = _load_svc_settings()
    if "interval_min" in payload:
        mins = max(1, min(60, int(payload["interval_min"])))
        cfg["interval_min"] = mins
        service_checks._svc_interval = mins * 60
    _save_svc_settings(cfg)
    return {"ok": True, "interval_min": cfg["interval_min"]}


@router.post("/api/heartbeat/{sid}")
async def heartbeat_ping(sid: str, request: Request):
    """Ping of a watched service. Requires the service token in the header
    X-Heartbeat-Token (created with the service, shown in its detail)."""
    services = _load_services()
    svc = next((s for s in services if s["id"] == sid and s.get("type") == "heartbeat"), None)
    tok = request.headers.get("X-Heartbeat-Token") or ""
    if not svc or not svc.get("token") or not hmac.compare_digest(tok, str(svc["token"])):
        return JSONResponse({"error": "not found"}, status_code=404)
    was_up = (await _check_heartbeat(svc))["up"]
    _heartbeat_last[sid] = time.time()
    _heartbeat_grace.pop(sid, None)
    if not was_up and svc.get("enabled", True):     # works again: stored now, a restart before the next check must know it
        await _store_check_result(svc, await _check_heartbeat(svc))
    return {"ok": True, "ts": int(_heartbeat_last[sid])}
