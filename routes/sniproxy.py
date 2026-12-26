"""SNI proxy monitor routes."""

import proxy_monitor
from fastapi import Body, Request
from fastapi.responses import JSONResponse
from fastapi import APIRouter

from app_core import _is_authed


router = APIRouter()

@router.get("/api/sniproxy/data")
def sniproxy_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return proxy_monitor.data_store


@router.get("/api/sniproxy/debug")
def sniproxy_debug(request: Request):
    """Diagnostic: run SSH now, return raw lines + regex match info."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    lines = proxy_monitor._fetch_lines(20)
    if lines is None:
        return {"ok": False, "error": proxy_monitor.data_store.get("last_error", "SSH failed"), "lines": []}
    sample = []
    for line in lines[:10]:
        m = proxy_monitor._PATTERN.search(line)
        sample.append({"line": line, "matched": bool(m)})
    return {
        "ok": True,
        "fetched": len(lines),
        "matched": sum(1 for l in lines if proxy_monitor._PATTERN.search(l)),
        "server": proxy_monitor._server,
        "ssh_user": proxy_monitor._ssh_user,
        "ssh_key": proxy_monitor._ssh_key,
        "log_files": proxy_monitor._log_files,
        "sample": sample,
    }


@router.post("/api/sniproxy/ban")
async def sniproxy_ban(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import time as _time
    payload.setdefault("time", _time.strftime("%d.%m.%Y %H:%M:%S"))
    proxy_monitor.add_ban(payload)
    return {"ok": True}
