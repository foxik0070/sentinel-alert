"""LAN devices, topology data, network settings and virtual switches."""

import conf
import os
import sqlite3
from fastapi import Body, Request
from fastapi.responses import JSONResponse
from fastapi import APIRouter

from app_core import DB_PATH, _is_authed, _query


router = APIRouter()

@router.get("/api/devices")
def get_devices(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _query(
        "SELECT mac, ip, hostname, vendor, first_seen, last_seen, is_online, ports "
        "FROM devices ORDER BY is_online DESC, last_seen DESC"
    )


@router.get("/api/device/{mac}")
def get_device(request: Request, mac: str):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    result = _query(
        "SELECT mac, ip, hostname, vendor, first_seen, last_seen, is_online, ports, ports_checked_at "
        "FROM devices WHERE mac = ?", (mac,)
    )
    if not result:
        return JSONResponse({"error": "not found"}, status_code=404)
    return result[0]


@router.delete("/api/device/{mac}")
async def delete_device(request: Request, mac: str):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM devices WHERE mac = ?", (mac.lower(),))
    conn.commit()
    conn.close()
    data = _load_net_settings()
    data.get("devices", {}).pop(mac.lower(), None)
    _save_net_settings(data)
    return {"ok": True}


@router.get("/api/topo-data")
def get_topo_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        import json
        with open(os.path.join(conf.DATA_DIR, "topo.json")) as f:
            return json.load(f)
    except:
        return {"nodes": [], "links": []}


@router.post("/api/topo-data")
async def save_topo_data(request: Request, data: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        import json
        os.makedirs(conf.DATA_DIR, exist_ok=True)
        with open(os.path.join(conf.DATA_DIR, "topo.json"), "w") as f:
            json.dump(data, f, indent=2)
        return {"ok": True}
    except Exception as e:
        return JSONResponse({"error": str(e)}, status_code=500)


_NET_SETTINGS_FILE = os.path.join(conf.DATA_DIR, "net_settings.json")


def _load_net_settings() -> dict:
    try:
        import json
        with open(_NET_SETTINGS_FILE) as f:
            return json.load(f)
    except Exception:
        return {"notifications": {}}


def _save_net_settings(data: dict):
    import json
    os.makedirs(conf.DATA_DIR, exist_ok=True)
    with open(_NET_SETTINGS_FILE, "w") as f:
        json.dump(data, f, indent=2)


@router.get("/api/network/settings")
def net_settings_get(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return _load_net_settings()


@router.post("/api/network/settings")
async def net_settings_post(request: Request, payload: dict = Body(...)):
    """Update device settings for a host MAC.
    Body: { mac, notify_connect, notify_disconnect, notify_new, type, parent_mac, parent_port }
    """
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    mac = payload.get("mac", "").lower()
    if not mac:
        return JSONResponse({"error": "mac required"}, status_code=400)
    data = _load_net_settings()
    devices = data.setdefault("devices", {})
    existing = devices.get(mac, {})
    devices[mac] = {
        "hostname":          payload.get("hostname",          existing.get("hostname",          "")),
        "notify_connect":    bool(payload.get("notify_connect",    existing.get("notify_connect",    True))),
        "notify_disconnect": bool(payload.get("notify_disconnect", existing.get("notify_disconnect", True))),
        "notify_new":        bool(payload.get("notify_new",        existing.get("notify_new",        True))),
        "type":              payload.get("type",            existing.get("type",            "")),
        "parent_mac":        payload.get("parent_mac",      existing.get("parent_mac",      "")),
        "parent_port":       payload.get("parent_port",     existing.get("parent_port",     "")),
        "connection_type":   payload.get("connection_type", existing.get("connection_type", "ethernet")),
        "visualize":         bool(payload.get("visualize",   existing.get("visualize",   False))),
        "is_isp":            bool(payload.get("is_isp",      existing.get("is_isp",      False))),
        # The owner confirmed the device is expected; stored here so it holds on every client.
        "known":             bool(payload.get("known",       existing.get("known",       False))),
    }
    _save_net_settings(data)
    return {"ok": True, "mac": mac, **devices[mac]}


@router.post("/api/virtual-switch")
async def virtual_switch_post(request: Request, payload: dict = Body(...)):
    """Create or update a virtual switch. Body: { id?, hostname, ports }"""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import time as _time
    data = _load_net_settings()
    switches = data.setdefault("virtual_switches", [])
    sw_id = payload.get("id") or f"vsw-{int(_time.time())}"
    sw = {
        "id": sw_id,
        "hostname": str(payload.get("hostname", "switch")),
        "ports": int(payload.get("ports", 8)),
        "parent_mac": str(payload.get("parent_mac", "")),
    }
    idx = next((i for i, s in enumerate(switches) if s["id"] == sw_id), None)
    if idx is not None:
        switches[idx] = sw
    else:
        switches.append(sw)
    _save_net_settings(data)
    return {"ok": True, "switch": sw}


@router.delete("/api/virtual-switch/{sw_id}")
async def virtual_switch_delete(request: Request, sw_id: str):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    data = _load_net_settings()
    data["virtual_switches"] = [s for s in data.get("virtual_switches", []) if s["id"] != sw_id]
    _save_net_settings(data)
    return {"ok": True}
