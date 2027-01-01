"""Live WebSocket feed."""

import asyncio
import time

from fastapi import WebSocket, WebSocketDisconnect
from fastapi import APIRouter

from app_core import _clients, _clients_auth, _cross_origin, _log_buffer, _proxy_attack_history, _query, _request_role


router = APIRouter()
RECHECK = 60        # seconds: how soon a live channel ends after its login did


def recent_attacks() -> tuple:
    """(attacks, bans) of the last 24 h as the globe draws them, the oldest first."""
    recent = _query(
        "SELECT id, ts, src_ip, dst_port, protocol, country, lat, lon, isp "
        "FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', '-24 hours') ORDER BY id DESC LIMIT 500"
    )
    bans = _query(
        "SELECT ip AS src_ip, country, lat, lon, isp, timestamp AS ts, protocol "
        "FROM ban_history WHERE timestamp >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', '-24 hours') "
        "ORDER BY timestamp DESC LIMIT 500"
    )
    for b in bans:
        b["dst_port"] = 443 if b.get("protocol") == "https" else 22
        b["protocol"] = b.get("protocol") or "fail2ban"
    return list(reversed(recent)), list(reversed(bans))


async def keep_open(ws: WebSocket, valid) -> None:
    """Until the client goes, or its login ends: valid() is asked again every RECHECK seconds."""
    checked = time.monotonic()
    while True:
        try:
            await asyncio.wait_for(ws.receive_text(), RECHECK)
        except asyncio.TimeoutError:
            pass
        if time.monotonic() - checked >= RECHECK:
            checked = time.monotonic()
            if not valid():
                await ws.close(code=4401)
                break


@router.websocket("/ws/live")
async def ws_live(ws: WebSocket):
    # Permissions are determined on CONNECT and checked again while it is open: the login may be ended elsewhere.
    logged_in = _request_role(ws) is not None
    if not logged_in:
        # Public globe removed: without login the connection is not accepted.
        await ws.close(code=4401)
        return
    if _cross_origin(ws):      # a page of a sibling subdomain would otherwise read the live feed with this login
        await ws.close(code=4403)
        return
    await ws.accept()
    _clients.add(ws)
    if logged_in:
        _clients_auth.add(ws)
    try:
        attacks, bans = recent_attacks()
        snapshot = {"type": "snapshot",
                  "attacks": attacks,
                  "bans": bans,
                  "proxy_attacks": [],
                  "logs": []}
        if logged_in:
            # Logs and proxy statistics only for logged-in clients — a logged-out one sees
            # the globe, nothing more.
            snapshot["proxy_attacks"] = list(_proxy_attack_history)
            snapshot["logs"] = list(_log_buffer)
        await ws.send_json(snapshot)
        await keep_open(ws, lambda: _request_role(ws) is not None)
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        _clients.discard(ws)
        _clients_auth.discard(ws)
