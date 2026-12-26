"""Live WebSocket feed."""

from fastapi import WebSocket, WebSocketDisconnect
from fastapi import APIRouter

from app_core import _AUTH_COOKIE, _clients, _clients_auth, _cross_origin, _log_buffer, _proxy_attack_history, _query, _token_role


router = APIRouter()

@router.websocket("/ws/live")
async def ws_live(ws: WebSocket):
    # Permissions are determined on CONNECT. After login or logout the frontend
    # reconnects so they are determined again.
    logged_in = _token_role(ws.cookies.get(_AUTH_COOKIE)) is not None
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
        snapshot = {"type": "snapshot",
                  "attacks": list(reversed(recent)),
                  "bans": list(reversed(bans)),
                  "proxy_attacks": [],
                  "logs": []}
        if logged_in:
            # Logs and proxy statistics only for logged-in clients — a logged-out one sees
            # the globe, nothing more.
            snapshot["proxy_attacks"] = list(_proxy_attack_history)
            snapshot["logs"] = list(_log_buffer)
        await ws.send_json(snapshot)
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        _clients.discard(ws)
        _clients_auth.discard(ws)
