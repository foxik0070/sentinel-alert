"""Inbound webhook and demo attack routes."""

import asyncio
import conf
import geoip
import random
import sqlite3
from fastapi import Body, Request
from fastapi.responses import JSONResponse
from datetime import datetime
from fastapi import APIRouter

from app_core import DB_PATH, _broadcast_queue, _is_authed, _is_public_ip, _same


router = APIRouter()

# Demo IPs for visual testing (real public ranges, geo-resolvable).
DEMO_IPS = [
    "1.1.1.1", "8.8.8.8", "77.88.8.8", "114.114.114.114",
    "200.160.2.3", "196.10.10.10", "210.7.32.5", "203.0.113.45",
    "185.220.101.1", "45.155.205.233",
]


@router.post("/api/webhook")
async def webhook_by_header(request: Request, payload: dict = Body(...)):
    """The same with the token in the header X-API-Token, which no log keeps."""
    return await webhook_receive(request.headers.get("X-API-Token") or "", payload)


@router.post("/api/webhook/{token}")
async def webhook_receive(token: str, payload: dict = Body(...)):
    """Receives external events (other tools/scripts). Authorized with [auth] webhook_token, without it the API token.
    Expects: {level?, source?, msg, ip?, protocol?} → log event + optionally the globe."""
    expected = conf.AUTH_WEBHOOK_TOKEN or conf.AUTH_API_TOKEN
    if not expected or not _same(token, expected):
        return JSONResponse({"error": "unauthorized"}, 401)
    msg = str(payload.get("msg", "")).strip()[:300]
    if not msg:
        return JSONResponse({"ok": False, "error": "msg required"}, status_code=400)
    ip = str(payload.get("ip", "")).strip()
    ev = {
        "type": "log",
        "level": str(payload.get("level", "info"))[:12],
        "source": ("wh:" + str(payload.get("source", "webhook"))[:24]),
        "ts": datetime.now().isoformat(),
        "msg": msg,
    }
    try:
        _broadcast_queue.put_nowait(ev)
    except asyncio.QueueFull:
        pass
    # Optionally draw it on the globe as an attack when a public IP arrived
    if ip and _is_public_ip(ip):
        lat, lon, country, isp = geoip.lookup(ip)
        atk = {"type": "attack", "ts": ev["ts"], "src_ip": ip,
               "dst_port": int(payload.get("port", 0) or 0),
               "protocol": str(payload.get("protocol", "webhook"))[:12],
               "country": country, "lat": lat, "lon": lon, "isp": isp,
               "source": "webhook"}
        try:
            _broadcast_queue.put_nowait(atk)
        except asyncio.QueueFull:
            pass
    return {"ok": True}


@router.post("/api/demo/attack")
async def demo_attack(request: Request, count: int = 5):
    """Inject N random demo attacks (for visual testing)."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    out = []
    conn = sqlite3.connect(DB_PATH)
    try:
        for _ in range(max(1, min(count, 20))):
            ip = random.choice(DEMO_IPS)
            port = random.choice([22, 80, 443, 3389, 2222, 8080])
            if port in (22, 2222):
                proto = "ssh"
            elif port == 443:
                proto = "https"
            else:
                proto = "http"
            lat, lon, country, isp = geoip.lookup(ip)
            ts = datetime.now().isoformat()
            conn.execute(
                "INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, "
                "country, lat, lon, isp) VALUES (?,?,?,?,?,?,?,?,?)",
                (ts, ip, port, proto, "demo", country, lat, lon, isp),
            )
            ev = {"ts": ts, "src_ip": ip, "dst_port": port, "protocol": proto,
                  "country": country, "lat": lat, "lon": lon, "isp": isp, "source": "demo"}
            out.append(ev)
            try:
                _broadcast_queue.put_nowait({"type": "attack", **ev})
                _broadcast_queue.put_nowait({
                    "type": "log", "level": "attack", "source": "demo",
                    "ts": ts, "msg": f"DEMO {proto.upper()} :{port} from {ip} ({country})"})
            except asyncio.QueueFull:
                pass
        # Inject 2 demo fail2ban bans
        for _ in range(2):
            ip = random.choice(DEMO_IPS)
            lat, lon, country, isp = geoip.lookup(ip)
            ts = datetime.now().isoformat()
            conn.execute(
                "INSERT INTO ban_history (ip, country, lat, lon, isp, timestamp) VALUES (?,?,?,?,?,?)",
                (ip, country, lat, lon, isp, ts),
            )
            ban_ev = {"type": "ban", "src_ip": ip, "dst_port": 22, "protocol": "fail2ban", "source": "demo",
                      "ts": ts, "country": country, "lat": lat, "lon": lon, "isp": isp}
            try:
                _broadcast_queue.put_nowait(ban_ev)
                _broadcast_queue.put_nowait({
                    "type": "log", "level": "attack", "source": "demo",
                    "ts": ts, "msg": f"DEMO FAIL2BAN :22 from {ip} ({country})"})
            except asyncio.QueueFull:
                pass
        conn.commit()
    finally:
        conn.close()
    return {"injected": len(out), "events": out}
