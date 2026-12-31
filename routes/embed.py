"""The globe inside the phone application of Sentinel: one page, reading only.

Sentinel gives the application a one-time ticket (sso.py, its own audience); /sso/globe exchanges it for a short session in
the cookie sa_globe. That session is not a login: no other route knows it, the browser sends it only to /embed/globe, and
what is read here is what the globe draws. The page is the globe of index.html with the same scripts (static/globe.html).
"""
import asyncio
import os
import re
import time

import conf
import geoip
import sso
import workmode
from fastapi import APIRouter, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

import app_core
from app_core import (STATIC_DIR, _GLOBE_COOKIE, _GLOBE_PATH, _GLOBE_TTL, _audit, _client_ip, _clients, _cross_origin,
                      _globe_event, _globe_user, _is_https, _make_globe_session, _proxy_attack_history, _query)
from routes.attacks import places
from routes.auth import _sso_attempts
from routes.firewall import blocked_addresses
from routes.live import keep_open, recent_attacks
from routes.public import _ASSET_RX

router = APIRouter()

LOOKS, LANGS = ("dark", "light"), ("en", "cs")          # the first one is used for anything else
_PART_RX = re.compile(r"<!-- embed -->(.*?)<!-- /embed -->", re.DOTALL)


def _choice(value, allowed):
    return value if value in allowed else allowed[0]


def _page(name: str, look: str, lang: str, status: int = 200) -> HTMLResponse:
    with open(os.path.join(STATIC_DIR, name), encoding="utf-8") as f:
        page = f.read()
    if "__GLOBE__" in page:                             # the same markup as on the web, so there is one globe to maintain
        with open(os.path.join(STATIC_DIR, "index.html"), encoding="utf-8") as f:
            page = page.replace("__GLOBE__", "\n".join(_PART_RX.findall(f.read())))
    page = page.replace("__LOOK__", _choice(look, LOOKS)).replace("__LANG__", _choice(lang, LANGS))
    page = _ASSET_RX.sub(lambda m: f'{m["attr"]}="{m["path"]}?v={conf.VERSION}"', page)
    return HTMLResponse(page, status_code=status, headers={"Cache-Control": "no-store"})


def _ended(look: str = "", lang: str = "", status: int = 401) -> HTMLResponse:
    """The application takes the status, or the address /embed/globe/ended, as "ask Sentinel for a new ticket"."""
    r = _page("globe-ended.html", look, lang, status)
    r.delete_cookie(_GLOBE_COOKIE, path=_GLOBE_PATH)
    return r


@router.get("/sso/globe")
def globe_sign_in(request: Request, ticket: str = "", look: str = "", lang: str = ""):
    ip, now = _client_ip(request), time.time()
    bad = [t for t in _sso_attempts.get(ip, []) if now - t < 60]
    if len(bad) >= 10:
        _audit(ip, "sso_ratelimited", "")
        return _ended(look, lang, 429)
    d = sso.accept(ticket, conf.SSO_SECRET, aud=sso.GLOBE_AUDIENCE) if conf.SSO_ENABLED else None
    if not d:
        _sso_attempts[ip] = bad + [now]
        _audit(ip, "sso_fail", "globe")
        return _ended(look, lang)
    r = RedirectResponse(f"{_GLOBE_PATH}?look={_choice(look, LOOKS)}&lang={_choice(lang, LANGS)}", status_code=302,
                         headers={"Cache-Control": "no-store"})
    r.set_cookie(_GLOBE_COOKIE, _make_globe_session(str(d["u"])), max_age=_GLOBE_TTL, path=_GLOBE_PATH, httponly=True,
                 samesite="lax", secure=_is_https(request))
    _audit(ip, "login_ok_globe", d["u"])
    return r


@router.get("/embed/globe")
def globe_page(request: Request, look: str = "", lang: str = ""):
    return _page("globe.html", look, lang) if _globe_user(request) else _ended(look, lang)


@router.get("/embed/globe/ended")
def globe_ended(look: str = "", lang: str = ""):
    return _ended(look, lang)


@router.get("/embed/globe/address")
def globe_address():
    """The application catches this address and opens its own detail. Anywhere else the page stays as it is."""
    return Response(status_code=204)


@router.get("/embed/globe/state")
def globe_state(request: Request):
    """Where home is (about 11 km precise) and which of the addresses that attacked in the last 7 days are blocked."""
    if not _globe_user(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    seen = {r["ip"] for r in _query(
        "SELECT DISTINCT src_ip AS ip FROM attacks WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-7 days') "
        "UNION SELECT ip FROM ban_history WHERE REPLACE(timestamp,'T',' ') >= strftime('%Y-%m-%d %H:%M:%S','now','localtime','-7 days')")}
    blocked, _ = blocked_addresses()
    return {"home_lat": round(float(app_core.HOME_LAT), 1), "home_lon": round(float(app_core.HOME_LON), 1),
            "home_country": app_core.HOME_COUNTRY, "work_mode": workmode.is_work(), "geo_dbip": geoip.dbip_used(),
            # a comment may be written by a person; only the machine-made ones say something to the page
            "blocked": {ip: {"since": e["since"], "comment": e["comment"] if e["comment"].startswith("sentinel-aegis") else ""}
                        for ip, e in blocked.items() if ip in seen}}


@router.get("/embed/globe/places")
def globe_embed_places(request: Request, hours: int = 168):
    if not _globe_user(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return places(min(hours, 168))


@router.websocket("/embed/globe/live")
async def globe_live(ws: WebSocket):
    """Attacks and bans only, and of them only what is drawn (runtime.py sends the rest to _clients_auth)."""
    if _globe_user(ws) is None:
        await ws.close(code=4401)
        return
    if _cross_origin(ws):
        await ws.close(code=4403)
        return
    await ws.accept()
    _clients.add(ws)
    try:
        attacks, bans = await asyncio.to_thread(recent_attacks)
        await ws.send_json({"type": "snapshot", "attacks": attacks, "bans": bans,
                            "proxy_attacks": [_globe_event(a) for a in _proxy_attack_history]})
        await keep_open(ws, lambda: _globe_user(ws) is not None)
    except WebSocketDisconnect:
        pass
    except Exception as e:
        print(f"globe: live channel ended: {e!r}", flush=True)
    finally:
        _clients.discard(ws)
