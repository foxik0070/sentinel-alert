"""MikroTik, fail2ban and geoblock routes."""

import asyncio
import sqlite3
import time
from datetime import datetime, timezone

import blocks
import collector
import conf
import mikrotik
from fastapi import Body, Request
from fastapi.responses import JSONResponse
from fastapi import APIRouter

import app_core
from app_core import _auto_blocked, _auto_hits, _audit, _auto_block_ignored, _client_ip, _has_service_token, _is_authed, _is_public_ip, _notify_block, _query


router = APIRouter()

# ── MikroTik ─────────────────────────────────────────────────────────────────

@router.get("/api/mikrotik/data")
def mikrotik_data(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return mikrotik.current()


def _block_details(ips: dict) -> None:
    """Adds `until` (ISO, UTC; "" = permanent) and `attacks` (count, first, last, services, country) to the blocks."""
    now = time.time()
    try:
        records = {b["ip"]: b for b in blocks.valid(now)}
    except sqlite3.Error:
        records = {}
    for ip, e in ips.items():
        rec, left = records.get(ip), blocks.duration(e["timeout"])
        until = rec["until"] if rec else now + left if left else 0
        if not until and rec and e["comment"] == "sentinel-honeypot":
            until = rec["added"] + conf.MIKROTIK_HONEYPOT_BLOCK_DAYS * 86400     # removed by expire_permanent()
        e["until"] = datetime.fromtimestamp(until, timezone.utc).isoformat(timespec="seconds") if until else ""
    rows = _query("SELECT src_ip, protocol, dst_port, COUNT(*) AS n, MIN(ts) AS first, MAX(ts) AS last, "
                  "MAX(country) AS country FROM attacks GROUP BY src_ip, protocol, dst_port")
    for r in rows:
        e = ips.get(r["src_ip"])
        if e is None:
            continue
        a = e.setdefault("attacks", {"count": 0, "first": r["first"], "last": r["last"], "services": [],
                                     "country": r["country"] or ""})
        a["count"] += r["n"]
        a["first"], a["last"] = min(a["first"], r["first"]), max(a["last"], r["last"])
        a["services"].append([r["protocol"] or "?", r["dst_port"], r["n"]])
    for e in ips.values():
        if "attacks" in e:
            e["attacks"]["services"] = sorted(e["attacks"]["services"], key=lambda s: -s[2])[:5]


def blocked_addresses() -> tuple:
    """({address: since, comment, timeout} of the blocked_ips list, is the router's list known)"""
    out = {}
    data = mikrotik.current()
    for e in list(data.get("lists") or []):
        if e.get("list") != "blocked_ips" or not e.get("address"):
            continue
        out[e["address"]] = {"since": e.get("creation_time", ""),
                             "comment": e.get("comment", ""),
                             "timeout": e.get("timeout", "")}
    return out, bool(data.get("connected"))


@router.get("/api/mikrotik/blocked")
def mikrotik_blocked(request: Request, detail: int = 0):
    """Addresses on the blocked_ips list with the time they were added.

    From this the UI shows for an attacker that it is already blocked — and above all whether
    it keeps attacking AFTER the block. That means the block on the router is not effective.
    `detail=1` adds the end of each block and the recorded attacks behind it.
    """
    if not (_has_service_token(request) or _is_authed(request)):
        return JSONResponse({"error": "unauthorized"}, 401)
    out, connected = blocked_addresses()
    if detail:
        _block_details(out)
    return {"ips": out, "count": len(out), "connected": connected}


@router.post("/api/mikrotik/block-batch")
async def mikrotik_block_batch(request: Request, payload: dict = Body(...)):
    """Bulk block of several IPs with a single SSH call."""
    # Writing to the firewall: admin only (previously any login was enough).
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not conf.router_blocking():
        return JSONResponse({"ok": False, "error": "MikroTik is not configured"}, status_code=400)
    ips = [str(i).strip() for i in payload.get("ips", []) if _is_public_ip(str(i).strip())][:200]
    skipped = [i for i in ips if _auto_block_ignored(i)]
    ips = [i for i in ips if i not in skipped]
    if not ips:
        return JSONResponse({"ok": False, "error": "no valid ips"}, status_code=400)
    timeout = str(payload.get("timeout", "1w"))
    n, err = await asyncio.to_thread(mikrotik.block_ips_batch, ips, "sentinel-bulk", timeout)
    if n:
        _audit(_client_ip(request), "mikrotik_block_batch", f"{n} IP")
    return {"ok": bool(n) and not err, "blocked": n, "error": err, "whitelisted": skipped}


@router.post("/api/mikrotik/block")
async def mikrotik_block(request: Request, payload: dict = Body(...)):
    service = _has_service_token(request)
    if not (service or _is_authed(request, allow_token=False, require_admin=True)):
        return JSONResponse({"error": "unauthorized"}, 401)
    ip      = (payload.get("ip") or "").strip()
    if service and not _is_public_ip(ip):
        return JSONResponse({"ok": False, "error": "only public addresses"}, status_code=400)
    comment = (payload.get("comment") or "sentinel").strip()
    raw     = payload.get("timeout")
    timeout = "1w" if raw is None else str(raw).strip()          # "" = permanent
    if not ip:
        return JSONResponse({"ok": False, "error": "ip required"}, status_code=400)
    _audit("service:sentinel" if service else _client_ip(request), "mikrotik_block", f"{ip} {timeout}")
    ok, err = await asyncio.to_thread(mikrotik.block_ip, ip, comment, timeout)
    if ok:
        asyncio.run_coroutine_threadsafe(
            _notify_block(ip, comment, timeout), app_core._loop
        )
    return {"ok": ok, "error": err if not ok else ""}


def _unblocked_since() -> dict:
    """{ip: unix time} of the last unblock of each address in the audit log."""
    out = {}
    try:
        rows = _query("SELECT detail, MAX(ts) AS ts FROM audit_log WHERE action = 'mikrotik_unblock' GROUP BY detail")
    except sqlite3.OperationalError:        # no audit_log table yet
        return out
    for r in rows:
        out[str(r["detail"]).strip()] = datetime.fromisoformat(r["ts"]).timestamp()
    return out


@router.post("/api/mikrotik/restore")
def mikrotik_restore(request: Request, payload: dict = Body(...)):
    """Sentinel sends blocks it holds that are missing here: {"items": [{"ip", "since", "until", "comment"}]} (unix time,
    until 0 = permanent). Added without a notification. An address unblocked here after `since` is returned in `unblocked`
    and stays out. With the SSH push the router's own list decides (an entry may have been removed there), nothing is added."""
    if not _has_service_token(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if conf.MIKROTIK_PUSH or not conf.FEED_ROUTER:
        return {"ok": True, "added": 0, "unblocked": [], "supported": False}
    items = payload.get("items")
    if not isinstance(items, list) or len(items) > 500:
        return JSONResponse({"ok": False, "error": "items: a list of at most 500"}, status_code=400)
    now, released = time.time(), _unblocked_since()
    rows, unblocked = [], []
    for i in items:
        try:
            ip, since, until = str(i["ip"]).strip(), float(i["since"]), float(i["until"])
        except (KeyError, TypeError, ValueError):
            continue
        if released.get(ip, 0) > since:
            unblocked.append(ip)
        elif mikrotik._fetchable(ip) and not mikrotik.is_whitelisted(ip) and (until == 0 or until > now):
            rows.append((ip, mikrotik._clean_comment(str(i.get("comment") or "sentinel")), until))
    try:
        added = blocks.restore(rows) if rows else 0
    except sqlite3.Error as e:
        return JSONResponse({"ok": False, "error": f"the blocks could not be recorded: {e}"}, status_code=500)
    if added:
        _audit("service:sentinel", "mikrotik_restore", f"{added} IP")
    return {"ok": True, "added": added, "unblocked": unblocked, "supported": True}


@router.post("/api/mikrotik/unblock")
async def mikrotik_unblock(request: Request, payload: dict = Body(...)):
    service = _has_service_token(request)
    if not (service or _is_authed(request, allow_token=False, require_admin=True)):
        return JSONResponse({"error": "unauthorized"}, 401)
    ip = (payload.get("ip") or "").strip()
    if not ip:
        return JSONResponse({"ok": False, "error": "ip required"}, status_code=400)
    who = "service:sentinel" if service else _client_ip(request)
    if payload.get("never") and not service:             # written first: nothing may block it again in between
        try:
            if not mikrotik.set_exception(ip):
                return JSONResponse({"ok": False, "error": "not an address"}, status_code=400)
        except OSError as e:
            return JSONResponse({"ok": False, "error": f"the exception could not be saved: {e.strerror}"}, status_code=500)
        _audit(who, "never_block_add", ip)
    _audit(who, "mikrotik_unblock", ip)
    # Unblocked by hand: it stays so until Alert restarts, and its attack count starts again.
    key = mikrotik._canon_ip(ip) or ip              # events carry the canonical form
    _auto_blocked.add(key, ttl=float("inf"))
    _auto_hits.pop(key, None)
    ok, err = await asyncio.to_thread(mikrotik.unblock_ip, ip)
    return {"ok": ok, "error": err if not ok else ""}


@router.get("/api/mikrotik/exceptions")
def mikrotik_exceptions(request: Request):
    """Addresses and networks never blocked: added here, and those of the configuration (changed there only)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"added": mikrotik.exceptions(), "config": conf.MIKROTIK_AUTO_BLOCK_IGNORE}


@router.delete("/api/mikrotik/exceptions/{ip}")
def mikrotik_exception_remove(ip: str, request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        ip = mikrotik.set_exception(ip, on=False)
    except OSError as e:
        return JSONResponse({"ok": False, "error": f"the exception could not be saved: {e.strerror}"}, status_code=500)
    if not ip:
        return JSONResponse({"ok": False, "error": "not an address"}, status_code=400)
    key = mikrotik._canon_ip(ip)
    _auto_blocked.discard(key)
    _audit(_client_ip(request), "never_block_remove", ip)
    return {"ok": True}


@router.post("/api/mikrotik/rule/toggle")
async def mikrotik_rule_toggle(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    rule_type = (payload.get("type") or "").strip()
    index     = payload.get("index")
    enable    = bool(payload.get("enable", True))
    if rule_type not in ("filter", "nat") or index is None:
        return JSONResponse({"ok": False, "error": "type and index required"}, status_code=400)
    seen = payload.get("rule") if isinstance(payload.get("rule"), dict) else None
    ok, err = await asyncio.to_thread(mikrotik.toggle_rule, rule_type, int(index), enable, seen)
    name = next((r.get("comment") for r in mikrotik.data_store.get(f"{rule_type}_rules") or [] if r["index"] == int(index)), "")
    _audit(_client_ip(request), "mikrotik_rule_toggle",
           f"{rule_type} {index} {(seen or {}).get('comment') or name or ''} {'enable' if enable else 'disable'}"
           + ("" if ok else f" failed: {err}")[:200])
    return {"ok": ok, "error": err if not ok else ""}


@router.get("/api/fail2ban/jails")
async def fail2ban_jails(request: Request):
    """Fail2ban jails across monitored hosts (SSH). Requires auth."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    hosts = collector.discover_hosts()
    results = await asyncio.gather(
        *(asyncio.to_thread(collector.fail2ban_jails, h) for h in hosts))
    total = sum(j["banned_count"] for r in results if r.get("ok") for j in r["jails"])
    return {"hosts": list(results), "total_banned": total}


@router.post("/api/fail2ban/unban")
async def fail2ban_unban(request: Request, payload: dict = Body(...)):
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    host = str(payload.get("host", "")).strip()
    jail = str(payload.get("jail", "")).strip()
    ip = str(payload.get("ip", "")).strip()
    if not (host and jail and ip):
        return JSONResponse({"ok": False, "error": "host, jail, ip required"}, status_code=400)
    if host not in await asyncio.to_thread(collector.discover_hosts):
        return JSONResponse({"ok": False, "error": "unknown host"}, status_code=400)
    ok, out = await asyncio.to_thread(collector.fail2ban_unban, host, jail, ip)
    if ok:
        _audit(_client_ip(request), "fail2ban_unban", f"{host}/{jail}/{ip}")
    return {"ok": ok, "error": "" if ok else out}


GEO_LIMIT = 200         # addresses one geoblock sends to the router unless asked for more


@router.get("/api/geoblock/preview")
def geoblock_preview(request: Request, countries: str = "", days: int = 7):
    """How many attacking IPs/attacks a block of the selected countries would cover (from the DB)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    codes = [c.strip() for c in countries.split(",") if c.strip()]
    if not codes:
        # offer the top countries as candidates
        top = _query(
            "SELECT country, COUNT(*) AS n, COUNT(DISTINCT src_ip) AS ips FROM attacks "
            "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND country NOT IN ('','LAN','Unknown','?') "
            "GROUP BY country ORDER BY n DESC LIMIT 15", (f"-{days} day",))
        return {"countries": [], "top": top}
    ph = ",".join("?" * len(codes))
    rows = _query(
        f"SELECT COUNT(DISTINCT src_ip) AS ips, COUNT(*) AS attacks FROM attacks "
        f"WHERE country IN ({ph}) AND ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND src_ip != ''",
        (*codes, f"-{days} day"))
    r = rows[0] if rows else {"ips": 0, "attacks": 0}
    return {"countries": codes, "ips": r["ips"], "attacks": r["attacks"], "limit": GEO_LIMIT}


@router.post("/api/geoblock/apply")
async def geoblock_apply(request: Request, payload: dict = Body(...)):
    """Blocks attacking IPs from the selected countries on MikroTik (HOME only)."""
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    if not conf.router_blocking():
        return JSONResponse({"ok": False, "error": "MikroTik is not configured"}, status_code=400)
    codes = [str(c).strip() for c in payload.get("countries", []) if str(c).strip()]
    if not codes:
        return JSONResponse({"ok": False, "error": "countries required"}, status_code=400)
    days = int(payload.get("days", 7))
    limit = max(1, min(int(payload.get("limit", GEO_LIMIT)), 500))
    ph = ",".join("?" * len(codes))
    rows = _query(                  # the most active first: over the limit the rest is left out
        f"SELECT src_ip FROM attacks WHERE country IN ({ph}) "
        f"AND ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime', ?) AND src_ip != '' "
        f"GROUP BY src_ip ORDER BY COUNT(*) DESC, MAX(ts) DESC",
        (*codes, f"-{days} day"))
    found = [r["src_ip"] for r in rows if _is_public_ip(r["src_ip"])]
    ips = found[:limit]
    n, err = await asyncio.to_thread(
        mikrotik.block_ips_batch, ips, f"geo:{'+'.join(codes)}", "4w")
    if n:
        _audit(_client_ip(request), "geoblock_apply", f"{'+'.join(codes)} → {n} IP")
    return {"ok": bool(n) and not err, "blocked": n, "error": err, "total": len(found)}
