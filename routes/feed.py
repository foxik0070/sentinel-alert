"""Blocklist feed for named recipients (`/feed/*`, token only) and the administration of its tokens (`/api/feed/tokens`).

Only `/feed/` is meant to be published on the internet; the rest of the API stays on the local network.
"""
import re
import sqlite3
import time
from datetime import datetime, timedelta

from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse, Response

import app_core
import blocks
import conf
import feed
import router_watch
from app_core import (
    _audit,
    _auto_block_ignored,
    _client_ip,
    _is_authed,
    _is_public_ip,
    _query,
)
from routes.webhook import DEMO_IPS

router = APIRouter()

# ── The router's own list (/feed/router) ──────────────────────────────────
# Plain text for a RouterOS script: "SAB1 <version> <pages>", lines "<IPv4> <seconds>", "END <lines on this page>".
PAGE = 1000            # about 23 KB
MAX_PAGE = 2500        # about 57 KB, only for a list that needs it: RouterOS cuts a fetch into a variable silently above 63 KB
MAX_PAGES = 5          # the shipped script refuses more
MAX_SECONDS = 7 * 86400     # also for permanent blocks: every fetch renews them
ROUTER_RATE_PER_MIN = 60
_VERSION = re.compile(r"\d{1,12}-\d{1,12}")
_snapshots: dict = {}       # version -> [(ip, until)]; the last two, so the pages of one version fit together


def _page_size(rows: int) -> int:
    return max(PAGE, min(MAX_PAGE, -(-rows // MAX_PAGES)))

_FORMATS = {
    "blocklist.txt": ("txt", "text/plain; charset=utf-8"),
    "fail2ban.txt": ("fail2ban", "text/plain; charset=utf-8"),
    "blocklist.csv": ("csv", "text/csv; charset=utf-8"),
    "blocklist.json": ("json", "application/json"),
}


def _db():
    return sqlite3.connect(app_core.DB_PATH, timeout=10)


def _token_of(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    if auth[:7].lower() == "bearer ":
        return auth[7:].strip()
    return request.query_params.get("token", "").strip()


def _int_param(request: Request, name: str, default: int, lo: int, hi: int):
    raw = request.query_params.get(name)
    if raw is None:
        return default
    try:
        return max(lo, min(int(raw), hi))
    except ValueError:
        return None


def _serve(request: Request, fmt: str, media: str):
    if not conf.FEED_ENABLED:
        return JSONResponse({"error": "not found"}, 404)
    conn = _db()
    try:
        row = feed.check(conn, _token_of(request))
        if not row:
            _audit(_client_ip(request), "feed_auth_fail", "/feed/ " + fmt)
            return JSONResponse({"error": "unauthorized"}, 401, headers={"WWW-Authenticate": "Bearer"})
        ok, wait = feed.rate_ok(row["id"], conf.FEED_RATE_PER_MIN)
        if not ok:
            return JSONResponse({"error": "rate limit"}, 429, headers={"Retry-After": str(wait)})
        min_hits = _int_param(request, "min_hits", conf.FEED_MIN_HITS, 1, 1000)
        service = request.query_params.get("service", "")
        since_raw = request.query_params.get("since", "")
        since = datetime.now() - timedelta(days=max(1, conf.FEED_TTL_DAYS))
        if min_hits is None or len(service) > 32 or not all(c.isalnum() or c in "-_" for c in service):
            return JSONResponse({"error": "bad parameter"}, 400)
        if since_raw:
            try:
                since = max(since, datetime.fromisoformat(since_raw))
            except ValueError:
                return JSONResponse({"error": "since must be an ISO date"}, 400)
        since_s = since.strftime("%Y-%m-%dT%H:%M:%S")

        def compute():
            # demo attacks made by an administrator: both the marker and a demo address, so an attacker
            # who only sends the word "demo" does not stay out of the list
            demo = ",".join("?" * len(DEMO_IPS))
            rows = _query("SELECT ts, src_ip, dst_port, protocol, country, isp, substr(payload, 1, 16) AS payload FROM attacks "
                          f"WHERE ts >= ? AND NOT (payload IS 'demo' AND src_ip IN ({demo})) ORDER BY id DESC LIMIT 500000",
                          (since_s, *DEMO_IPS))
            return feed.build(rows, _is_public_ip, _auto_block_ignored, min_hits=min_hits,
                              min_services=conf.FEED_MIN_SERVICES, service=service)

        entries = feed.cached((since_s[:13], min_hits, service), conf.FEED_CACHE_SECONDS, compute)
        body = {"txt": feed.to_txt, "fail2ban": feed.to_fail2ban, "csv": feed.to_csv}.get(fmt)
        if body:
            text = body(entries)
        else:
            import json
            data = feed.to_json(entries)
            data.pop("generated")                 # keeps the body (and so the ETag) stable between identical requests
            text = json.dumps(data, ensure_ascii=False)
        tag = feed.etag(text)
        feed.touch(conn, row["id"])
        _audit(_client_ip(request), "feed_download", f"{row['name']} id={row['id']} {fmt} entries={len(entries)}")
        if request.headers.get("if-none-match") == tag:
            return Response(status_code=304, headers={"ETag": tag})
        return Response(text, media_type=media, headers={"ETag": tag, "Cache-Control": "private, max-age=0"})
    finally:
        conn.close()


def _make_route(name: str, fmt: str, media: str):
    def handler(request: Request):
        return _serve(request, fmt, media)
    handler.__name__ = "feed_" + fmt
    router.add_api_route("/feed/" + name, handler, methods=["GET"], include_in_schema=False)


for _name, (_fmt, _media) in _FORMATS.items():
    _make_route(_name, _fmt, _media)


def _router_token(request: Request, conn):
    """(token row, None) or (None, error response). The token comes in the header only."""
    if not conf.FEED_ROUTER:
        return None, JSONResponse({"error": "not found"}, 404)
    auth = request.headers.get("authorization", "")
    row = feed.check(conn, auth[7:].strip() if auth[:7].lower() == "bearer " else "", "router")
    if not row:
        _audit(_client_ip(request), "feed_auth_fail", "/feed/router")
        return None, JSONResponse({"error": "unauthorized"}, 401, headers={"WWW-Authenticate": "Bearer"})
    ok, wait = feed.rate_ok(row["id"], ROUTER_RATE_PER_MIN)
    if not ok:
        return None, JSONResponse({"error": "rate limit"}, 429, headers={"Retry-After": str(wait)})
    return row, None


def _current_version() -> str:
    # The router's script writes new timeouts of entries it has only when the second number changes: with the hour, so
    # at least that often, and when a short block was replaced by a longer one.
    return f"{blocks.rev()}-{blocks.meta_get('renew', 0) % 100000 * 1000000 + int(time.time() // 3600)}"


def _snapshot(wanted: str) -> tuple:
    """(version, rows): the wanted version when still held, else the current one."""
    held = _snapshots.get(wanted)
    if held is not None:
        return wanted, held
    version = _current_version()
    held = _snapshots.get(version)
    if held is None:
        rows = []
        for b in blocks.valid():
            ip = b["ip"]
            if ":" not in ip and _is_public_ip(ip) and not _auto_block_ignored(ip):
                rows.append(b)
        limit = MAX_PAGE * MAX_PAGES
        router_watch.list_size = (len(rows), limit)         # too many = reported by the watch, not only in the journal
        if len(rows) > limit:
            rows = sorted(sorted(rows, key=lambda b: -b["added"])[:limit], key=lambda b: b["ip"])
        held = [(b["ip"], b["until"]) for b in rows]
        _snapshots[version] = held
        for old in list(_snapshots)[:-2]:
            _snapshots.pop(old, None)
    return version, held


def _plain(text: str) -> Response:
    return Response(text, media_type="text/plain; charset=utf-8", headers={"Cache-Control": "no-store"})


@router.get("/feed/router/version", include_in_schema=False)
def router_version(request: Request):
    conn = _db()
    try:
        row, error = _router_token(request, conn)
        if error:
            return error
        feed.seen_now(conn, row["id"])
    finally:
        conn.close()
    return _plain(_current_version())


@router.get("/feed/router", include_in_schema=False)
def router_page(request: Request):
    conn = _db()
    try:
        _, error = _router_token(request, conn)
    finally:
        conn.close()
    if error:
        return error
    page = _int_param(request, "page", 1, 1, 1000)
    if page is None:
        return JSONResponse({"error": "bad parameter"}, 400)
    version, rows = _snapshot(request.query_params.get("v", ""))
    now = time.time()
    size = _page_size(len(rows))
    part = [(ip, until) for ip, until in rows[(page - 1) * size:page * size] if not until or until > now]
    lines = [f"SAB1 {version} {max(1, -(-len(rows) // size))}"]
    lines += [f"{ip} {max(1, min(int(until - now), MAX_SECONDS)) if until else MAX_SECONDS}" for ip, until in part]
    lines.append(f"END {len(part)}")
    return _plain("\n".join(lines))          # no newline at the end: the script takes the last row as the END marker


@router.get("/feed/router/ack", include_in_schema=False)
def router_ack(request: Request):
    conn = _db()
    try:
        row, error = _router_token(request, conn)
        if error:
            return error
        v, n = request.query_params.get("v", ""), _int_param(request, "n", -1, -1, 1000000)
        if not _VERSION.fullmatch(v) or n is None or n < 0:
            return JSONResponse({"error": "bad parameter"}, 400)
        feed.seen_now(conn, row["id"])
    finally:
        conn.close()
    blocks.meta_set(f"ack:{row['id']}", {"v": v, "n": n, "ts": datetime.now().isoformat(timespec="seconds")})
    return _plain("ok")


# ── Administration of tokens ──────────────────────────────────────────────

@router.get("/api/feed/tokens")
def list_tokens(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    conn = _db()
    try:
        tokens = feed.list_tokens(conn)
        for t in tokens:
            t["ack"] = blocks.meta_get(f"ack:{t['id']}") if t["scope"] == "router" else None
        return {"enabled": conf.FEED_ENABLED, "router_enabled": conf.FEED_ROUTER, "tokens": tokens}
    finally:
        conn.close()


@router.post("/api/feed/tokens")
def create_token(request: Request, data: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    name = str(data.get("name") or "").strip()
    note = str(data.get("note") or "").strip()
    scope = str(data.get("scope") or "list")
    if scope not in feed.PREFIXES:
        return JSONResponse({"error": "scope is list or router"}, 400)
    if not name or len(name) > feed.MAX_NAME or len(note) > feed.MAX_NOTE:
        return JSONResponse({"error": f"name is required (up to {feed.MAX_NAME} characters), note up to {feed.MAX_NOTE}"}, 400)
    conn = _db()
    try:
        tid, token = feed.new_token(conn, name, note, scope)
    finally:
        conn.close()
    _audit(_client_ip(request), "feed_token_create", f"{name} id={tid} {scope}")
    return {"id": tid, "name": name, "token": token}


@router.delete("/api/feed/tokens/{token_id}")
def delete_token(request: Request, token_id: int):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    conn = _db()
    try:
        done = feed.revoke(conn, token_id)
    finally:
        conn.close()
    if not done:
        return JSONResponse({"error": "not found"}, 404)
    _audit(_client_ip(request), "feed_token_revoke", f"id={token_id}")
    return {"ok": True}
