"""Blocklist feed for named recipients (`/feed/*`, token only) and the administration of its tokens (`/api/feed/tokens`).

Only `/feed/` is meant to be published on the internet; the rest of the API stays on the local network.
"""
import sqlite3
from datetime import datetime, timedelta

from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse, Response

import app_core
import conf
import feed
from app_core import (
    _audit,
    _auto_block_ignored,
    _client_ip,
    _is_authed,
    _is_public_ip,
    _query,
)

router = APIRouter()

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
            rows = _query("SELECT ts, src_ip, dst_port, protocol, country, isp FROM attacks "
                          "WHERE ts >= ? ORDER BY id DESC LIMIT 500000", (since_s,))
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


# ── Administration of tokens ──────────────────────────────────────────────

@router.get("/api/feed/tokens")
def list_tokens(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    conn = _db()
    try:
        return {"enabled": conf.FEED_ENABLED, "tokens": feed.list_tokens(conn)}
    finally:
        conn.close()


@router.post("/api/feed/tokens")
def create_token(request: Request, data: dict = Body(...)):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    name = str(data.get("name") or "").strip()
    note = str(data.get("note") or "").strip()
    if not name or len(name) > feed.MAX_NAME or len(note) > feed.MAX_NOTE:
        return JSONResponse({"error": f"name is required (up to {feed.MAX_NAME} characters), note up to {feed.MAX_NOTE}"}, 400)
    conn = _db()
    try:
        tid, token = feed.new_token(conn, name, note)
    finally:
        conn.close()
    _audit(_client_ip(request), "feed_token_create", f"{name} id={tid}")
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
