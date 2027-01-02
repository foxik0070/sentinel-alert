"""The traps in detail for the web interface (trapstats.py). Values typed by attackers only for administrators."""
import ipaddress

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

import trapstats
from app_core import _is_authed
from routes import phone

router = APIRouter()


def _raw(request) -> bool:
    return _is_authed(request, allow_token=False, require_admin=True)


def _refused():
    return JSONResponse({"error": "unauthorized"}, 401)


def _days(days):
    return days if days in phone.PERIODS else 7


def _page(page):
    return max(1, min(page, 9999))


@router.get("/api/traps/overview")
def overview(request: Request, days: int = 7, trap: str = ""):
    if not _is_authed(request):
        return _refused()
    return trapstats.overview(_days(days), trap[:20], _raw(request))


@router.get("/api/traps/sources")
def sources(request: Request, days: int = 7, trap: str = "", page: int = 1, all: int = 0):
    if not _is_authed(request):
        return _refused()
    return trapstats.sources(_days(days), trap[:20], _page(page), bool(all), _raw(request))


@router.get("/api/traps/source")
def source(request: Request, ip: str, days: int = 7, page: int = 1):
    if not _is_authed(request):
        return _refused()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return JSONResponse({"error": "bad parameters"}, 400)
    return trapstats.source(ip, _days(days), _page(page), _raw(request))
