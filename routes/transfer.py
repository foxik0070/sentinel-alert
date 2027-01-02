"""Export and import of the settings made in the interface, one JSON file without secrets."""

import json
import secrets
from datetime import datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import alerts
import conf
import playbooks
import service_checks
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse, Response

from app_core import _audit, _client_ip, _is_authed
from routes.devices import _load_net_settings, _save_net_settings
from routes.services import _definition

router = APIRouter()

FORMAT = "sentinel-alert-settings"
_SECRET_PARAMS = ("token", "key", "apikey", "api_key", "password", "passwd", "secret", "auth", "sig", "signature")
_SERVICE_KEYS = ("id", "name", "type", "target", "host", "port", "method", "expected_status", "expected_text",
                 "dns_query", "dns_server", "heartbeat_interval", "ssl_verify", "notify", "enabled", "interval_min",
                 "alert_after", "depends_on", "maintenance")


def _without_secrets(url: str) -> str:
    """The address without user:password and without parameters that carry a key."""
    try:
        u = urlsplit(url)
    except ValueError:
        return ""
    query = [(k, v) for k, v in parse_qsl(u.query, keep_blank_values=True) if k.lower() not in _SECRET_PARAMS]
    return urlunsplit((u.scheme, u.netloc.rsplit("@", 1)[-1], u.path, urlencode(query), ""))


@router.get("/api/settings/export")
def settings_export(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    services = []
    for s in service_checks._load_services():
        item = {k: s[k] for k in _SERVICE_KEYS if k in s}          # the heartbeat token stays here
        if str(item.get("target", "")).startswith(("http://", "https://")):
            item["target"] = _without_secrets(item["target"])
        services.append(item)
    data = {"format": FORMAT, "version": conf.VERSION, "created": datetime.now().isoformat(timespec="seconds"),
            "playbooks": playbooks.load_rules(), "watchlist": alerts.load_watchlist(), "services": services,
            "network": _load_net_settings()}
    _audit(_client_ip(request), "settings_export", "")
    return Response(json.dumps(data, indent=2, ensure_ascii=False), media_type="application/json",
                    headers={"Content-Disposition": 'attachment; filename="sentinel-alert-settings.json"'})


@router.post("/api/settings/import")
def settings_import(request: Request, data: dict = Body(...)):
    """Everything is checked first, then written. Playbooks, services and the network settings are replaced,
    watched addresses are added. A heartbeat service that is new gets a new token."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        if data.get("format") != FORMAT:
            raise ValueError("not a settings file of Sentinel Alert")
        rules, watched = data.get("playbooks", []), data.get("watchlist", [])
        services, network = data.get("services", []), data.get("network", {})
        if not all(isinstance(x, list) for x in (rules, watched, services)) or not isinstance(network, dict):
            raise ValueError("unexpected content")
        playbooks.check_rules(rules)
        bad = next((w for w in watched if not alerts.valid_entry(str(w))), None)
        if bad is not None:
            raise ValueError(f"watchlist: {str(bad)[:60]}")
        if not (isinstance(network.get("devices", {}), dict)
                and all(isinstance(d, dict) for d in network.get("devices", {}).values())
                and all(isinstance(s, dict) and "id" in s for s in network.get("virtual_switches", []))):
            raise ValueError("unexpected network settings")
        have = {s["id"]: s for s in service_checks._load_services()}
        new = []
        for s in services:
            if not isinstance(s, dict) or not str(s.get("id", "")).replace("-", "").isalnum():
                raise ValueError("services: a service without an id")
            item = {"id": str(s["id"])[:64], **_definition(dict(s)), "enabled": bool(s.get("enabled", True))}
            if item["type"] == "heartbeat":
                item["token"] = have.get(item["id"], {}).get("token") or secrets.token_urlsafe(24)
            new.append(item)
    except (ValueError, TypeError, AttributeError) as e:
        return JSONResponse({"ok": False, "error": str(e)[:200]}, status_code=400)
    playbooks.save_rules(rules)
    alerts.save_watchlist(alerts.load_watchlist() + [str(w) for w in watched])
    service_checks._save_services(new)
    _save_net_settings(network)
    counts = {"playbooks": len(rules), "watchlist": len(watched), "services": len(new)}
    _audit(_client_ip(request), "settings_import", str(counts))
    return {"ok": True, **counts}
