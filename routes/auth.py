"""Login, logout, 2FA and API token routes."""

import conf
import ldapauth
import sso
import logging
import os
import time
import totp
from fastapi import Body, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from fastapi import APIRouter

from app_core import _AUTH_COOKIE, _TOKEN_TTL, _audit, _client_ip, _is_authed, _local_account_allowed, _make_token, _revoke_token, _same, _set_auth_cookie, _set_conf_value, _token_role


router = APIRouter()

_login_attempts: dict = {}  # ip -> [unix timestamps of recent attempts]


@router.post("/api/login")
def login(request: Request, payload: dict = Body(...), response: Response = None):
    ip = _client_ip(request)
    now = time.time()
    attempts = [t for t in _login_attempts.get(ip, []) if now - t < 60]
    if len(attempts) >= 5:
        _audit(ip, "login_ratelimited", payload.get("username", ""))
        return JSONResponse({"ok": False, "error": "Too many attempts — wait a minute"},
                            status_code=429)
    if (_same(payload.get("username"), conf.AUTH_USERNAME)
            and _same(payload.get("password"), conf.AUTH_PASSWORD)
            and _local_account_allowed(request, conf.AUTH_PASSWORD)):
        # 2FA — if a TOTP secret is set, ask for the code
        if conf.AUTH_TOTP_SECRET:
            code = str(payload.get("totp", "")).strip()
            if not code:
                return JSONResponse({"ok": False, "totp_required": True}, status_code=401)
            if not totp.verify(conf.AUTH_TOTP_SECRET, code):
                attempts.append(now)
                _login_attempts[ip] = attempts
                _audit(ip, "login_totp_fail", payload.get("username", ""))
                return JSONResponse({"ok": False, "totp_required": True,
                                     "error": "Invalid 2FA code"}, status_code=401)
        token = _make_token("a")
        _set_auth_cookie(response, request, token)
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok", payload.get("username", ""))
        return {"ok": True, "role": "admin"}
    # Viewer account (read-only) — requires a NON-EMPTY password to be set (otherwise
    # an empty password in the config would let anyone log in)
    if (conf.AUTH_VIEWER_USERNAME and conf.AUTH_VIEWER_PASSWORD
            and _same(payload.get("username"), conf.AUTH_VIEWER_USERNAME)
            and _same(payload.get("password"), conf.AUTH_VIEWER_PASSWORD)
            and _local_account_allowed(request, conf.AUTH_VIEWER_PASSWORD)):
        token = _make_token("v")
        _set_auth_cookie(response, request, token)
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok_viewer", payload.get("username", ""))
        return {"ok": True, "role": "viewer"}
    # Normal login is LDAP. When LDAP is unavailable, only the emergency
    # local account directly from localhost remains (see _local_account_allowed).
    try:
        role_ldap = ldapauth.authenticate(payload.get("username", ""),
                                          payload.get("password", ""))
    except Exception as e:
        logging.getLogger("app").error("LDAP login failed: %s: %s",
                                       type(e).__name__, e)
        role_ldap = None
    if role_ldap:
        token = _make_token(role_ldap)
        _set_auth_cookie(response, request, token)
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok_ldap", payload.get("username", ""))
        return {"ok": True,
                "role": "admin" if role_ldap == ldapauth.ROLE_ADMIN else "viewer"}

    attempts.append(now)
    _login_attempts[ip] = attempts
    _audit(ip, "login_fail", payload.get("username", ""))
    return JSONResponse({"ok": False, "error": "Invalid credentials"}, status_code=401)


_sso_attempts: dict = {}  # ip -> [unix timestamps of recent tickets that were refused]


@router.get("/sso")
def sso_login(request: Request, ticket: str = ""):
    """Single sign-on from Sentinel: a valid one-time ticket starts a session (see sso.py). Anything else is refused
    without telling why; the refusals are counted per address like failed passwords."""
    ip = _client_ip(request)
    now = time.time()
    bad = [t for t in _sso_attempts.get(ip, []) if now - t < 60]
    if len(bad) >= 10:
        _audit(ip, "sso_ratelimited", "")
        return JSONResponse({"ok": False, "error": "Too many attempts — wait a minute"}, status_code=429)
    d = sso.accept(ticket, conf.SSO_SECRET) if conf.SSO_ENABLED else None
    if not d:
        bad.append(now)
        _sso_attempts[ip] = bad
        _audit(ip, "sso_fail", "")
        return JSONResponse({"ok": False, "error": "Single sign-on is not available"}, status_code=401)
    resp = RedirectResponse("/", status_code=302)
    _set_auth_cookie(resp, request, _make_token("a" if d["r"] == "admin" else "v"))
    resp.headers["Cache-Control"] = "no-store"
    _audit(ip, "login_ok_sso", d["u"])
    return resp


# ── 2FA (TOTP) + read-only API token ──────────────────────────────────────────
_pending_totp: dict = {}  # one-time setup secret before confirmation with a code


@router.get("/api/2fa/status")
def totp_status(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"enabled": bool(conf.AUTH_TOTP_SECRET)}


@router.post("/api/2fa/setup")
def totp_setup(request: Request):
    """Generates a new secret (not stored yet) + otpauth URI for QR/manual entry."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    secret = totp.generate_secret()
    _pending_totp[conf.AUTH_USERNAME] = secret
    return {"secret": secret,
            "uri": totp.provisioning_uri(secret, conf.AUTH_USERNAME)}


@router.post("/api/2fa/enable")
def totp_enable(request: Request, payload: dict = Body(...)):
    """Confirms the setup by verifying the first code and stores the secret in the configuration."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    secret = _pending_totp.get(conf.AUTH_USERNAME)
    if not secret:
        return JSONResponse({"ok": False, "error": "Run setup first"}, status_code=400)
    if not totp.verify(secret, str(payload.get("code", ""))):
        return JSONResponse({"ok": False, "error": "Invalid code"}, status_code=400)
    _set_conf_value("auth", "totp_secret", secret)
    conf.AUTH_TOTP_SECRET = secret
    _pending_totp.pop(conf.AUTH_USERNAME, None)
    _audit(_client_ip(request), "2fa_enabled", "")
    return {"ok": True}


@router.post("/api/2fa/disable")
def totp_disable(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    _set_conf_value("auth", "totp_secret", "")
    conf.AUTH_TOTP_SECRET = ""
    _audit(_client_ip(request), "2fa_disabled", "")
    return {"ok": True}


@router.get("/api/token")
def api_token_get(request: Request):
    # Admin only: every LDAP user who is not an admin is a viewer, and the token outlives a session
    # (and the account), so a viewer must not be able to take a copy of it.
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"token": conf.AUTH_API_TOKEN or None}


@router.post("/api/token/generate")
def api_token_generate(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    tok = os.urandom(24).hex()
    _set_conf_value("auth", "api_token", tok)
    conf.AUTH_API_TOKEN = tok
    _audit(_client_ip(request), "api_token_generated", "")
    return {"token": tok}


@router.post("/api/token/revoke")
def api_token_revoke(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    _set_conf_value("auth", "api_token", "")
    conf.AUTH_API_TOKEN = ""
    _audit(_client_ip(request), "api_token_revoked", "")
    return {"ok": True}


@router.post("/api/logout")
def logout(request: Request, response: Response):
    _revoke_token(request.cookies.get(_AUTH_COOKIE))
    response.delete_cookie(_AUTH_COOKIE)
    return {"ok": True}


@router.get("/api/auth/status")
def auth_status(request: Request):
    tok = request.cookies.get(_AUTH_COOKIE)
    role = _token_role(tok)
    ok = role is not None
    expires_in = None
    if ok:
        try:
            expires_in = _TOKEN_TTL - (int(time.time()) - int(tok.split(".")[0]))
        except Exception:
            pass
    return {"authenticated": ok, "expires_in": expires_in,
            "role": ("viewer" if role == "v" else "admin") if ok else None}
