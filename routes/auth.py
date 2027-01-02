"""Login, logout, 2FA and API token routes."""

import alerts
import conf
import html
import ldapauth
import sso
import logging
import os
import re
import sqlite3
import texts
import threading
import time
import totp
from collections import deque
from urllib.parse import quote
from fastapi import Body, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi import APIRouter

from app_core import _AUTH_COOKIE, _audit, _client_ip, _direct_from_localhost, _is_authed, _local_account_allowed, _make_norole, _make_token, _norole_user, _request_role, _revoke_sso_user, _revoke_token, _same, _set_auth_cookie, _set_conf_value, _token_role, _token_ttl, password_ok
from app_core import BASE_DIR, _NOROLE_COOKIE, _NOROLE_TTL, _is_https
from app_core import _end_session, _query, _remember_session, _sessions


router = APIRouter()

# Failed logins of the last minute, per address, per account name and in total.
MAX_PER_IP = 5
MAX_PER_USER = 20
MAX_ALL = 60
_login_attempts: dict = {}  # ip -> [unix timestamps of recent attempts]
_user_attempts: dict = {}   # account name -> the same
_all_attempts: list = []
_attempts_lock = threading.Lock()


def _reserve(ip: str, user: str, local: bool):
    """Count the attempt before the password is checked (parallel requests would all pass otherwise); None = over a
    limit. A connection directly from this machine is held only by its address limit, so that guessing from
    elsewhere cannot lock out the emergency account."""
    now = time.time()
    with _attempts_lock:
        for book in (_login_attempts, _user_attempts):
            if len(book) > 1000:
                for k in [k for k, v in book.items() if not v or now - v[-1] >= 60]:
                    del book[k]
        limits = [(_login_attempts.setdefault(ip, []), MAX_PER_IP)]
        if not local:
            limits += [(_user_attempts.setdefault(user, []), MAX_PER_USER), (_all_attempts, MAX_ALL)]
        for times, limit in limits:
            times[:] = [t for t in times if now - t < 60]
            if len(times) >= limit:
                return None
        for times, _ in limits:
            times.append(now)
        return now, [times for times, _ in limits]


def _release(slot):
    """The attempt was not a failure."""
    with _attempts_lock:
        now, lists = slot
        for times in lists:
            if now in times:
                times.remove(now)


@router.post("/api/login")
def login(request: Request, payload: dict = Body(...), response: Response = None):
    ip = _client_ip(request)
    slot = _reserve(ip, str(payload.get("username", "")).strip().lower()[:128], _direct_from_localhost(request))
    if slot is None:
        _login_failed(ip, "login_ratelimited", payload.get("username", ""))
        return JSONResponse({"ok": False, "error": "Too many attempts — wait a minute"},
                            status_code=429)
    if (_same(payload.get("username"), conf.AUTH_USERNAME)
            and _local_account_allowed(request, conf.AUTH_PASSWORD)
            and password_ok(payload.get("password"), conf.AUTH_PASSWORD)):
        # 2FA — if a TOTP secret is set, ask for the code
        if conf.AUTH_TOTP_SECRET:
            code = str(payload.get("totp", "")).strip()
            if not code:
                _release(slot)
                return JSONResponse({"ok": False, "totp_required": True}, status_code=401)
            if not totp.verify_once(conf.AUTH_TOTP_SECRET, code):
                _login_failed(ip, "login_totp_fail", payload.get("username", ""))
                return JSONResponse({"ok": False, "totp_required": True,
                                     "error": "Invalid 2FA code"}, status_code=401)
        token = _make_token("a")
        _start_session(response, request, token, conf.AUTH_USERNAME)
        _release(slot)
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok", payload.get("username", ""))
        return {"ok": True, "role": "admin"}
    # Viewer account (read-only) — requires a NON-EMPTY password to be set (otherwise
    # an empty password in the config would let anyone log in)
    if (conf.AUTH_VIEWER_USERNAME and conf.AUTH_VIEWER_PASSWORD
            and _same(payload.get("username"), conf.AUTH_VIEWER_USERNAME)
            and _local_account_allowed(request, conf.AUTH_VIEWER_PASSWORD)
            and password_ok(payload.get("password"), conf.AUTH_VIEWER_PASSWORD)):
        token = _make_token("v")
        _start_session(response, request, token, conf.AUTH_VIEWER_USERNAME)
        _release(slot)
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
    if role_ldap == ldapauth.ROLE_NONE:      # the password is right: refused, but not a failed attempt
        _release(slot)
        _login_attempts.pop(ip, None)
        _audit(ip, "login_no_role", payload.get("username", ""))
        refused = JSONResponse({"ok": False, "no_role": True,
                                "error": "No role is assigned to this account, ask a superadmin"}, status_code=403)
        _revoke_token(request.cookies.get(_AUTH_COOKIE))
        refused.delete_cookie(_AUTH_COOKIE)
        refused.set_cookie(_NOROLE_COOKIE, _make_norole(str(payload.get("username", ""))), max_age=_NOROLE_TTL,
                           httponly=True, samesite="lax", secure=_is_https(request))
        return refused
    if role_ldap == ldapauth.ROLE_ADMIN and _ldap_needs_totp():
        code = str(payload.get("totp", "")).strip()
        if not code:
            _release(slot)
            return JSONResponse({"ok": False, "totp_required": True}, status_code=401)
        if not totp.verify_once(conf.AUTH_TOTP_SECRET, code):
            _login_failed(ip, "login_totp_fail", payload.get("username", ""))
            return JSONResponse({"ok": False, "totp_required": True, "error": "Invalid 2FA code"}, status_code=401)
    if role_ldap:
        token = _make_token(role_ldap, ldap_user=str(payload.get("username", "")))
        _start_session(response, request, token, str(payload.get("username", "")))
        _release(slot)
        _login_attempts.pop(ip, None)
        _audit(ip, "login_ok_ldap", payload.get("username", ""))
        return {"ok": True,
                "role": "admin" if role_ldap == ldapauth.ROLE_ADMIN else "viewer"}

    _login_failed(ip, "login_fail", payload.get("username", ""))
    return JSONResponse({"ok": False, "error": "Invalid credentials"}, status_code=401)


_SIGNED_IN = "('login_ok', 'login_ok_viewer', 'login_ok_ldap', 'login_ok_sso')"
FAILED_SERIES = 10          # failures within 10 minutes that are worth a message


def _warn_new_address(ip: str, user: str) -> None:
    """An administrator signs in from an address nobody signed in from before (on a new instance: not the first one)."""
    try:
        if (_query(f"SELECT 1 FROM audit_log WHERE action IN {_SIGNED_IN} LIMIT 1")
                and not _query(f"SELECT 1 FROM audit_log WHERE action IN {_SIGNED_IN} AND ip = ? LIMIT 1", (ip,))):
            alerts.notify(texts.t("login_new_title"), texts.t("login_new_body", user=user[:64], ip=ip), group=ip,
                          critical=True)
    except sqlite3.Error:
        pass


_failures: deque = deque(maxlen=FAILED_SERIES)      # times of the last refused sign-ins


def _login_failed(ip: str, action: str, detail: str) -> None:
    """Audits a refused sign-in; a series of them is pushed, at most once per half an hour."""
    _audit(ip, action, detail)          # repeats are merged there into one row: counted here
    _failures.append(time.monotonic())
    if len(_failures) == FAILED_SERIES and _failures[-1] - _failures[0] <= 600:
        alerts.notify(texts.t("login_series_title"), texts.t("login_series_body", n=FAILED_SERIES, ip=ip),
                      group="sign-in", critical=True)


def _ldap_needs_totp() -> bool:
    return bool(conf.AUTH_TOTP_SECRET) and conf.AUTH_TOTP_LDAP


def _start_session(response: Response, request: Request, token: str, user: str) -> None:
    _set_auth_cookie(response, request, token)
    ip = _client_ip(request)
    if _token_role(token) == "a":
        _warn_new_address(ip, user)                 # before this sign-in is written to the audit log
    _remember_session(token, user, ip)
    if _NOROLE_COOKIE in request.cookies:
        response.delete_cookie(_NOROLE_COOKIE)


def _role_request_link(contact: str, username: str) -> str:
    """The link on the notice page: mailto: for an address, the URL itself for http(s), nothing for anything else."""
    if re.fullmatch(r"""[^@\s:/?#<>"']+@[^@\s:/?#<>"']+""", contact):
        return f"mailto:{contact}?subject={quote('Sentinel-Alert: role for ' + username)}"
    if re.match(r"""https?://[^\s<>"']+$""", contact):
        return contact
    return ""


@router.get("/no-role")
def no_role(request: Request):
    """The only page an LDAP account without a role gets: whom to ask."""
    user = _norole_user(request.cookies.get(_NOROLE_COOKIE))
    if not user or not ldapauth.is_enabled():
        return _forget_norole()
    role = ldapauth._role_from_config(user)
    if role == ldapauth.ROLE_ADMIN and _ldap_needs_totp():      # signs in again, this time with the code
        return _forget_norole()
    if role:                                    # it has been assigned meanwhile
        resp = RedirectResponse("/", status_code=302)
        _start_session(resp, request, _make_token(role, ldap_user=user), user)
        _audit(_client_ip(request), "login_ok_ldap", user)
        return resp
    with open(os.path.join(BASE_DIR, "static", "no-role.html"), encoding="utf-8") as f:
        page = f.read()
    link = _role_request_link(conf.LDAP_ROLE_REQUEST_CONTACT, user)
    ask = {lang: f'<a class="ask" href="{html.escape(link)}" rel="noopener noreferrer">{text}</a>' if link else ""
           for lang, text in (("cs", "Požádat o přidělení role"), ("en", "Request a role"))}
    values = {"__ASK_CS__": ask["cs"], "__ASK_EN__": ask["en"], "__USER__": html.escape(user),
              "__VERSION__": conf.VERSION}
    page = re.sub("|".join(values), lambda m: values[m.group()], page)     # one pass: a name is never expanded
    return HTMLResponse(page, headers={"Cache-Control": "no-store"})


def _forget_norole():
    resp = RedirectResponse("/", status_code=302)
    resp.delete_cookie(_NOROLE_COOKIE)
    return resp


_sso_attempts: dict = {}  # ip -> [unix timestamps of recent tickets that were refused]
_revoke_attempts: dict = {}  # the same for /api/sso/revoke: refused sign-ins must not hold back a revocation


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
        _login_failed(ip, "sso_fail", "")
        return JSONResponse({"ok": False, "error": "Single sign-on is not available"}, status_code=401)
    resp = RedirectResponse("/", status_code=302)
    _start_session(resp, request, _make_token("a" if d["r"] == "admin" else "v", sso_user=str(d["u"])), str(d["u"]))
    resp.headers["Cache-Control"] = "no-store"
    _audit(ip, "login_ok_sso", d["u"])
    return resp


@router.post("/api/sso/revoke")
def sso_revoke(request: Request, payload: dict = Body(...)):
    """Sentinel ends the sessions of an account it deleted, disabled or whose role it changed. Authorized by a signed
    one-time ticket like the sign-in, with its own audience: neither ticket can stand in for the other."""
    ip = _client_ip(request)
    d = sso.accept(payload.get("ticket"), conf.SSO_SECRET, aud=sso.REVOKE_AUDIENCE) if conf.SSO_ENABLED else None
    if not d:
        # checked after the ticket: a valid revocation always goes through, whoever else asks from the same address
        now = time.time()
        bad = [t for t in _revoke_attempts.get(ip, []) if now - t < 60]
        if len(bad) >= 10:
            return JSONResponse({"ok": False, "error": "Too many attempts — wait a minute"}, status_code=429)
        _revoke_attempts[ip] = bad + [now]
        _audit(ip, "sso_fail", "revoke")
        return JSONResponse({"ok": False, "error": "Single sign-on is not available"}, status_code=401)
    _revoke_sso_user(str(d["u"]), issued=int(d["iat"]), ago=d.get("ago", 0))
    _audit(ip, "sso_revoked", d["u"])
    return {"ok": True}


# ── 2FA (TOTP) + read-only API token ──────────────────────────────────────────
_pending_totp: dict = {}  # user -> (secret, when): setup before confirmation with a code
PENDING_TOTP_TTL = 600


@router.get("/api/2fa/status")
def totp_status(request: Request):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    # `ldap`: whether administrators signing in with an LDAP password need the code too (None = no LDAP here)
    return {"enabled": bool(conf.AUTH_TOTP_SECRET),
            "ldap": conf.AUTH_TOTP_LDAP if ldapauth.is_enabled() else None}


@router.post("/api/2fa/setup")
def totp_setup(request: Request):
    """Generates a new secret (not stored yet) + otpauth URI for QR/manual entry."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    if conf.AUTH_TOTP_SECRET:
        return JSONResponse({"error": "2FA is enabled - disable it first"}, status_code=409)
    secret = totp.generate_secret()
    _pending_totp[conf.AUTH_USERNAME] = (secret, time.monotonic())
    return {"secret": secret,
            "uri": totp.provisioning_uri(secret, conf.AUTH_USERNAME)}


@router.post("/api/2fa/enable")
def totp_enable(request: Request, payload: dict = Body(...)):
    """Confirms the setup by verifying the first code and stores the secret in the configuration."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    secret, since = _pending_totp.get(conf.AUTH_USERNAME, ("", 0))
    if secret and time.monotonic() - since > PENDING_TOTP_TTL:
        _pending_totp.pop(conf.AUTH_USERNAME, None)
        secret = ""
    if not secret:
        return JSONResponse({"ok": False, "error": "Run setup first"}, status_code=400)
    if not totp.verify(secret, str(payload.get("code", ""))):
        return JSONResponse({"ok": False, "error": "Invalid code"}, status_code=400)
    # Switched on from now on it covers LDAP administrators; where it was on before, nobody is locked out by an upgrade.
    _set_conf_value("auth", "totp_ldap", "true")
    _set_conf_value("auth", "totp_secret", secret)
    conf.AUTH_TOTP_LDAP = True
    conf.AUTH_TOTP_SECRET = secret
    _pending_totp.pop(conf.AUTH_USERNAME, None)
    _audit(_client_ip(request), "2fa_enabled", "")
    return {"ok": True}


@router.post("/api/2fa/disable")
def totp_disable(request: Request, payload: dict = Body(default={})):
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    if conf.AUTH_TOTP_SECRET and not totp.verify_once(conf.AUTH_TOTP_SECRET, str(payload.get("code", ""))):
        _audit(_client_ip(request), "2fa_disable_fail", "")
        return JSONResponse({"ok": False, "error": "Invalid code"}, status_code=403)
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


@router.get("/api/sessions")
def sessions_list(request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"sessions": _sessions(request.cookies.get(_AUTH_COOKIE))}


@router.delete("/api/sessions/{session_id}")
def sessions_end(session_id: str, request: Request):
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    stored = _end_session(session_id)
    if stored is None:
        return JSONResponse({"ok": False, "error": "not found"}, status_code=404)
    _audit(_client_ip(request), "session_ended", session_id)
    return {"ok": stored}


@router.post("/api/logout")
def logout(request: Request, response: Response):
    stored = _revoke_token(request.cookies.get(_AUTH_COOKIE))
    response.delete_cookie(_AUTH_COOKIE)
    response.delete_cookie(_NOROLE_COOKIE)
    if not stored:
        response.status_code = 500
        return {"ok": False, "error": "signed out here, but it could not be stored: after a restart a copy of this session would be valid again"}
    return {"ok": True}


@router.get("/api/auth/status")
def auth_status(request: Request):
    tok = request.cookies.get(_AUTH_COOKIE)
    role = _request_role(request)               # also a login vouched for by the reverse proxy
    ok = role is not None
    expires_in = None
    if ok and _token_role(tok):
        try:
            expires_in = _token_ttl(tok) - (int(time.time()) - int(tok.split(".")[0]))
        except Exception:
            pass
    return {"authenticated": ok, "expires_in": expires_in,
            "role": ("viewer" if role == "v" else "admin") if ok else None}
