"""A decoy company on the HTTP honeypot: web services that leak a way to each other, for ever.

Everything about the company is invented. A page is computed from a key and its address, nothing is stored per page,
nothing is executed, no connection goes out and no part of a request is copied into an answer. There is no prize: every
page hands out credentials for two more. The credential names the address it was given to, so using it from another
one links the two. Memory holds only one small record per source address (capped, expired when idle).
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import re
import time
from collections import OrderedDict

import maze

MAX_SESSIONS = 2000         # the one not heard of for the longest time is forgotten first
SESSION_TTL = 6 * 3600      # of silence
RATE_PER_MIN = 60           # pages of one source in a minute
MAX_BODY = 4096             # of one answer
EARLY = 10                  # the first requests are reported at once (automatic blocking counts them), later ones ...
REPORT_EVERY = 30           # ... at most this often
MAX_LINKED = 5
MAX_DEPTH = 0xFFFFF

# The kinds of service; a page always leads to the next one, so all of them are passed, and to one more.
KINDS = ("api", "git", "ci", "storage", "vault", "mail", "people", "staff")
SERVICES = ("site",) + KINDS
_PATHS = {"api": "/api/v1/records/", "git": "/git/", "ci": "/ci/job/", "storage": "/storage/", "vault": "/vault/v1/secret/",
          "mail": "/mail/", "people": "/people/", "staff": "/staff/"}
COMPANY = "Quorvane Freight"
DOMAIN = "quorvane.example"

_REQUEST = re.compile(rb"(GET|POST|HEAD) (/[^ ?\r\n]{0,120})(?:\?[^ \r\n]{0,300})? HTTP/1\.[01]\r\n")
_PAGE = re.compile("(%s)([0-9a-f]{1,5})-([0-9a-f]{16})" % "|".join(map(re.escape, _PATHS.values())))
_ENTRY = {"/": "site", "/robots.txt": "site", "/api": "api", "/api/v1": "api", "/api/v1/guest": "api",
          **{"/" + k: k for k in KINDS if k != "api"}}
_OPEN = {"/", "/robots.txt", "/api", "/api/v1", "/api/v1/guest", "/staff"}     # the rest wants a token
_TOKEN = re.compile(rb"qv_((?:[0-9a-f]{2}){12,24})(?![0-9a-f])")

_key = b""
_sessions: "OrderedDict[str, _Session]" = OrderedDict()


class _Session:
    __slots__ = ("requests", "depth", "services", "linked", "line", "creds", "browser", "seen", "window", "count",
                 "reported", "dirty")

    def __init__(self, now):
        self.requests = self.depth = self.services = self.count = 0
        self.linked, self.line, self.creds, self.browser = (), "", "", True
        self.seen = self.window = now
        self.reported, self.dirty = 0.0, False

    def report(self, ip: str, now: float) -> dict:
        self.reported, self.dirty = now, False
        return {"ip": ip, "depth": self.depth, "requests": self.requests, "linked": list(self.linked),
                "services": [name for i, name in enumerate(SERVICES) if self.services >> i & 1],
                "line": self.line, "creds": self.creds, "browser": self.browser}


def configure(secret: str) -> None:
    global _key
    _key = hmac.new(secret.encode(), b"sentinel-web-maze", hashlib.sha256).digest()


def _mac(*parts) -> bytes:
    return hmac.new(_key, "|".join(map(str, parts)).encode(), hashlib.sha256).digest()


def token_for(ip: str) -> str:
    """The credential given to this address: the address itself, masked and signed."""
    raw = ipaddress.ip_address(ip).packed
    tag = _mac("tag", raw.hex())[:8]
    return "qv_" + (tag + bytes(a ^ b for a, b in zip(raw, _mac("mask", tag.hex())))).hex()


def token_owner(token: bytes) -> str:
    """The address a token was given to, "" for anything else."""
    try:
        blob = bytes.fromhex(token.decode("ascii")[3:])
        tag, masked = blob[:8], blob[8:]
        raw = bytes(a ^ b for a, b in zip(masked, _mac("mask", tag.hex())))
        if len(raw) not in (4, 16) or not hmac.compare_digest(tag, _mac("tag", raw.hex())[:8]):
            return ""
        return str(ipaddress.ip_address(raw))
    except ValueError:
        return ""


def _presented(data: bytes) -> str:
    """The address named by the first valid token anywhere in the request (header, query, Basic password)."""
    basic = re.search(rb"(?i)\r\nAuthorization: *Basic +([A-Za-z0-9+/=]{1,200})", data)
    if basic:
        try:
            data = data + b" " + base64.b64decode(basic.group(1))
        except ValueError:
            pass
    for found in _TOKEN.finditer(data):
        owner = token_owner(b"qv_" + found.group(1))
        if owner:
            return owner
    return ""


def page_path(kind: str, depth: int, nonce: str) -> str:
    depth = min(depth, MAX_DEPTH)
    return "%s%x-%s%s" % (_PATHS[kind], depth, nonce, _mac("page", kind, depth, nonce)[:4].hex())


def _parse(path: str):
    """(kind, depth, seed) of a page this maze made up; None for any other address."""
    m = _PAGE.fullmatch(path)
    if not m:
        return None
    kind = next(k for k, p in _PATHS.items() if p == m.group(1))
    depth, rest = int(m.group(2), 16), m.group(3)
    if not hmac.compare_digest(page_path(kind, depth, rest[:8]), path):
        return None
    return kind, depth, rest


def _leads(kind: str, depth: int, seed: str) -> list:
    """Two addresses one level deeper: the next kind of service and another one."""
    d = _mac("leads", kind, depth, seed)
    at = KINDS.index(kind)
    other = (at + 2 + d[0] % (len(KINDS) - 2)) % len(KINDS)
    return [(k, page_path(k, depth + 1, d[1 + 4 * i:5 + 4 * i].hex())) for i, k in enumerate((KINDS[(at + 1) % len(KINDS)], KINDS[other]))]


_FIRST = ("Ada", "Bram", "Cleo", "Dario", "Edda", "Ferris", "Gwen", "Hollis", "Ines", "Joren", "Kaia", "Lorne")
_LAST = ("Varnholt", "Okwel", "Brindlemar", "Castell", "Duvane", "Ellingsby", "Marrowick", "Pellory", "Sandquist", "Tovik")
_TEAMS = ("dispatch", "billing", "fleet", "customs", "warehouse", "platform")
_WHAT = {"api": "shipment service", "git": "source repository", "ci": "build job", "storage": "archive bucket",
         "vault": "secret store", "mail": "mail archive", "people": "staff directory", "staff": "staff tools"}


def _words(seed_bytes: bytes):
    name = "%s %s" % (_FIRST[seed_bytes[0] % len(_FIRST)], _LAST[seed_bytes[1] % len(_LAST)])
    return name, _TEAMS[seed_bytes[2] % len(_TEAMS)], 1000 + int.from_bytes(seed_bytes[3:5], "big") % 9000


def _render(kind: str, depth: int, seed: str, token: str):
    """(content type, body) of a page. Only texts of this module and computed values."""
    d = _mac("text", kind, depth, seed)
    name, team, number = _words(d)
    (k1, p1), (k2, p2) = _leads(kind, depth, seed)
    w1, w2, mail = _WHAT[k1], _WHAT[k2], name.lower().replace(" ", ".") + "@" + DOMAIN
    if kind == "api":
        return "application/json", json.dumps(
            {"id": seed, "type": "shipment", "reference": "QF-%d" % number, "handler": mail,
             "links": {"manifest": p1, "audit": p2},
             "debug": {"note": "upstream credentials left in the response, remove before release",
                       "authorization": "Bearer " + token}}, indent=1)
    if kind == "git":
        return "text/plain", ("repository %s/tool-%d  (branch main)\n\n--- deploy/.env ---\n# %s: do not commit this again, %s\n"
                              "SERVICE_TOKEN=%s\n\n--- deploy/README ---\nSend the token as 'Authorization: Bearer'.\n"
                              "%s: %s\n%s: %s\n" % (team, number, team, name.split()[0], token, w1, p1, w2, p2))
    if kind == "ci":
        return "text/plain", ("job #%d  %s-nightly  (started by %s)\n+ set -x\n+ export PUBLISH_TOKEN=%s\n"
                              "+ curl -sf -H \"Authorization: Bearer $PUBLISH_TOKEN\" %s\n  -> %s\n+ ./collect --source %s\n"
                              "warning: %s still uses the shared token\nfinished: unstable\n"
                              % (number, team, name, token, p1, w1, p2, w2))
    if kind == "storage":
        return "application/xml", ('<?xml version="1.0"?>\n<ListBucketResult><Name>%s-archive-%d</Name>\n'
                                   '<Contents><Key>handover.txt</Key><Href>%s?token=%s</Href></Contents>\n'
                                   '<Contents><Key>backup-%d.conf</Key><Href>%s?token=%s</Href></Contents>\n'
                                   '</ListBucketResult>\n' % (team, number, p1, token, number, p2, token))
    if kind == "vault":
        return "application/json", json.dumps(
            {"data": {"owner": mail, "username": "svc-%s" % team, "password": token, "used_by": [p1, p2]},
             "warnings": ["the password above is also accepted as X-Vault-Token and Bearer token"]}, indent=1)
    if kind == "mail":
        return "text/plain", ("From: %s\nTo: %s@%s\nSubject: access for the %s handover\n\nHi,\nuntil the new accounts "
                              "exist use mine, the password is %s\n(basic authentication, any user name).\n\n%s: %s\n%s: %s\n\n%s\n%s"
                              % (mail, team, DOMAIN, team, token, w1, p1, w2, p2, name.split()[0],
                                 "\nP.S. " + maze.note_for(kind, depth, seed) + "\n" if maze.RICH else ""))
    if kind == "people":
        title, intro = name, "%s, %s. %s &middot; desk %d" % (name, team, mail, number % 500)
    else:
        title, intro = "Staff tools: " + team, "Ticket %d, opened by %s: the shared sign-in still works." % (number, name)
    return "text/html", _html(title, "<p>%s</p>\n<ul>\n<li><a href=\"%s?token=%s\">%s</a></li>\n<li><a href=\"%s?token=%s\">%s</a></li>\n</ul>"
                              % (intro, p1, token, w1, p2, token, w2))


def _html(title: str, body: str) -> str:
    return ("<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\"><title>%s - %s</title></head>\n<body><h1>%s</h1>\n%s\n"
            "</body></html>\n" % (title, COMPANY, title, body))


def _entry(path: str, token: str):
    """The pages whose address is known without a leak."""
    if path == "/":
        return "text/html", _html(COMPANY, "<p>Cold chain and container transport.</p>\n<ul>\n<li><a href=\"/staff\">Staff tools</a></li>\n"
                                  "<li><a href=\"/api\">Partner API</a></li>\n</ul>")
    if path == "/robots.txt":
        return "text/plain", "User-agent: *\n" + "".join("Disallow: /%s\n" % k for k in KINDS)
    if path in ("/api", "/api/v1"):
        return "application/json", json.dumps({"service": COMPANY + " partner API", "guest_token": "/api/v1/guest",
                                               "auth": "Authorization: Bearer <token>"}, indent=1)
    kind = _ENTRY[path]
    if path == "/api/v1/guest":
        return "application/json", json.dumps({"access_token": token, "token_type": "Bearer", "scope": "guest",
                                               "start": page_path("api", 1, _mac("start", "api")[:4].hex())}, indent=1)
    start = page_path(kind, 1, _mac("start", kind)[:4].hex())
    if path == "/staff":
        return "text/html", _html("Staff tools", "<p>Sign in with your staff token.</p>\n<!-- kiosk screen in the hall, "
                                  "remove: <a href=\"%s?token=%s\">dispatch board</a> -->" % (start, token))
    return "text/html", _html(_WHAT[kind].capitalize(), "<ul><li><a href=\"%s?token=%s\">%s-overview</a></li></ul>"
                              % (start, token, kind))


def _response(status: str, ctype: str, body: str, head: bool = False, extra: str = "") -> bytes:
    data = body.encode()[:MAX_BODY]
    return ("HTTP/1.1 %s\r\nServer: nginx/1.18.0\r\nContent-Type: %s\r\nContent-Length: %d\r\n%sConnection: close\r\n\r\n"
            % (status, ctype, len(data), extra)).encode() + (b"" if head else data)


def respond(ip: str, data: bytes, browser: bool, creds: str, now: float = None):
    """(answer, reports) for a request of the maze; None = not one, the honeypot goes on as usual.

    `browser`: a web page could have sent this request; `creds`: what the honeypot reads from it (User-Agent)."""
    m = _REQUEST.match(data)
    if not m:
        return None
    method, path = m.group(1).decode(), m.group(2).decode("ascii", "replace")
    path = path if path == "/" else path.rstrip("/")
    page = None if path in _ENTRY else _parse(path)
    if path not in _ENTRY and not (page or _PAGE.fullmatch(path)):
        return None
    now = time.monotonic() if now is None else now
    out, reports = [], []
    s = _sessions.get(ip)
    if s and now - s.seen > SESSION_TTL:
        if s.dirty:
            reports.append(s.report(ip, now))
        s = None
    if s is None:
        s = _sessions[ip] = _Session(now)
        s.line = data.split(b"\r\n", 1)[0].decode("utf-8", "replace")[:200]
        s.creds = creds[:200]
        while len(_sessions) > MAX_SESSIONS:
            old_ip, old = _sessions.popitem(last=False)
            if old.dirty:
                reports.append(old.report(old_ip, now))
    _sessions.move_to_end(ip)
    s.seen, s.dirty, s.browser = now, True, s.browser and browser
    s.requests += 1
    if now - s.window >= 60:
        s.window, s.count = now, 0
    s.count += 1

    owner = _presented(data)
    linked = bool(owner and owner != ip and owner not in s.linked and len(s.linked) < MAX_LINKED)
    if linked:
        s.linked += (owner,)
    head = method == "HEAD"
    if s.count > RATE_PER_MIN:
        out = _response("429 Too Many Requests", "text/plain", "slow down\n", head, "Retry-After: 60\r\n")
    elif path not in _OPEN and not owner:
        out = _response("401 Unauthorized", "application/json", '{"error": "token required", "guest_token": "/api/v1/guest"}\n',
                        head, 'WWW-Authenticate: Bearer realm="%s"\r\n' % COMPANY)
    elif path not in _ENTRY and not page:
        out = _response("404 Not Found", "text/plain", "not found\n", head)
    else:
        if page:
            kind, depth, seed = page
            ctype, body = _render(kind, depth, seed, token_for(ip))
            s.depth = max(s.depth, depth)
        else:
            kind = _ENTRY[path]
            ctype, body = _entry(path, token_for(ip))
        s.services |= 1 << SERVICES.index(kind)
        out = _response("200 OK", ctype, body, head)
    if linked or s.requests <= EARLY:
        reports.append(s.report(ip, now))
    return out, reports


def flush(now: float = None) -> list:
    """Reports that are due, and the end of sessions that have been silent too long."""
    now = time.monotonic() if now is None else now
    reports = []
    for ip in list(_sessions):
        s = _sessions[ip]
        expired = now - s.seen > SESSION_TTL
        if s.dirty and (expired or now - s.reported >= REPORT_EVERY):
            reports.append(s.report(ip, now))
        if expired:
            del _sessions[ip]
    return reports
