"""Central config loader.

Reads /etc/sentinel/sentinel-alert.conf (INI format).
Override path via SENTINEL_CONF env var.
Each module may still accept its own env vars as highest priority.
"""
import configparser
import errno
import ipaddress
import os
import tempfile

CONF_PATH = os.environ.get("SENTINEL_CONF", "/etc/sentinel/sentinel-alert.conf")

_APP_DIR = os.path.dirname(os.path.abspath(__file__))

# Single source of the version. Calendar year.month.sequence; the sequence resets every month
# to 001 and applies separately to each component — the Sentinel number is unrelated
# to this one. Packaging also reads it from here, so they cannot diverge.
VERSION = "2027.01.002"

_c = configparser.ConfigParser(interpolation=None)
_c.read(CONF_PATH)  # silent if file missing — all values fall back to defaults
if os.path.exists(CONF_PATH) and not _c.read(CONF_PATH):
    # the service runs as its own user: an unreadable config must not silently turn into the defaults
    raise SystemExit(f"[!] {CONF_PATH} exists but cannot be read (check that the group of the file is the service user)")


def write_data(path, text):
    """Replaces a file of the data directory with a new one (0600). Written aside and renamed: a stop in the middle leaves
    no broken file, and a link planted under the name is replaced, never followed, whoever the service runs as."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".new-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _resolve(val):
    """Secret ref: a value 'env:VARNAME' is read from the environment (12-factor,
    the secret does not stay on disk). Otherwise returns the value unchanged."""
    if isinstance(val, str) and val.startswith("env:"):
        return os.environ.get(val[4:], "")
    return val


def _env(section, key):
    """Override via env: SENTINEL_<SECTION>_<KEY> takes precedence over the conf file."""
    return os.environ.get(f"SENTINEL_{section.upper()}_{key.upper()}")


KNOWN = set()       # every (section, key) read below: the only new ones /api/config/update writes
TYPES = {}          # (section, key) -> int / float / bool, checked by /api/config/update before it writes


def _s(section, key, fallback=""):
    KNOWN.add((section, key))
    ev = _env(section, key)
    if ev is not None:
        return _resolve(ev)
    return _resolve(_c.get(section, key, fallback=fallback))


def _i(section, key, fallback=0):
    KNOWN.add((section, key))
    TYPES[(section, key)] = int
    ev = _env(section, key)
    if ev is not None:
        try:
            return int(ev)
        except ValueError:
            return fallback
    return _c.getint(section, key, fallback=fallback)


def _f(section, key, fallback=0.0):
    KNOWN.add((section, key))
    TYPES[(section, key)] = float
    ev = _env(section, key)
    if ev is not None:
        try:
            return float(ev)
        except ValueError:
            return fallback
    return _c.getfloat(section, key, fallback=fallback)


def _b(section, key):
    KNOWN.add((section, key))
    TYPES[(section, key)] = bool
    return _c.getboolean(section, key, fallback=False)


# Switches read as text above: a typo there does not stop the start but silently turns them the other way
for _switch in ("auth.totp_ldap", "ldap.enabled", "ldap.use_ssl", "ldap.verify_tls", "sso.enabled", "home.lookup",
                "honeypot.enabled", "honeypot.ssh_capture", "honeypot.maze", "honeypot.lure", "honeypot.fake_gpu", "honeypot.web_maze", "honeypot.decoy_accept_unsigned", "feed.enabled",
                "feed.router", "collector.enabled", "pihole.verify_tls", "mikrotik.push", "geoip.asn_refresh",
                "geoip.city_refresh", "siem.verify_tls"):
    TYPES[tuple(_switch.split("."))] = "switch"           # empty = the default


def value_problem(section, key, value):
    """Why the service would not start (or would misread) with this value, or None."""
    kind, value = TYPES.get((section, key)), value.strip()
    if kind is None or kind == "switch" and (not value or value.startswith("env:")):
        return None
    if kind is bool or kind == "switch":
        return None if value.lower() in configparser.ConfigParser.BOOLEAN_STATES else "true or false"
    low, high = {"port": (1, 65535), "lat": (-90, 90), "lon": (-180, 180)}.get(
        "port" if key.endswith("port") else key, (0, 10**9))
    try:
        if low <= kind(value) <= high:          # not a number (nan) is in no range
            return None
    except ValueError:
        pass
    return f"a number from {low} to {high}"


# [server]
# Listen address of the web interface: an address or the name of a network interface (eth1). With no config
# file at all (a fresh installation) it is the loopback address; an existing config without `host` keeps 0.0.0.0.
SERVER_HOST = _s("server", "host", "0.0.0.0" if os.path.exists(CONF_PATH) else "127.0.0.1")
# HTTPS for the web interface (make a certificate with `sentinel-tls`). Both set = HTTPS, otherwise plain HTTP.
SSL_CERT = _s("server", "ssl_cert", "") or None
SSL_KEY  = _s("server", "ssl_key",  "") or None
SERVER_PORT = _i("server", "port", 5056)


def _networks(spec):
    """Comma-separated addresses / CIDRs. A wrong entry is left out (and said so): it must never widen the trust."""
    out = []
    for item in (x.strip() for x in spec.split(",")):
        if not item:
            continue
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError:
            print(f"[!] [server] trusted_proxies: {item!r} is not an address or a network, ignored")
            continue
        if net.prefixlen == 0:
            print(f"[!] [server] trusted_proxies: {item!r} would trust everybody, ignored")
            continue
        out.append(net)
    return out


# Reverse proxies on OTHER machines whose forwarded headers are believed; a proxy on this machine (loopback) always is.
TRUSTED_PROXIES = _networks(_s("server", "trusted_proxies", ""))

# Extra origins of the web UI (comma-separated, e.g. https://alert.example.org), only for a reverse proxy that rewrites
# Host and sends no X-Forwarded-Host. It matters for the live websocket in every browser: the handshake may carry no
# Sec-Fetch-Site (Chrome sends none), so Origin is compared with Host.
ALLOWED_ORIGINS = [x.strip().rstrip("/").lower() for x in _s("server", "allowed_origins", "").split(",") if x.strip()]

# [auth]
AUTH_USERNAME = _s("auth", "username", "admin")
AUTH_PASSWORD = _s("auth", "password", "admin")
AUTH_SECRET   = _s("auth", "secret",   "")
_SECRET_GENERATED = not AUTH_SECRET
AUTH_SECRET   = AUTH_SECRET or os.urandom(32).hex()
AUTH_TOTP_SECRET = _s("auth", "totp_secret", "")          # empty = 2FA disabled
# The code is asked also from administrators who sign in with an LDAP password (all share the one secret). Set when 2FA is
# switched on in the UI; off = the code protects the emergency local account only.
AUTH_TOTP_LDAP   = _s("auth", "totp_ldap", "").strip().lower() in ("1", "true", "yes", "on")
AUTH_API_TOKEN   = _s("auth", "api_token",   "")          # read-only token for GET /api
AUTH_WEBHOOK_TOKEN = _s("auth", "webhook_token", "")      # own token of /api/webhook; empty = the API token
# Viewer account (read-only, cannot mutate) — empty = disabled
AUTH_VIEWER_USERNAME = _s("auth", "viewer_username", "")
AUTH_VIEWER_PASSWORD = _s("auth", "viewer_password", "")
# Trust reverse-proxy auth (oauth2-proxy/OIDC): header X-Forwarded-User → logged in
AUTH_TRUST_PROXY_HEADER = _s("auth", "trust_proxy_header", "")
# [ldap] — the same model Sentinel uses: a service account finds the user's DN
# and then a bind with THEIR password is tried, so the server verifies it and the password
# is never stored here. Works against OpenLDAP, lldap and any other server
# that speaks plain LDAP — the only difference is `user_login_attr` and the DN shape.
#   OpenLDAP:  user_login_attr = uid     search_user_dn = ou=people
#   lldap:     user_login_attr = uid     search_user_dn = ou=people
#   AD:        user_login_attr = sAMAccountName
# Local accounts from [auth] still apply; LDAP is tried only when they fail, so
# an unavailable LDAP does not mean nobody can get in.
LDAP_ENABLED = _s("ldap", "enabled", "").strip().lower() in ("1", "true", "yes", "on")
LDAP_HOST = _s("ldap", "host", "")
LDAP_PORT = _i("ldap", "port", 389)
LDAP_USE_SSL = _s("ldap", "use_ssl", "").strip().lower() in ("1", "true", "yes", "on")
# With TLS (use_ssl or ldaps://) the server certificate is checked; ca_cert names a private CA or a self-signed certificate.
LDAP_VERIFY_TLS = _s("ldap", "verify_tls", "true").strip().lower() not in ("0", "false", "no", "off")
LDAP_CA_CERT = _s("ldap", "ca_cert", "")
LDAP_BASE_DN = _s("ldap", "base_dn", "")
LDAP_SEARCH_USER_DN = _s("ldap", "search_user_dn", "")
LDAP_USER_LOGIN_ATTR = _s("ldap", "user_login_attr", "uid")
LDAP_BIND_DN = _s("ldap", "bind_dn", "")
LDAP_BIND_PASSWORD = _s("ldap", "bind_password", "")
# Only an assigned role gives access: an account on neither list sees just a page asking it to request one.
LDAP_ADMINS = [x.strip() for x in _s("ldap", "admins", "").split(",") if x.strip()]
LDAP_VIEWERS = [x.strip() for x in _s("ldap", "viewers", "").split(",") if x.strip()]
# Only "viewer" may be given to everybody; anything else means unlisted accounts have no access.
LDAP_DEFAULT_ROLE = "viewer" if _s("ldap", "default_role", "").strip().lower() == "viewer" else ""
LDAP_ROLE_REQUEST_CONTACT = _s("ldap", "role_request_contact", "").strip()     # e-mail or https:// URL on that page

# [sso] — single sign-on from Sentinel (see sso.py): off unless enabled and a secret of 32+ characters shared with
# Sentinel is set. The role comes from Sentinel (admin/superadmin there = admin here, everybody else = viewer).
SSO_ENABLED = _s("sso", "enabled", "").strip().lower() in ("1", "true", "yes", "on")
SSO_SECRET = _s("sso", "secret", "")

# General API rate limit (req/min per IP; 0 = disabled)
API_RATE_LIMIT = _i("auth", "api_rate_limit", 0)
# Backups to a remote target via rsync (user@host:/path; empty = local only)
BACKUP_RSYNC_TARGET = _s("db", "backup_rsync_target", "")

# [home]
HOME_LAT = _f("home", "lat", 0.0)   # 0.0 = auto-detect from public IP
HOME_LON = _f("home", "lon", 0.0)
HOME_IP  = _s("home", "ip",  "")  or None
# `false` = never ask a public service (api.ipify.org, ifconfig.co) for this network's public address. With `ip` set it
# is not asked anyway.
HOME_LOOKUP = _s("home", "lookup", "true").strip().lower() not in ("0", "false", "no", "off")

# [ui] language of push notifications and scheduled reports (cs / en);
# the web UI has its own switch
LANGUAGE = _s("ui", "language", "cs").strip().lower()
if LANGUAGE not in ("cs", "en"):
    LANGUAGE = "cs"

# [sentinel]
SENTINEL_URL      = _s("sentinel", "url",      "") or None
SENTINEL_TOKEN    = _s("sentinel", "token",    "") or None
SENTINEL_HOSTNAME = _s("sentinel", "hostname", "") or None
# Severity of ordinary honeypot hits. The honeypot is exposed precisely so that
# scanners hit it — it is expected noise, not an incident. As "high" it drowned out
# real problems in Sentinel. Unusual events have their own, higher level.
SENTINEL_HIT_SEVERITY      = (_s("sentinel", "hit_severity", "low") or "low").lower()
SENTINEL_NOTABLE_SEVERITY  = (_s("sentinel", "notable_severity", "medium") or "medium").lower()
# The Sentinel server has its own CA (self-signed) — path to its certificate.
SENTINEL_CA       = _s("sentinel", "ca_bundle", "") or None
# Address of the Sentinel web UI as the BROWSER reaches it (for "Findings in Sentinel" links); when empty
# it is derived from url unless that points to this machine.
SENTINEL_PUBLIC_URL = _s("sentinel", "public_url", "") or None

# [honeypot]
# `false` = no honeypot: no port is opened and its silence is not reported.
HONEYPOT_ENABLED = _s("honeypot", "enabled", "true").strip().lower() not in ("0", "false", "no", "off")
# Addresses or interface names (comma-separated) the honeypot listens on; it has to face the outside, so 0.0.0.0.
HONEYPOT_HOST      = _s("honeypot", "host", "0.0.0.0")
# Set by the package (not by hand) when the listeners run as their own service, see honeypot_service.py: the web service
# then opens no honeypot port and takes the events from this unix socket instead.
HONEYPOT_SOCKET    = _s("honeypot", "socket", "")
HONEYPOT_SSH_PORT  = _i("honeypot", "ssh_port",  2222)
HONEYPOT_HTTP_PORT = _i("honeypot", "http_port", 8080)
# Extra deception services (comma-separated: ftp,telnet,smtp,rdp,smb,vnc,mysql,redis,minecraft)
# SSH honeypot with a real handshake and an emulated shell that records typed commands (ssh_trap.py, needs asyncssh).
HONEYPOT_SSH_CAPTURE = _s("honeypot", "ssh_capture", "").strip().lower() in ("1", "true", "yes", "on")
# Optional text shown to part of the SSH trap sessions (as SSH banner before the login, after it and in `cat /etc/motd`), e.g. "This system is
# monitored. Unauthorised access is recorded." Empty = off. `notice_share` percent of the sessions see it, the rest is the
# control group; every recorded session carries notice=yes|no so the two groups can be compared.
HONEYPOT_NOTICE = _s("honeypot", "notice", "")
HONEYPOT_NOTICE_SHARE = _i("honeypot", "notice_share", 50)
# Decoy game (maze.py) against attackers, on by default: `maze_share` percent of the addresses in the SSH trap find it,
# and the HTTP honeypot serves it at /recover (where the decoy file of an agent points). `maze = false` switches it off.
HONEYPOT_MAZE = _s("honeypot", "maze", "true").strip().lower() in ("1", "true", "yes", "on")
HONEYPOT_MAZE_SHARE = _i("honeypot", "maze_share", 50)
# Off by default. The decoy game shows itself to its group where attackers look (a line on stderr after reconnaissance
# commands, the motd, plausible answers to cd, echo and uname) and is richer: more vaults, a story, clues.
HONEYPOT_LURE = _s("honeypot", "lure", "false").strip().lower() in ("1", "true", "yes", "on")
# Off by default, independent of `lure`: the SSH trap pretends to be a machine with two idle graphics cards.
HONEYPOT_FAKE_GPU = _s("honeypot", "fake_gpu", "false").strip().lower() in ("1", "true", "yes", "on")
# A decoy company on the HTTP honeypot (webmaze.py), off by default. `web_maze_hold` = minutes a source that entered it
# is left alone before the automatic block it earned is sent; 0 = blocked as without the maze.
HONEYPOT_WEB_MAZE = _s("honeypot", "web_maze", "false").strip().lower() in ("1", "true", "yes", "on")
HONEYPOT_WEB_MAZE_HOLD = max(0, min(_i("honeypot", "web_maze_hold", 0), 1440))
# Shared with checks.decoy.secret in each agent's own config (not distributed here, set to the same value by hand):
# verifies the HMAC tag of an rk2_ decoy token (decoy.py). Empty = only plain rk_ tokens are recognised, unverified.
# With a secret set, unsigned rk_ tokens are refused; decoy_accept_unsigned = true keeps them while agents are moved.
HONEYPOT_DECOY_SECRET = _s("honeypot", "decoy_secret", "")
HONEYPOT_DECOY_ACCEPT_UNSIGNED = _s("honeypot", "decoy_accept_unsigned", "").strip().lower() in ("1", "true", "yes", "on")

# Blocklist feed for named recipients (token only, metadata only). Off unless enabled.
FEED_ENABLED = _s("feed", "enabled", "").strip().lower() in ("1", "true", "yes", "on")
FEED_TTL_DAYS = _i("feed", "ttl_days", 30)              # an address leaves the list this many days after its last hit
FEED_MIN_HITS = _i("feed", "min_hits", 3)               # kept with this many hits ...
FEED_MIN_SERVICES = _i("feed", "min_services", 2)       # ... or this many different services
FEED_RATE_PER_MIN = _i("feed", "rate_per_min", 30)      # requests per token per minute
FEED_CACHE_SECONDS = _i("feed", "cache_seconds", 300)
# The router fetches its own blocks from /feed/router (token of the "router" kind). Independent of `enabled`, off by default.
FEED_ROUTER = _s("feed", "router", "").strip().lower() in ("1", "true", "yes", "on")
HONEYPOT_EXTRA = [s.strip() for s in _s("honeypot", "extra_services", "").split(",") if s.strip()]

# [collector]
# Collection over SSH (fail2ban, user logins) on remote hosts.
# false = no remote host is contacted; fail2ban data is reported by the Sentinel agent.
COLLECTOR_ENABLED       = _s("collector", "enabled", "true").strip().lower() not in ("0", "false", "no", "off")
COLLECTOR_SSH_USER      = _s("collector", "ssh_user",      "root")
COLLECTOR_HOSTS_FILE    = _s("collector", "hosts_file",    "/etc/hosts")
# Explicit host list (comma-separated). If empty, auto-discover from hosts_file.
COLLECTOR_MONITOR_HOSTS = [
    h.strip() for h in _s("collector", "monitor_hosts", "").split(",") if h.strip()
]
# Hosts never polled over SSH (who, fail2ban) — e.g. a RouterOS router without root/Linux.
COLLECTOR_EXCLUDE_HOSTS = {
    h.strip() for h in _s("collector", "exclude_hosts", "").split(",") if h.strip()
}

# [pihole]
PIHOLE_HOSTS    = [h.strip() for h in _s("pihole", "hosts",    "").split(",") if h.strip()]
PIHOLE_PRIMARY  = _s("pihole", "primary",  "")
PIHOLE_PASSWORD = _s("pihole", "password", "")
# Certificate verification of PiHole's HTTPS: on by default. `verify_tls = false` for a self-signed one,
# or `ca_bundle` = path to its certificate / the CA that signed it.
PIHOLE_VERIFY_TLS = _s("pihole", "verify_tls", "true").strip().lower() not in ("0", "false", "no", "off")
PIHOLE_CA_BUNDLE = _s("pihole", "ca_bundle", "")

# [mikrotik]
MIKROTIK_HOST      = _s("mikrotik", "host",       "")
MIKROTIK_SSH_USER  = _s("mikrotik", "ssh_user",   "sentinel-user")
# Own key for the router; empty = the shared [scanner] ssh_key.
MIKROTIK_SSH_KEY   = _s("mikrotik", "ssh_key",    "")
MIKROTIK_AUTO_BLOCK = _b("mikrotik", "auto_block")
# false = Alert does not log in to the router at all; it only fetches its list from /feed/router ([feed] router).
MIKROTIK_PUSH = _s("mikrotik", "push", "true").strip().lower() not in ("0", "false", "no", "off")


def router_blocking() -> bool:
    """Can a block reach the router: over SSH, or by the router fetching it."""
    return bool(MIKROTIK_HOST) if MIKROTIK_PUSH else FEED_ROUTER


# Service token for Sentinel (block / unblock / list blocked_ips only). Empty = off.
MIKROTIK_SERVICE_TOKEN = _s("mikrotik", "service_token", "")
# Honeypot/proxy attacks: block after N hits from one IP (a fail2ban ban blocks immediately)
MIKROTIK_AUTO_BLOCK_THRESHOLD = _i("mikrotik", "auto_block_threshold", 3)
# An address caught by the honeypot is blocked for this many days. RouterOS supports a timeout only
# up to 35w3d, so a permanent entry is created and daily maintenance deletes it after that time.
MIKROTIK_HONEYPOT_BLOCK_DAYS = _i("mikrotik", "honeypot_block_days", 365)
# A web page can make its visitor's browser connect to the honeypot. When nothing else came from the address, the
# automatic block is this short (see honeypot.py).
MIKROTIK_SHORT_BLOCK_SECONDS = max(60, min(_i("mikrotik", "short_block_seconds", 3600), 86400))
# Escalating automatic blocks (see escalation.py): "1d,1w,4w" = first block a day, the next a week, then four weeks.
# Empty = every automatic block lasts a week as before. Does not apply to honeypot hits (they use honeypot_block_days).
MIKROTIK_ESCALATION = _s("mikrotik", "escalation", "")
# Networks that are never blocked automatically (e.g. work addresses),
# comma-separated CIDRs: "192.0.2.0/24, 198.51.100.7".
MIKROTIK_AUTO_BLOCK_IGNORE = [s.strip() for s in _s("mikrotik", "auto_block_ignore", "").split(",") if s.strip()]
# Country and ASN rules (see georules.py): an address from a blocked country or ASN is blocked on its first hit, the allow
# lists win. Comma-separated, e.g. geo_block_countries = "CN, RU", geo_block_asns = "AS64496". Empty = off.
MIKROTIK_GEO_BLOCK_COUNTRIES = _s("mikrotik", "geo_block_countries", "")
MIKROTIK_GEO_BLOCK_ASNS      = _s("mikrotik", "geo_block_asns", "")
MIKROTIK_GEO_ALLOW_COUNTRIES = _s("mikrotik", "geo_allow_countries", "")
MIKROTIK_GEO_ALLOW_ASNS      = _s("mikrotik", "geo_allow_asns", "")

# [proxy]
PROXY_SERVER   = _s("proxy", "server",   "")
PROXY_SSH_USER = _s("proxy", "ssh_user", "root")
PROXY_LOG_FILES = [
    f.strip() for f in _s(
        "proxy", "log_files",
        "/var/log/nginx/proxy_public.log,/var/log/nginx/proxy_internal.log"
    ).split(",") if f.strip()
]

# [scanner]
SCANNER_ENABLED = _b("scanner", "enabled")

# [threat]
BLOCKLIST_FILE = _s("threat", "blocks_ips_file", "")
# Import of public threat-intel blocklists (blocklist.de, Spamhaus, FireHOL)
THREATINTEL_ENABLED = _b("threat", "intel_enabled")
# Auto-block known-bad IPs on MikroTik (requires mikrotik.auto_block)
THREATINTEL_AUTOBLOCK = _b("threat", "intel_autoblock")

# [geoip]
# Monthly refresh of the free DB-IP databases in use, providers and cities (see asn_refresh.py). Who turned the first
# off before there was the second does not want downloads at all.
GEOIP_ASN_REFRESH = _s("geoip", "asn_refresh", "true").strip().lower() not in ("0", "false", "no", "off")
GEOIP_CITY_REFRESH = _s("geoip", "city_refresh", str(GEOIP_ASN_REFRESH)).strip().lower() not in ("0", "false", "no", "off")

# [paths]
# Runtime data (attack DB, inventories, settings, backups, GeoIP). The default is
# the data/ directory next to the code, which is enough for running from git. With a package
# install, however, every upgrade overwrites the code in /opt, so data belongs elsewhere — typically
# /var/lib/sentinel-alert.
DATA_DIR = _s("paths", "data_dir", "") or os.path.join(_APP_DIR, "data")

# Settings the web UI saves (2FA, API token). The config file is read-only for the service user, so they live next to
# the data and take precedence over it (an environment variable still wins). Only these keys are taken from there.
UI_SETTINGS_PATH = os.path.join(DATA_DIR, "ui-settings.conf")
UI_KEYS = (("auth", "totp_secret"), ("auth", "api_token"), ("auth", "totp_ldap"))


def _ui_settings():
    ui = configparser.ConfigParser(interpolation=None)
    if os.path.exists(UI_SETTINGS_PATH) and not ui.read(UI_SETTINGS_PATH):
        # an unreadable file must not silently switch 2FA off
        raise SystemExit(f"[!] {UI_SETTINGS_PATH} exists but cannot be read (check its owner)")
    return ui


_ui = _ui_settings()
for _section, _key in UI_KEYS:
    if _ui.has_option(_section, _key) and _env(_section, _key) is None:
        _value = _ui.get(_section, _key)
        globals()[f"{_section.upper()}_{_key.upper()}"] = _value == "true" if _key == "totp_ldap" else _value
# setup.sh up to 2026.12.084 wrote these into [ldap], where nothing reads them
_misplaced = [k for k in ("api_token", "viewer_username", "viewer_password", "trust_proxy_header", "api_rate_limit")
              if _c.get("ldap", k, fallback="").strip() not in ("", "0")]
if _misplaced:
    print(f"[!] {CONF_PATH}: {', '.join(_misplaced)} belong(s) to [auth], in [ldap] it has no effect")

# SSH key for the host scan. The default is conf/ next to the code for running from git;
# with a package install the key would sit in /opt next to the code, so it can be
# redirected to /etc/sentinel.
SSH_KEY = _s("scanner", "ssh_key", "") or os.path.join(_APP_DIR, "conf", "id_ed25519")

def keep_auth_secret():
    """Without [auth] secret the generated one is kept in the data directory, so a restart signs nobody out. Called by
    the web service at its start (not on import: a tool run as root must not create the file)."""
    global AUTH_SECRET
    if not _SECRET_GENERATED:
        return
    path = os.path.join(DATA_DIR, "auth-secret")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd) as f:
            kept = f.read(200).strip()
        if len(kept) >= 32:
            AUTH_SECRET = kept
            return
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as e:
        print(f"[!] {path} cannot be read, sessions end with a restart: {e!r}")
        return
    try:
        write_data(path, AUTH_SECRET + "\n")
    except OSError as e:
        print(f"[!] {path} cannot be written, sessions end with a restart: {e.strerror}")


def dir_problem(path):
    """Why nothing can be written into this directory (or, when it does not exist yet, created), or None."""
    probe = os.path.abspath(path)
    while not os.path.exists(probe) and os.path.dirname(probe) != probe:
        probe = os.path.dirname(probe)
    try:
        with tempfile.TemporaryFile(dir=probe):
            pass
    except OSError as e:
        if e.errno == errno.EROFS:      # the packaged unit (ProtectSystem=strict) or a read-only mount
            return (f"{path} is read-only for this service: run `systemctl edit sentinel-alert`, add the lines "
                    f"[Service] and ReadWritePaths={os.path.abspath(path)}, then restart (check too that the disk is not read-only)")
        return f"{path} is not writable: {e.strerror}"
    return None


# [db]
DB_RETENTION_DAYS = _i("db", "retention_days", 90)
# The audit log is kept this long (0 = for ever). Records of unblocks stay: they keep an address from being blocked again.
DB_AUDIT_RETENTION_DAYS = _i("db", "audit_retention_days", 365)
# Where to store daily DB backups. Empty = next to the data (data/backups).
# On a Raspberry Pi backups grew to 4.3 GB and filled the SD card, so they can be
# redirected to another volume (with 419 GB free instead of 2 GB).
BACKUP_DIR = _s("db", "backup_dir", "")
# Public key of age (age1...): backups are encrypted for it and hold everything a restore needs (backup.py). Empty = plain.
BACKUP_PUBLIC_KEY = _s("db", "backup_public_key", "").strip()

# [siem] — OpenSearch/Elasticsearch export
SIEM_URL      = _s("siem", "url", "")
SIEM_INDEX    = _s("siem", "index", "sentinel-attacks")
SIEM_USER     = _s("siem", "user", "")
SIEM_PASSWORD = _s("siem", "password", "")
SIEM_VERIFY_TLS = _s("siem", "verify_tls", "true").strip().lower() not in ("0", "false", "no", "off")
SIEM_CA_BUNDLE = _s("siem", "ca_bundle", "")

# [mqtt] — metrics publishing for Home Assistant
MQTT_HOST     = _s("mqtt", "host", "")
MQTT_PORT     = _i("mqtt", "port", 1883)
MQTT_USER     = _s("mqtt", "user", "")
MQTT_PASSWORD = _s("mqtt", "password", "")
MQTT_PREFIX   = _s("mqtt", "prefix", "sentinel")
# TLS to the broker (port usually 8883): the certificate is checked, against mqtt_ca when the broker has its own CA
MQTT_TLS      = _b("mqtt", "tls")
MQTT_CA       = _s("mqtt", "ca_bundle", "")

# [alerts]
ALERTS_ENABLED        = _b("alerts", "enabled")
ALERTS_NTFY_URL       = _s("alerts", "ntfy_url", "")
ALERTS_TELEGRAM_TOKEN = _s("alerts", "telegram_token", "")
ALERTS_TELEGRAM_CHAT  = _s("alerts", "telegram_chat", "")
ALERTS_SLACK_WEBHOOK  = _s("alerts", "slack_webhook", "")
ALERTS_DISCORD_WEBHOOK = _s("alerts", "discord_webhook", "")
ALERTS_ROCKETCHAT_WEBHOOK = _s("alerts", "rocketchat_webhook", "")
# SMTP e-mail
ALERTS_SMTP_HOST = _s("alerts", "smtp_host", "")
ALERTS_SMTP_PORT = _i("alerts", "smtp_port", 587)                  # 465 = TLS from the start, else STARTTLS
ALERTS_SMTP_CA   = _s("alerts", "smtp_ca", "")                       # own CA of the mail server (PEM file)
ALERTS_SMTP_USER = _s("alerts", "smtp_user", "")
ALERTS_SMTP_PASS = _s("alerts", "smtp_pass", "")
ALERTS_SMTP_TO   = _s("alerts", "smtp_to", "")
# Syslog forwarding (RFC 5424)
# Quiet hours ("22:00-07:00"): only critical messages are sent, the rest as one summary afterwards
ALERTS_QUIET_HOURS = _s("alerts", "quiet_hours", "")
# What a channel takes: "critical", "service", "attack", "network", "system", comma separated; empty = everything
ALERTS_ONLY = {name: _s("alerts", name + "_only", "")
               for name in ("ntfy", "telegram", "slack", "discord", "rocketchat", "email", "syslog")}
ALERTS_SYSLOG_HOST = _s("alerts", "syslog_host", "")
ALERTS_SYSLOG_PORT = _i("alerts", "syslog_port", 514)

# [integrations] — external IP lookup services (keys)
ABUSEIPDB_KEY  = _s("integrations", "abuseipdb_key", "")
VIRUSTOTAL_KEY = _s("integrations", "virustotal_key", "")
SHODAN_KEY     = _s("integrations", "shodan_key", "")
GREYNOISE_KEY  = _s("integrations", "greynoise_key", "")
MISP_URL       = _s("integrations", "misp_url", "")
MISP_KEY       = _s("integrations", "misp_key", "")

# [mode]
MODE_TYPE     = _s("mode", "type",     "home")  # 'home' or 'work'
MODE_IPS_FILE = _s("mode", "ips_file", "")      # work: extra blocked-IPs file (same globe viz as blocklist)
MODE_WHO_FILE = _s("mode", "who_file", "")      # work: users file (CSV: name,dept,ip,note)
# work: cluster order for logged-in user colours ("a,b,c"). Anything not
# on the list gets the neutral "other" colour.
MODE_CLUSTER_ORDER = [c.strip().lower() for c in _s("mode", "cluster_order", "").split(",") if c.strip()]
