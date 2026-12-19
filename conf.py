"""Central config loader.

Reads /etc/sentinel/sentinel-alert.conf (INI format).
Override path via SENTINEL_CONF env var.
Each module may still accept its own env vars as highest priority.
"""
import configparser
import os

CONF_PATH = os.environ.get("SENTINEL_CONF", "/etc/sentinel/sentinel-alert.conf")

_APP_DIR = os.path.dirname(os.path.abspath(__file__))

# Single source of the version. Calendar year.month.sequence; the sequence resets every month
# to 001 and applies separately to each component — the Sentinel number is unrelated
# to this one. Packaging also reads it from here, so they cannot diverge.
VERSION = "2026.12.058"

_c = configparser.ConfigParser(interpolation=None)
_c.read(CONF_PATH)  # silent if file missing — all values fall back to defaults


def _resolve(val):
    """Secret ref: a value 'env:VARNAME' is read from the environment (12-factor,
    the secret does not stay on disk). Otherwise returns the value unchanged."""
    if isinstance(val, str) and val.startswith("env:"):
        return os.environ.get(val[4:], "")
    return val


def _env(section, key):
    """Override via env: SENTINEL_<SECTION>_<KEY> takes precedence over the conf file."""
    return os.environ.get(f"SENTINEL_{section.upper()}_{key.upper()}")


def _s(section, key, fallback=""):
    ev = _env(section, key)
    if ev is not None:
        return _resolve(ev)
    return _resolve(_c.get(section, key, fallback=fallback))


def _i(section, key, fallback=0):
    ev = _env(section, key)
    if ev is not None:
        try:
            return int(ev)
        except ValueError:
            return fallback
    return _c.getint(section, key, fallback=fallback)


def _f(section, key, fallback=0.0):
    ev = _env(section, key)
    if ev is not None:
        try:
            return float(ev)
        except ValueError:
            return fallback
    return _c.getfloat(section, key, fallback=fallback)


# [server]
# Listen address of the web interface: an address or the name of a network interface (eth1). With no config
# file at all (a fresh installation) it is the loopback address; an existing config without `host` keeps 0.0.0.0.
SERVER_HOST = _s("server", "host", "0.0.0.0" if os.path.exists(CONF_PATH) else "127.0.0.1")
# HTTPS for the web interface (make a certificate with `sentinel-tls`). Both set = HTTPS, otherwise plain HTTP.
SSL_CERT = _s("server", "ssl_cert", "") or None
SSL_KEY  = _s("server", "ssl_key",  "") or None
SERVER_PORT = _i("server", "port", 5056)

# [auth]
AUTH_USERNAME = _s("auth", "username", "admin")
AUTH_PASSWORD = _s("auth", "password", "admin")
AUTH_SECRET   = _s("auth", "secret",   "") or os.urandom(32).hex()
AUTH_TOTP_SECRET = _s("auth", "totp_secret", "")          # empty = 2FA disabled
AUTH_API_TOKEN   = _s("auth", "api_token",   "")          # read-only token for GET /api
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
LDAP_BASE_DN = _s("ldap", "base_dn", "")
LDAP_SEARCH_USER_DN = _s("ldap", "search_user_dn", "")
LDAP_USER_LOGIN_ATTR = _s("ldap", "user_login_attr", "uid")
LDAP_BIND_DN = _s("ldap", "bind_dn", "")
LDAP_BIND_PASSWORD = _s("ldap", "bind_password", "")
# Who is an admin. Anyone on no list is a viewer — a new name
# in LDAP must not get write access just by appearing.
LDAP_ADMINS = [x.strip() for x in _s("ldap", "admins", "").split(",") if x.strip()]
LDAP_VIEWERS = [x.strip() for x in _s("ldap", "viewers", "").split(",") if x.strip()]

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
# Addresses or interface names (comma-separated) the honeypot listens on; it has to face the outside, so 0.0.0.0.
HONEYPOT_HOST      = _s("honeypot", "host", "0.0.0.0")
HONEYPOT_SSH_PORT  = _i("honeypot", "ssh_port",  2222)
HONEYPOT_HTTP_PORT = _i("honeypot", "http_port", 8080)
# Extra deception services (comma-separated: ftp,telnet,smtp,rdp,smb,vnc,mysql,redis)
# SSH honeypot with a real handshake and an emulated shell that records typed commands (ssh_trap.py, needs asyncssh).
HONEYPOT_SSH_CAPTURE = _s("honeypot", "ssh_capture", "").strip().lower() in ("1", "true", "yes", "on")
# Optional text shown to part of the SSH trap sessions (after the login banner and in `cat /etc/motd`), e.g. "This system is
# monitored. Unauthorised access is recorded." Empty = off. `notice_share` percent of the sessions see it, the rest is the
# control group; every recorded session carries notice=yes|no so the two groups can be compared.
HONEYPOT_NOTICE = _s("honeypot", "notice", "")
HONEYPOT_NOTICE_SHARE = _i("honeypot", "notice_share", 50)

# Blocklist feed for named recipients (token only, metadata only). Off unless enabled.
FEED_ENABLED = _s("feed", "enabled", "").strip().lower() in ("1", "true", "yes", "on")
FEED_TTL_DAYS = _i("feed", "ttl_days", 30)              # an address leaves the list this many days after its last hit
FEED_MIN_HITS = _i("feed", "min_hits", 3)               # kept with this many hits ...
FEED_MIN_SERVICES = _i("feed", "min_services", 2)       # ... or this many different services
FEED_RATE_PER_MIN = _i("feed", "rate_per_min", 30)      # requests per token per minute
FEED_CACHE_SECONDS = _i("feed", "cache_seconds", 300)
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
MIKROTIK_AUTO_BLOCK = _c.getboolean("mikrotik", "auto_block", fallback=False)
# Service token for Sentinel (block / unblock / list blocked_ips only). Empty = off.
MIKROTIK_SERVICE_TOKEN = _s("mikrotik", "service_token", "")
# Honeypot/proxy attacks: block after N hits from one IP (a fail2ban ban blocks immediately)
MIKROTIK_AUTO_BLOCK_THRESHOLD = _i("mikrotik", "auto_block_threshold", 3)
# An address caught by the honeypot is blocked for this many days. RouterOS supports a timeout only
# up to 35w3d, so a permanent entry is created and daily maintenance deletes it after that time.
MIKROTIK_HONEYPOT_BLOCK_DAYS = _i("mikrotik", "honeypot_block_days", 365)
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
SCANNER_ENABLED = _c.getboolean("scanner", "enabled", fallback=False)

# [threat]
BLOCKLIST_FILE = _s("threat", "blocks_ips_file", "")
# Import of public threat-intel blocklists (blocklist.de, Spamhaus, FireHOL)
THREATINTEL_ENABLED = _c.getboolean("threat", "intel_enabled", fallback=False)
# Auto-block known-bad IPs on MikroTik (requires mikrotik.auto_block)
THREATINTEL_AUTOBLOCK = _c.getboolean("threat", "intel_autoblock", fallback=False)

# [paths]
# Runtime data (attack DB, inventories, settings, backups, GeoIP). The default is
# the data/ directory next to the code, which is enough for running from git. With a package
# install, however, every upgrade overwrites the code in /opt, so data belongs elsewhere — typically
# /var/lib/sentinel-alert.
DATA_DIR = _s("paths", "data_dir", "") or os.path.join(_APP_DIR, "data")

# SSH key for the host scan. The default is conf/ next to the code for running from git;
# with a package install the key would sit in /opt next to the code, so it can be
# redirected to /etc/sentinel.
SSH_KEY = _s("scanner", "ssh_key", "") or os.path.join(_APP_DIR, "conf", "id_ed25519")

# [db]
DB_RETENTION_DAYS = _i("db", "retention_days", 90)
# Where to store daily DB backups. Empty = next to the data (data/backups).
# On a Raspberry Pi backups grew to 4.3 GB and filled the SD card, so they can be
# redirected to another volume (with 419 GB free instead of 2 GB).
BACKUP_DIR = _s("db", "backup_dir", "")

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

# [alerts]
ALERTS_ENABLED        = _c.getboolean("alerts", "enabled", fallback=False)
ALERTS_NTFY_URL       = _s("alerts", "ntfy_url", "")
ALERTS_TELEGRAM_TOKEN = _s("alerts", "telegram_token", "")
ALERTS_TELEGRAM_CHAT  = _s("alerts", "telegram_chat", "")
ALERTS_SLACK_WEBHOOK  = _s("alerts", "slack_webhook", "")
ALERTS_DISCORD_WEBHOOK = _s("alerts", "discord_webhook", "")
ALERTS_ROCKETCHAT_WEBHOOK = _s("alerts", "rocketchat_webhook", "")
# SMTP e-mail
ALERTS_SMTP_HOST = _s("alerts", "smtp_host", "")
ALERTS_SMTP_PORT = _i("alerts", "smtp_port", 587)
ALERTS_SMTP_USER = _s("alerts", "smtp_user", "")
ALERTS_SMTP_PASS = _s("alerts", "smtp_pass", "")
ALERTS_SMTP_TO   = _s("alerts", "smtp_to", "")
# Syslog forwarding (RFC 5424)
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
