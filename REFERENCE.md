# Sentinel Alert — reference

Every feature, setting and address of Alert. What it is, how to install it and the first steps are in the [README](README.md).

---

## Features

| Tab / Feature | Description | Requires auth | Requires config |
|---------------|-------------|:-------------:|-----------------|
| **Threat Map** | 3D globe — live attack arcs, country heatmap, fail2ban bans, top countries, attack history | yes | — |
| **Proxy Monitor** | Sniproxy log reader — throughput, top domains, live feed | yes | `[proxy] server` set |
| **Network Map** | Interactive D3.js topology — LAN devices, switches, routers, ISP gateway, virtual switches | yes | `scanner.enabled = true` |
| **Services** | Uptime monitoring — HTTP/HTTPS, TCP, Ping, DNS, Heartbeat; SSL cert check, response graphs, uptime stats | yes (home only) | — |
| **Database Viewer** | Browse, search and delete records from attacks / bans / devices tables | yes | — |
| **Settings** | Live config editor, system health status, export config | yes | — |
| **Report** | Markdown report of last 24 h — attacks, bans, devices, logs (downloaded) | yes | — |

Additional capabilities:

- **Globe solo mode** — open `/?solo=globe` in a new tab for a fullscreen globe-only view
- **Blocked IPs** — load a static file of banned IPs onto the globe (geo-resolved with ISP)
- **Sentinel Bridge** — forward events to a central Sentinel server
- **Honeypot** — fake SSH (port 2222) and HTTP (port 8080) services that capture attacks
- **ISP enrichment** — background task fills in location and ISP from the local GeoLite2 databases
- **Command palette** — `Ctrl+K` (or `/`): fuzzy actions + global search across devices,
  attackers, services; type an IP to get a one-click MikroTik block
- **Keyboard shortcuts** — `1–6` switch tabs, `?` help overlay, `ESC` closes modals
- **Themes** — the same as in Sentinel (auto, dark, light, midnight, terminal, sepia, contrast) and an accent colour
- **Globe view modes** — ARCS / HEAT (hex-bin density) / POINTS + vector filter
  (F2B/SSH/HTTP/HTTPS) + **24 h timeline replay** (1 h ≈ 1 s)
- **Radar widget** — sonar sweep with blips at the real bearing/distance of attackers
- **IP intelligence** — click any IP: GeoIP/ASN, attack history, ports, bans,
  watch/block buttons, AbuseIPDB & whois links
- **Watchlist** — track IPs/prefixes/CIDRs; highlighted everywhere, alarm on hit
- **Alerting** — ntfy / Telegram push for new LAN devices, offline devices, watchlist hits
- **MikroTik auto-block** — automatically blocks attackers on the router (see `[mikrotik]`); pushed over SSH, or fetched by the router itself (experimental). An address that sent only sessions a web page could cause in a visitor's browser (HTTP with a browser User-Agent, TLS, WebRTC, empty connections; everything the proxy monitor sees is TLS) is blocked for a short time (`short_block_seconds`, one hour) and is not exported in the feed or the IOC list
- **Trends & reports** — 7/30-day stacked attack charts with period comparison;
  daily HTML report generated at 06:00 (`data/reports/`)
- **Toast notifications** — live "INCOMING" toasts with per-IP dedup
- **DB maintenance** — nightly retention prune + VACUUM; **audit log** of all
  sensitive actions (login, block, config) browsable in the DB viewer
- **Login rate-limit** — failed attempts per minute: 5 per address, 20 per account name, 60 in total
- **Dashboard summary bar** — today vs. yesterday attacks, top vector, hot zone,
  devices online, PiHole block % — above the Threat Map
- **Hot zones** — pulsing red rings on the countries with most attacks in the last hour
- **CSV / JSON export** — from the DB viewer and IP intelligence card (all attacks of an IP)
- **PWA** — installable (manifest + service worker); app shell works offline,
  API/WebSocket always go to the network
- **Health check** — `GET /healthz`: state only without login; DB, modules, uptime and WS clients after login
- **Security headers** — CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy;
  globe textures self-hosted (no external CDN); gzip on large JSON responses
- **WebGL fallback** — if the browser can't create a WebGL context, the globe panel
  shows a 2D live attack feed and the rest of the dashboard keeps working
- **Prometheus metrics** — `GET /metrics` (attacks by vector, devices, PiHole, uptime)
- **DB backup** — one-click download + nightly auto-backup (keeps last 7), plus a `alerts-data-*.tar.gz` with the settings files
- **Config self-test** — on startup checks MikroTik/proxy/PiHole reachability
- **Browser notifications** — native alerts even when the tab is in the background (opt-in)
- **Attack spike detection** — anomaly watcher flags sudden bursts (≥3× baseline)
- **Kiosk mode** — `?kiosk` (or `?kiosk=30`) auto-cycles tabs with a wake-lock for wall displays
- **2FA (TOTP)** — optional, RFC 6238, works with Google/Aegis Authenticator; setup in Settings
- **Read-only API token** — grants GET `/api` access (dashboard embeds, scripts) without
  sharing the password; excludes backup/config/export; managed in Settings
- **Threat intel import** — public blocklists (blocklist.de / Spamhaus DROP / FireHOL);
  known-bad IPs marked ☠ everywhere, optional auto-block on MikroTik
- **GeoIP country blocking** — block attacking IPs from selected countries on MikroTik,
  with impact preview (IPs/attacks covered)
- **Fail2ban jail management** — jails across all monitored hosts (SSH), one-click unban
- **ASN / ISP breakdown** — top attacking networks (in the Trends modal)
- **Webhook receiver** — `POST /api/webhook` (token in `X-API-Token`; `/api/webhook/{token}` still works, the access log masks it) ingests external events onto the feed/globe
- **Slack / Discord alerts** — in addition to ntfy / Telegram
- **Docker** — `Dockerfile` + `docker-compose.yml` (host network, data/conf volumes)
- **Grafana** — ready-made dashboard (`grafana-dashboard.json`) wired to `/metrics`
- **Attack ticker** — live scrolling attack feed above the Threat Map
- **Analytics** — hour×day heatmap, top ports, IP correlation, /24 botnet clustering,
  attack prediction, on-this-day (ANALYTICS modal)
- **IP reputation** — 0-100 score (attacks + vectors + bans + threat-intel) in the IP card
- **External lookups** — AbuseIPDB / VirusTotal / Shodan / GreyNoise (API keys in `[integrations]`)
- **IP context menu** — right-click any IP: intel / block / watch / globe / copy / export
- **Command palette** — recent + pinned actions, saved views (tab + filter + scheme)
- **Bulk block** — block all visible attackers on MikroTik in one call
- **Undo delete** — restore records removed in the DB viewer
- **SIEM export** — ArcSight CEF format; RSS feed (`/feed.xml`)
- **More alert channels** — Slack / Discord / Rocket.Chat / SMTP e-mail / Syslog (RFC 5424)
- **Multi-user** — optional read-only *viewer* account; reverse-proxy auth trust (OIDC)
- **12-factor config** — any value overridable via `SENTINEL_<SECTION>_<KEY>`; `env:VAR` secret refs
- **General API rate-limit**, **rsync offsite backups**, **rotating JSON audit log**
- **Honeypot deception** — optional FTP/Telnet/SMTP/RDP/SMB/VNC/MySQL/Redis fake services with realistic banners, and a
  Minecraft server (port 25565) that answers the server list ping, refuses the login and records what the
  client sends for a few seconds after it (`extra_services = minecraft`)
- **Honeypot in its own service** (package install) — `sentinel-alert-honeypot` runs as an unprivileged user without SSH
  keys, tokens, database or SSH client and only reports events to the web service; see *Honeypot service* below
- **Honeypot session capture** — full session payload, HTTP Basic creds, User-Agent, SSH client banner
- **JA3 fingerprint** — TLS ClientHello fingerprint (spots the same tool/botnet across IPs)
- **Response playbooks** — rules (known_bad/watchlist/protocol/country/min_hits) → actions (block/notify/tag), by a
  form or as JSON, with a dry run over the last 24 hours
- **ML anomaly** — `/api/analytics/anomaly` z-score of last 10 min vs. 7-day baseline
- **Attack network graph** — D3 force graph IP→ISP→country (spots coordinated campaigns)
- **PDF reports** — daily report as PDF via headless Chromium
- **MQTT / Home Assistant** — publishes metrics for HA sensors (`[mqtt]`)
- **OpenSearch / Elasticsearch export** — streams attacks via `_bulk` (`[siem]`)
- **Country names on the globe** — attacking countries labelled with hit counts, toggleable

---

## Requirements

- Python 3.11+ (on RHEL 8/9 the `python3.11` or `python3.12` package)
- `openssh-client`, `nmap` (for the collector and the network scan)
- GeoLite2-City.mmdb (free from MaxMind or DB-IP — place in `data/`)
- GeoLite2-ASN.mmdb (optional — replaces the free DB-IP provider database that comes with Alert; place in `data/`)

---

## Installation

### From the package (recommended)

See [Installation in the README](README.md#installation).

**Firewall (optional).** The installation changes no firewall rules. Port 5056 (web interface) should be reachable only
from your management network; the honeypot ports are meant to face the outside. Sample rules for nftables and firewalld
are in `/usr/share/sentinel-alert/firewall/`; put your own addresses in them and keep a second SSH session open while you
try them.

### From source

```bash
# 1. Clone
git clone https://github.com/foxik0070/sentinel-alert.git
cd sentinel-alert

# 2. Full install: system deps + venv + config + systemd service
sudo ./setup.sh

# — or — install deps only, configure later:
sudo ./setup.sh --deps    # installs system packages + Python venv
sudo ./setup.sh           # configure + install service
```

The setup script:
1. Detects distro (Debian/Ubuntu/RHEL/Fedora) and installs system packages
2. Creates `.venv/` and installs Python dependencies
3. Walks you through interactive configuration
4. Writes `/etc/sentinel/sentinel-alert.conf`
5. Initialises the SQLite database (`data/alerts.db`)
6. Generates an ed25519 SSH key for the fail2ban collector
7. Installs and enables a systemd unit

### Reconfigure

```bash
sudo ./setup.sh --reconf   # overwrite existing config interactively
```

### Uninstall

```bash
sudo ./setup.sh --uninstall   # removes systemd service, keeps config
sudo rm -rf /etc/sentinel     # remove config
```

### Manual / development setup

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
python3 db_init.py
SENTINEL_CONF=/etc/sentinel/sentinel-alert.conf .venv/bin/python app.py
```

---

## Authentication

Everything is behind the login; there is no public globe.

| Role | May |
|---|---|
| not logged in | nothing: the login window and `/healthz` with the state only |
| viewer | see, change nothing |
| admin | also change: block on the router, edit settings, manage services, delete records, see the full configuration, the database and backups |
| API token | read with `GET`, except the configuration, the database and backups |

With TLS (`use_ssl` or `ldaps://`) the server certificate is checked: for a private or self-signed one set
`ca_cert = /path/to/ca.pem` (`verify_tls = false` switches the check off).

Only an assigned role gives access: list the login names in `[ldap] admins` (full access) or `[ldap] viewers`
(read only) and restart. Any other directory account with the right password sees only a page asking it to contact
the superadmin for a role (`role_request_contact`: an e-mail or `https://` URL offered there); it has no session, API
or live feed. `default_role = viewer` lets every directory account read.

Login goes through LDAP (`[ldap]`). The local account from `[auth]` is for emergencies only: it works
only for a request coming straight from localhost (e.g. through an SSH tunnel) and never with the
password `admin`. `setup.sh` takes a password of 12 characters or more and stores only its scrypt hash
(`scrypt:<salt>:<hash>`); a password written in the file as it is keeps working.

Sessions use HMAC-SHA256 signed cookies (7-day TTL); logging out revokes the token, so a copied
cookie stops working too. A `secret` that is not set is generated on the first start and kept in `data/auth-secret`, so a
restart signs nobody out.

---

## Configuration

All settings live in `/etc/sentinel/sentinel-alert.conf` (INI format).

### Reverse proxy

`X-Forwarded-For`, `X-Real-IP` and `X-Forwarded-Proto` are believed from a proxy on the same machine. A proxy on another
machine has to be listed; anybody else's headers are ignored.

```ini
[server]
# addresses or networks, comma-separated
trusted_proxies = 192.0.2.10, 198.51.100.0/28
```

The live websocket and requests that change something (with a login) are accepted only from a page of this site. The
proxy should pass `Host` or `X-Forwarded-Host`; if it cannot, list the public address. For the websocket this is
needed in every browser: Chrome sends no `Sec-Fetch-Site` there, so `Origin` is compared with `Host`.

```ini
[server]
allowed_origins = https://alert.example.org
```

2FA protects the local account; switched on in the web UI it is asked also from administrators who sign in with an LDAP
password (`totp_ldap`). Where it was on before 2026.12.085 the LDAP part stays off until you set it. A sign-in from
Sentinel is verified by Sentinel, including its 2FA.

2FA and the API token set in the web UI are stored in `ui-settings.conf` in the data directory and take precedence over
`[auth] totp_secret` / `api_token` of the configuration file.

The login header of `trust_proxy_header` and the emergency local account stay limited to this machine.

#### Example: a second port of Sentinel's host name, with single sign-on

nginx on the machine where Alert runs, serving it as `https://sentinel.example.org:8443` with Sentinel's certificate:

```nginx
server {
    listen 8443 ssl;
    server_name sentinel.example.org;
    ssl_certificate     /etc/nginx/tls/sentinel.example.org.crt;
    ssl_certificate_key /etc/nginx/tls/sentinel.example.org.key;

    location / {
        proxy_pass http://127.0.0.1:5056;
        proxy_set_header Host              $http_host;   # with the port: the websocket's Origin is compared with it
        proxy_set_header X-Forwarded-Host  $http_host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-User  "";           # never passed on from the browser

        # the live websocket
        proxy_http_version 1.1;
        proxy_set_header Upgrade    $http_upgrade;
        proxy_set_header Connection $http_connection;
        proxy_read_timeout 1h;
    }
}
```

`/etc/sentinel/sentinel-alert.conf`:

```ini
[server]
# only the proxy reaches the web interface; keep the old value if something else connects to the port directly
# (a router fetching its block list, Sentinel on another machine)
host = 127.0.0.1
# only for a proxy on another machine (the one on this machine is always believed)
# trusted_proxies = 192.0.2.10

[sso]
enabled = true
secret  = <random string of 32+ characters, the same as in Sentinel>
```

Sentinel's `config.yaml`:

```yaml
alert_url: "https://sentinel.example.org:8443"
sso:
  enabled: true
  secret: "<the same string as in Alert>"
```

`trust_proxy_header` stays empty: this sign-on does not use it. A proxy with its own single sign-on that does must set
that header itself, to the user it has verified, in place of the empty value above. Browsers keep cookies per host name,
not per port, so Sentinel and Alert receive each other's session cookie: use this only where both are equally trusted.
The local account of `[auth]` does not work through a proxy; sign in from Sentinel or with LDAP.
An administrator signed in from Sentinel stays signed in for 8 hours; Sentinel can end the sessions of an account at once
with a signed request to `POST /api/sso/revoke`.

The same secret lets the phone application of Sentinel show the globe (`/sso/globe`, `/embed/globe`). That session has its
own cookie for this path only, lasts 30 minutes and only reads the globe, whatever the role of the person. The numbers beside the
globe are read by Sentinel itself (`/api/phone/<name>`, `service_token` of `[mikrotik]`). For the wall display of Sentinel
there are also `places` (country code, rounded position and count of the last 24 hours) and `services` (name, state and
uptime of the watched services); neither holds an address.

### Honeypot service

With the package, the listeners run as `sentinel-alert-honeypot.service` (user of the same name). It gets only the
`[honeypot]` section (without the decoy secret) and sends finished sessions to `sentinel-alert` over
`/run/sentinel-alert-ipc/events.sock`. The web service treats them as untrusted: public source address only, the port
from its own configuration, limited size and rate. It is stopped and restarted together with `sentinel-alert`.
No honeypot at all: `[honeypot] enabled = false` and restart `sentinel-alert`. No port is opened, the honeypot's
service ends (inactive, not failed, no restarts) and silence is not reported. The default is `true`.

Settings of the listeners have to be in the configuration file (`SENTINEL_HONEYPOT_*` variables set on the web service
do not reach the honeypot's service). Its log: `journalctl -u sentinel-alert-honeypot`.

A host that took over the honeypot could still report invented source addresses, which auto-block may then block on the
router (networks in `auto_block_ignore` and protected addresses stay safe).

Back to one process: put `split = false` into `[honeypot]` and reinstall the package (`apt install --reinstall sentinel-alert` or
`dnf reinstall sentinel-alert`).

### Lure and the richer decoy game

`[honeypot] lure = true` (default `false`; needs `maze`) changes what the `maze_share` addresses of the SSH trap see; the
control group and the notice experiment are untouched.

- After the first reconnaissance command of a connection (`cd`, `uname`, `echo`, `id`, a read of `/proc`, ...) one line
  points at `/root/README-recovery.txt`. A command-only session gets it on stderr, so the output of the command stays
  as it was; an interactive shell shows a motd line after the login, and `cat /etc/motd` has it too.
- `cd`, `echo` and `uname` with flags answer plausibly instead of `command not found`. Still nothing is executed.
- The game has four vaults with an exit and an endless fifth one, a story, notes and clues (`recover read`, `story`,
  `status`, `hint`), over SSH and on `/recover`. The mail pages of the web maze carry the same notes. Memory limits are
  those of the basic game.

It changes what attackers see, so switch it on only between measurements.

### Fake graphics cards

`[honeypot] fake_gpu = true` (default `false`, independent of `lure`) makes every session of the SSH trap see a machine
with two idle GeForce RTX 4090 (driver 550.120, CUDA 12.4): `nvidia-smi` (also `-L` and `--query-gpu=... --format=csv`),
`lspci`, `/proc/driver/nvidia/`, and 32 threads and 128 GB in `nproc`, `free`, `lscpu` and `/proc`, also behind `grep`,
`wc -l` and `head`. `/root/training` holds invented file names; for the addresses of the decoy game its notes point at
`/root/recover`. All of it is fixed text: nothing runs, computes or can be downloaded. It changes what both groups of a
running measurement see, so switch it on only between measurements.

### Web maze

`[honeypot] web_maze = true` (default `false`) puts an invented company on the HTTP honeypot, on paths of the same port:
website and staff tools (`/`, `/staff`), partner API with a guest token (`/api/v1/guest`), source hosting (`/git`),
build server (`/ci`), object storage (`/storage`), vault (`/vault`), staff directory (`/people`), mail archive (`/mail`).
It is meant for AI attack agents and scripts: every page leaks a credential and the way to two other services, without
end. There is no prize and no shell; nothing is executed or fetched, nothing of a request appears in an answer. Private
addresses are not answered, as elsewhere in the honeypot. Other paths answer as before, `/recover` too.

- Pages are computed from a secret Alert keeps (`auth-secret` in the data directory of the process that listens; the
  honeypot's own service has its own one). Nothing is stored per page.
- Memory: one record per source, at most 2000, forgotten after 6 hours of silence (about 2 MB when full). One source gets
  60 pages a minute, then `429`. An answer is at most 4 kB.
- A credential carries, masked and signed, the address it was given to. Used from another address it links the two.
- Alert stores one attack per source and visit and updates its text (`web_maze=depth …`); the address detail and the live
  log show how deep the source got. The exported blocklist counts it as one hit.
- Automatic blocking counts every request, as without the maze. `web_maze_hold = <minutes>` (at most 1440, default 0)
  delays the block for a source that asked for a page of the maze: it is sent when the time is up. A waiting block is kept in the
  database and survives a restart of the web service. Playbook rules and fail2ban bans do not wait.

### Traps in detail

User menu → Traps in detail. Tabs: overview (totals, change against the previous period, records over time, each trap,
how far the sources got, day × hour), flow (country → trap → furthest step → outcome), top values, sources (with CSV)
and games and experiments. A source opens its timeline. Filters: period (1, 7, 30, 90 days, within the retention) and
trap. The view only reads the database.

API: `/api/traps/overview?days=&trap=`, `/api/traps/sources?days=&trap=&page=&all=1`, `/api/traps/source?ip=&days=&page=`.
Names, passwords, commands, paths and texts of attackers are in the answers for administrators only. For Sentinel
Commander the same is at `/api/phone/traps-overview`, `traps-sources` and `traps-source` with the service token;
`raw=1` adds what was typed, Sentinel sends it for its own administrators.

### Trap evaluation

User menu → Trap evaluation (Sentinel's application: `/api/phone/trap-eval?days=1|7|30|90`). It only reads the records.

- Classes of SSH sessions with commands, in this order: `echo ai-agent` = AI agent; the same shape of commands from 3
  addresses or an unmistakable script (SSH key, download, busybox probe, search for texts written for AI) = script; a
  unique session with two signs (comments, headings, narrated steps, fallbacks) = likely AI agent; with a typo or two
  interactive commands = likely human; else unknown. These are guesses: keystrokes are not timed.
- Notice experiment: both groups, the first session of every address, Fisher's exact test, `echo ai-agent`. Start:
  the field on the page, else `[honeypot] notice_since = 2026-12-27T13:25`, else the time a changed notice text was first
  seen at start (`notice_since.json` in the data directory), else all records.
- Decoy game: addresses that found it and played, levels, moves.
- At most the newest 300000 SSH records are read; a result is kept for 5 minutes.

### Services, sign-ins and checks

- A service can have its own check interval (minutes) and number of failures before the alert (default 3), depend on
  another service (when that one is down, only it is reported) and have maintenance windows (`sun 03:00-04:00`,
  `2027-01-05 22:00-23:00`, separated by `;`) in which failures are not reported.
- Settings → System lists the active sign-ins; each can be ended.
- `selfcheck_cli.py --check` checks configuration, data directory and database without starting the service.
- Settings → System → transfer of settings: playbooks, watchlist, services and device settings in one file, without
  passwords, tokens and keys. Importing replaces playbooks, services and device settings and adds watched addresses.

### What the packaged service may write

The unit runs with `ProtectSystem=strict`: the filesystem is read-only except `/var/lib/sentinel-alert` (database,
reports, backups, UI settings, `known_hosts`, block queue), `/etc/sentinel`, its runtime directories and the honeypot
event socket; `/tmp` is private and home directories are read-only.

A `[db] backup_dir` outside the data directory (absolute path, existing) gets the drop-in
`30-package-backup-dir.conf` when the package is installed or upgraded. After changing the setting, reinstall the package
or add it yourself with `systemctl edit sentinel-alert`, then `systemctl restart sentinel-alert`:

```ini
[Service]
ReadWritePaths=/srv/alert-backup
```

The same applies to any other place you make it write to (another `data_dir` set through the unit's environment, a local
`backup_rsync_target`). A directory it cannot write is reported in the live log and as a finding in Sentinel.

```ini
[paths]
# Runtime data: attack DB, inventories, settings, backups, GeoIP. Default is
# data/ next to the code. When installed from a package the code lives in /opt
# and every upgrade rewrites it, so the data belongs elsewhere.
data_dir = /var/lib/sentinel-alert

[auth]
# Emergency local account, only from this machine and never with the password admin; people log in with LDAP
username = admin
password = admin
# HMAC secret for session tokens — leave blank to generate it once and keep it in the data directory
secret   =
# 2FA (TOTP) — managed from Settings; blank = disabled
totp_secret =
# ask administrators who sign in with an LDAP password for the code too (all share the one secret)
# totp_ldap = true
# Read-only API token — managed from Settings; blank = disabled
api_token   =

[threat]
# Import public threat-intel blocklists (blocklist.de / Spamhaus / FireHOL)
intel_enabled   = false
# Auto-block known-bad IPs on MikroTik (needs mikrotik.auto_block)
intel_autoblock = false

[alerts]
# Slack / Discord webhooks (alongside ntfy / Telegram)
slack_webhook   =
discord_webhook =

[mode]
# Deployment mode: "home" (default) or "work"
# In work mode: Proxy Monitor, Network Map and Settings
# tabs are hidden; the USERS panel replaces Local Network.
type     = home
# Path to a file of blocked IPs (one per line, # comments allowed).
# These are visualized as attack arcs on the globe exactly like fail2ban bans.
ips_file =
# Path to a CSV file listing known users (name,dept,ip,note).
# Shown in the USERS panel when authenticated.
who_file =

[server]
host     = 0.0.0.0
port     = 5056

[home]
# Geographic coordinates of this installation (0 = auto-detect from public IP)
lat      = 0
lon      = 0
# Uncomment to pin your public IP:
#ip      = 203.0.113.10
# false = never ask api.ipify.org / ifconfig.co for the public IP at start (with `ip` set they are not asked anyway).
# Without `ip` the address, country and ISP then stay empty, so set lat and lon.
# lookup = false

[sentinel]
# Severity of ordinary honeypot hits sent to Sentinel. The honeypot is
# exposed precisely so that scanners hit it — as "high" it drowns out
# real problems. A hit whose text has a typical command in it or is longer
# than 200 characters gets notable_severity.
hit_severity     = low
notable_severity = medium
# Central Sentinel server — leave url blank to disable
url      = https://sentinel.example.org/api/v1/agent/ingest
token    = <64-char-token>
hostname = my-node
# self-signed Sentinel server CA
# ca_bundle = /etc/sentinel/tls/sentinel.crt

[honeypot]
# false = no honeypot: no port is opened
# enabled   = true
# Ports the fake services listen on (ports below 1024 need the package's units, or root)
ssh_port  = 2222
http_port = 8080
# SSH trap: real handshake + emulated shell that records typed commands (never executed). Needs asyncssh.
# ssh_capture = true
# more fake services on their usual ports: ftp,telnet,smtp,rdp,smb,vnc,mysql,redis,minecraft
# extra_services =

[collector]
# SSH-based fail2ban polling
# false = no remote host is contacted over SSH (fail2ban, logged-in users)
enabled       = true
ssh_user      = root
hosts_file    = /etc/hosts
# Explicit hosts to poll (comma-separated). Empty = auto-discover from hosts_file.
monitor_hosts =

[proxy]
# Remote proxy running sniproxy — logs read via SSH
# Leave server blank to hide the Proxy Monitor tab
server    = 192.0.2.20
ssh_user  = root
log_files = /var/log/sniproxy/https_access.log,/var/log/sniproxy/http_access.log

[scanner]
# ARP-based LAN scanning — enables the Network Map tab
enabled = false
# SSH key used to scan hosts. Default: conf/id_ed25519 next to the code, which
# only makes sense when running from a git checkout — an installed package
# would keep the key in /opt beside the code.
ssh_key = /etc/sentinel/sentinel-alert/id_ed25519

[threat]
# File with one blocked IP per line — visualized on the globe as fail2ban arcs
blocks_ips_file =

[mikrotik]
# MikroTik router integration (HOME instance only) — address lists, firewall
# rules, manual + automatic blocking. Leave host blank to disable.
host       = 192.0.2.1
# A dedicated router account limited to ssh, read and write - never admin.
ssh_user   = sentinel-user
# own router key; default: [scanner] ssh_key
# ssh_key = /etc/sentinel/sentinel-alert/id_router
# Auto-block attackers: fail2ban ban → immediately, honeypot/proxy attack
# → after auto_block_threshold hits from the same IP within 24 hours. A honeypot attacker stays blocked for
# honeypot_block_days (365), the others for 1 week.
auto_block           = false
auto_block_threshold = 3
# Block time (seconds, 60-86400) when only sessions a web page could cause in a visitor's browser came from the address.
# short_block_seconds = 3600
# Escalating blocks: an address that returns after its block expired is blocked longer (last step repeats). Empty = 1 week.
# escalation = 1d,1w,4w
# false = no SSH to the router: it fetches its blocks itself (needs `[feed] router = true`, see the documentation).
# push = true
# Token Sentinel uses to block / unblock on the router (header X-Service-Token).
# Public addresses only; auto_block_ignore applies. Empty = disabled.
service_token =

[pihole]
# PiHole instances (HOME instance only) — comma-separated hosts, one primary
hosts    = 192.0.2.5,192.0.2.6
primary  = 192.0.2.5
password =

[ui]
# Language of push notifications and scheduled reports: cs (default) or en.
# The web interface has its own CS/EN switch in the header.
language       = cs

[alerts]
# Push notifications: new LAN device, device offline, watchlist hit
enabled        = false
# ntfy topic URL, e.g. https://ntfy.sh/my-sentinel-topic
ntfy_url       =
# Or a Telegram bot:
telegram_token =
telegram_chat  =
# e.g. 22:00-07:00 or "sat,sun 04:00-05:00", separated by ";": only critical messages are sent, the rest in one
# summary afterwards
quiet_hours    =
# What a channel takes (also telegram_only, slack_only, discord_only, rocketchat_only, email_only, syslog_only):
# any of critical, service, attack, network, system; empty = everything
ntfy_only      =

[db]
# Retention for attacks + ban history (daily prune at 04:30 + VACUUM)
retention_days = 90
# Optional offsite backup target (rsync over SSH); empty = local only
backup_rsync_target =
# Public key of age (age1...): backups are encrypted for it and also hold this file and the keys; empty = plain copies.
# `backup_cli.py --new-key` makes the pair, `--check` and `--restore` need the private key, which stays with you.
backup_public_key =

[geoip]
# MaxMind license key, used only by setup.sh to download the GeoLite2 databases
license_key =
# Monthly refresh of the free DB-IP provider database (download.db-ip.com). Only when data/dbip-asn.mmdb is there and
# GeoLite2-ASN.mmdb is not; false = never download it
asn_refresh = true
# The same for the city database, when data/GeoLite2-City.mmdb is the one from DB-IP (about 60 MB); follows asn_refresh when missing
city_refresh = true

[integrations]
# External IP lookup services (blank = disabled). Shown on-demand in the IP card.
abuseipdb_key  =
virustotal_key =
shodan_key     =
greynoise_key  =
# MISP threat-intel feed (imported alongside blocklist.de/Spamhaus/FireHOL)
misp_url =
misp_key =

[siem]
# Stream attacks to OpenSearch/Elasticsearch via _bulk (blank url = disabled)
url      =
index    = sentinel-attacks
user     =
password =

[mqtt]
# Publish metrics to an MQTT broker for Home Assistant (blank host = disabled)
host     =
port     = 1883
user     =
password =
prefix   = sentinel
# TLS to the broker (usually port 8883); ca_bundle = the broker's certificate authority, empty = the system ones
tls      = false
ca_bundle =
```

Response playbooks are edited in the UI (command palette → *Response playbooks*)
and stored in `data/playbooks.json`; events from the inbound webhook never run `block`. Saving checks the rules: keys `name`, `enabled`, `match`
(`known_bad`, `watchlist`, `protocol`, `country`, `min_hits`), `actions` (`block`, `notify`, `tag`), at most 100 rules;
a broken rule in the file is skipped and reported in the service log. With `[honeypot] decoy_secret`
set, unsigned decoy tokens are ignored unless `decoy_accept_unsigned = true`. `[honeypot] extra_services` also enables
session capture + JA3 fingerprinting on those listeners.

Extra `[auth]` keys: `webhook_token` (own token of the webhook; while empty the read-only API token writes there too),
`viewer_username` / `viewer_password` (read-only account),
`trust_proxy_header` (trust reverse-proxy auth header, e.g. `X-Forwarded-User`),
`api_rate_limit` (req/min per IP; 0 = off). `[honeypot] extra_services` enables extra
deception listeners (`ftp,telnet,smtp,rdp,smb,vnc,mysql,redis,minecraft`). `[alerts]` adds `rocketchat_webhook`,
`smtp_*` (the server's certificate is checked; `smtp_ca` = PEM of an own CA, port 465 = TLS from the start), `syslog_*`. Any value may be overridden with an env var
`SENTINEL_<SECTION>_<KEY>`, or point to a secret with `env:VARNAME`.

`[db] audit_retention_days` (365; 0 = for ever) limits the age of the audit log, records of unblocks stay.

**Alerts and exceptions.** The settings window sends a test message through every channel and shows the last result of each
(`POST /api/alerts/test`, `GET /api/alerts/status`). A watched service pushes after three failed checks in a row, when it is back
and when its certificate has under 14 days (switch per service). A port never seen before on a known device pushes and is sent to
Sentinel (the device's "new device" switch silences it). "Never block" on the MikroTik tab keeps addresses in
`data/never_block.json` (`GET /api/mikrotik/exceptions`, `DELETE /api/mikrotik/exceptions/{ip}`); `auto_block_ignore` still applies.

**Further keys**

| Section | Keys |
|---|---|
| `[server]` | `ssl_cert`, `ssl_key` (both set = HTTPS; `sentinel-alert-tls` makes a certificate) |
| `[ldap]` | `user_login_attr` (`uid`; `sAMAccountName` for AD) |
| `[mode]` | `cluster_order` (work mode: order of the groups of logged-in users) |
| `[honeypot]` | `maze` (`true`), `maze_share` (50 %, the decoy game in the SSH trap), `notice`, `notice_share` (50 %, a text shown to part of the SSH trap sessions), `notice_since` (start of that measurement), `lure` (off), `fake_gpu` (off), `web_maze` (off), `web_maze_hold` (0 minutes) |
| `[collector]` | `exclude_hosts` |
| `[mikrotik]` | `honeypot_block_days` (365), `geo_block_countries`, `geo_block_asns`, `geo_allow_countries`, `geo_allow_asns` |
| `[sentinel]` | `public_url` (address of the Sentinel web as the browser sees it) |
| `[feed]` | `enabled` (off: blocklist for others), `router` (off), `ttl_days` (30), `min_hits` (3), `min_services` (2), `rate_per_min` (30), `cache_seconds` (300) |

Config is read at startup. After editing, restart the service:

```bash
sudo systemctl restart sentinel-alert
```

---

## Work Mode

Work mode adapts the dashboard for office deployments where LAN scanning and security auditing are not available or not needed.

### Enable

```ini
[mode]
type     = work
ips_file = /etc/sentinel/blocked.txt
who_file = /etc/sentinel/users.csv
```

### UI differences

| Feature | Home mode | Work mode |
|---------|-----------|-----------|
| Threat Map (globe) | auth required | auth required |
| SYSTEM LOGS panel | auth required | auth required |
| **LOCAL NETWORK panel** | auth required | **hidden** |
| **USERS panel** | hidden | auth required |
| Proxy Monitor tab | auth + config | **hidden** |
| Network Map tab | auth + config | **hidden** |
| Settings tab | auth required | **hidden** |

### IPS file format

One IP address per line. Lines starting with `#` are ignored. The IPs are geo-resolved and visualised on the globe exactly like fail2ban bans (attack arcs, country coloring, attack cards).

```
# Blocklist for office network
203.0.113.4
203.0.113.8
# Another block
198.51.100.40
```

### WHO file format

CSV with a header row. Fields: `name,dept,ip,note`.

```csv
name,dept,ip,note
Alice Smith,Engineering,192.0.2.10,workstation
Bob Jones,Marketing,192.0.2.11,laptop
```

All fields except `name` are optional. The USERS panel shows a searchable table of all entries.

### Data flow

- Logged-in users and bans can also be written by external collectors (e.g. systemd timers) straight
  into the `active_users` and `ban_history` tables; the built-in `who` collector is disabled in work
  mode so it does not delete their data.
- The database runs in WAL mode, so such writers and the dashboard do not block each other.
- TOP COUNTRIES is computed from the ban history (work mode has no honeypot, the `attacks` table stays empty).

---

## GeoIP databases

Required for geographic attack visualization:

```bash
# Download from maxmind.com (free account required)
# Place both files in data/
data/GeoLite2-City.mmdb   # required — country, coordinates
data/GeoLite2-ASN.mmdb    # optional — ISP / org name
```

Without a MaxMind account the free DB-IP Lite databases (City and ASN, monthly, CC BY 4.0, `download.db-ip.com/free/`) work under the same file names; their licence requires the attribution *IP Geolocation by DB-IP* (https://db-ip.com). Alert reports a finding when the City file is missing or either file is older than 60 days.

The DB-IP provider database `data/dbip-asn.mmdb` comes with Alert and is used when `GeoLite2-ASN.mmdb` is missing. Alert then keeps it current by itself: once a new month is out it downloads the file over HTTPS (about 5 MB), checks it and starts using it without a restart. It looks at most once a day, sends nothing about the installation, and keeps the old file when anything fails; without internet access that is one line in the log. `[geoip] asn_refresh = false` turns the refresh off. The City database is refreshed the same way when `data/GeoLite2-City.mmdb` holds the one from DB-IP (about 60 MB a month, `[geoip] city_refresh`); files from MaxMind are never touched. The attribution is shown under the globe.

Without `GeoLite2-City.mmdb` the globe will not display attacks, and without `GeoLite2-ASN.mmdb` the ISP shows as "Unknown". All lookups are local — no IP address is sent to a third party. Existing records with missing data are filled in from the databases by a background task on startup.

---

## SSH key setup

The collector and sniproxy reader use `conf/id_ed25519` (generated by setup.sh).

```bash
# Distribute public key to all monitored hosts:
ssh-copy-id -i conf/id_ed25519.pub root@<HOST>

# Test connection:
ssh -i conf/id_ed25519 root@<HOST> 'fail2ban-client status'
```

---

## Threat Map — Globe

| Control | Action |
|---------|--------|
| Drag | Rotate globe |
| Scroll | Zoom |
| Click arc or point | Show attack card (IP, country, ISP, port/protocol) |
| Click country (polygon) | Centre globe on that country |
| Click row in Top Countries | Centre globe on that country |
| `⟳ ROT` button | Toggle auto-rotation on/off |
| `⛶` button | Panel fullscreen |
| `⧉` button | Open globe solo in new tab (`/?solo=globe`) |

Country polygons are colored:
- **Red fill + red border** — countries from which attacks were detected (fill intensity scales with hit count)
- **Green fill + green border** — no attacks detected

Attack arcs use age-based coloring (bright and thick when fresh, fading over 24 h). Each new attack triggers a 3-wave shockwave ring at the origin and a 2-wave shield-hit ring at home.

---

## Security Center moved

The host security matrix (operating system and its end of support, firewall, fail2ban, SSH, vulnerabilities) is the **Security Center of Sentinel** now: the agents on the machines send the data, and Sentinel judges it and opens findings. This application no longer scans hosts over SSH, serves `/api/fsc/*` or sends the Home Assistant alerts for it.

---

## Proxy Monitor

Reads sniproxy access logs from a remote server via SSH every 5 seconds:

- Live TX/RX throughput (KB/s)
- Top domains by data transfer
- Top clients by data transfer
- Live connection feed

---

## Network Map

Interactive D3.js force-directed topology.

**Node types** and shapes:

| Type | Shape | Color | Notes |
|------|-------|-------|-------|
| host | circle | green stroke | fill = online/offline state |
| lxc / qemu | circle | purple / blue | virtual machines |
| nas / server / rpi | circle | yellow / green / red | |
| mobile / pc / iot | circle | light green / grey / cyan | |
| printer / other | circle | orange / dark orange | |
| switch / router / ap | rectangle | blue | network equipment |
| tv | rectangle | orange | TV/media device |
| network | rectangle | dark green | network segment |
| cloud | pill shape | dark | ISP gateway node (auto-created) |

**Link types:** ethernet (green), wifi (blue dashed), virtual/Proxmox (orange)

**Device settings** (click any device):
- Type, connection type, hostname alias
- ISP Gateway flag (router only) — shows yellow glow + cloud node
- Online/offline notifications → forwarded to Sentinel Bridge
- LXC / QEMU flag

**AUTO button** — re-seeds force layout to compact positions.

**SAVE** — persists topology to `data/topo.json`.

---

## Services (Uptime Monitor)

Available in **home mode only**. Monitors availability and health of services in your network and on the internet.

### Monitor types

| Type | What it checks |
|------|----------------|
| **HTTP / HTTPS** | GET or POST request — status code, optional text match, response time, SSL cert validity/expiry/issuer |
| **TCP** | TCP connect to host:port — confirms port is open |
| **Ping** | ICMP ping — basic IP reachability |
| **DNS** | Resolves a domain — optionally against a specific DNS server |
| **Heartbeat** | Reverse monitoring — your script POSTs to `/api/heartbeat/{id}`, alert fires if no ping arrives within interval |

### Display columns

`NAME | TYPE | TARGET | STATUS | RESP | 24H uptime | 30D uptime | SSL/INFO | HISTORY (sparkline) | actions`

- **Status** — `● UP` / `✖ DOWN` / `‖ PAUSED` with HTTP status code where applicable
- **RESP** — response time (green < 200 ms, yellow < 800 ms, red ≥ 800 ms)
- **24H / 30D** — uptime percentage from check history
- **HISTORY** — mini SVG sparkline: green bar = up, red = down, height = response time
- **SSL** — cert validity + expiry date + days remaining + issuer (HTTPS only)

### Interval

Global check interval (1–60 min) saved in `data/svc_settings.json`. Change in the INTERVAL dropdown.

### Sentinel Bridge notifications

When a service changes state (up→down or down→up, also when it changed while Alert was off), the event is forwarded to the configured Sentinel server (`plugin: service_monitor`).

### Heartbeat URL

After adding a heartbeat service, call its URL from a cron job or script:

```bash
curl -X POST -H "X-Heartbeat-Token: <token>" https://alert.example.org/api/heartbeat/<id>
# the token is shown to admins in the service detail
```

A restart of Alert does not lose the last report: the stored checks know its age. When a report may have been lost while Alert was off, the service gets one more period (1.5 × its interval, counted from the start) before it is reported as down.

### Pausing a service

Set `"enabled": false` for the service in `services.json` (in the data directory). It stays in the list as **PAUSED**, but it is not checked, not counted and not announced. A restart is not needed.

### API

| Method | Path | Description |
|--------|------|-------------|
| GET | `/api/services` | List all services with last status, uptime, sparkline |
| POST | `/api/services` | Add a service |
| PUT | `/api/services/{id}` | Change a service (history, token and pause stay) |
| POST | `/api/services/{id}/enabled` | Pause or resume its checks (`{"enabled": false}`) |
| DELETE | `/api/services/{id}` | Remove a service |
| POST | `/api/services/check` | Manual check — all services |
| POST | `/api/services/{id}/check` | Manual check — single service (409 when paused) |
| GET | `/api/services/settings` | Get check interval |
| POST | `/api/services/settings` | Set check interval (`{"interval_min": 5}`) |
| POST | `/api/heartbeat/{id}` | Receive heartbeat ping (header `X-Heartbeat-Token`) |

### Code layout

- `app.py` — application creation, lifespan (startup/shutdown), middleware, router inclusion
- `app_core.py` — shared state and helpers (tokens, request auth, audit log, DB query helper)
- `runtime.py` — background pieces started from the lifespan (event broadcaster, heartbeat, self-test)
- `service_checks.py` — service monitoring backend (checks, storage, background loop)
- `routes/` — one `APIRouter` module per area (`auth`, `public`, `devices`, `attacks`, `webhook`, `live`,
  `data`, `sniproxy`, `firewall`, `intel`, `analytics`, `reports`, `services`)

## Data files

| Path | Description |
|------|-------------|
| `data/services.json` | Service config + last check result |
| `data/svc_settings.json` | Global interval setting |
| `data/alerts.db` table `service_checks` | Check history (30 days retained) |

---

## Database Viewer

Open via **⊞ DB** button (requires login). Supports:

- Tables: **ATTACKS**, **BAN HISTORY**, **DEVICES**
- Fulltext search (debounced)
- Checkbox row selection + "Select all"
- Paginated (100 rows/page)
- `DELETE SELECTED` — with confirmation dialog

---

## API reference

*login* = any signed-in person or, for `GET`, the API token; *admin* = administrators only.

| Method | Path | Auth | Description |
|--------|------|:----:|-------------|
| GET | `/api/config` | login | Feature flags, home geo, sentinel status |
| GET | `/api/auth/status` | no | `{ authenticated: bool }` |
| POST | `/api/login` | no | `{ username, password }` → sets cookie |
| POST | `/api/logout` | no | Clears session cookie |
| GET | `/api/status` | login | System health — GeoIP, modules, DB stats |
| GET | `/api/config/full` | admin | Full INI config as JSON |
| POST | `/api/config/update` | admin | Update config file |
| GET | `/api/config/export` | admin | Download the `.conf` file without secret values |
| GET | `/api/who` | login | Work mode user list (from WHO file) |
| GET | `/api/devices` | login | LAN devices |
| GET | `/api/attacks` | login | Recent honeypot attacks |
| GET | `/api/bans` | login | fail2ban ban history |
| GET | `/api/stats/countries` | login | Country hit counts |
| GET | `/api/blocklist` | login | Blocked IPs with geo data |
| GET | `/api/db/{table}` | admin | Browse DB table (attacks/ban_history/devices) |
| DELETE | `/api/db/{table}` | admin | Delete records by PK list |
| GET | `/api/report/data` | login | Aggregate data for report generation |
| GET | `/api/topo-data` | login | Network topology |
| POST | `/api/topo-data` | admin | Save topology |
| GET | `/api/network/settings` | login | Host notification settings |
| POST | `/api/network/settings` | admin | Update host notification settings |
| GET | `/api/sniproxy/data` | login | Proxy monitor metrics |
| GET | `/api/services` | login | Service monitor list (with uptime + sparkline) |
| POST | `/api/services` | admin | Add monitored service |
| PUT | `/api/services/{id}` | admin | Change a service (history, token and pause stay) |
| POST | `/api/services/{id}/enabled` | admin | Pause or resume its checks (`{"enabled": false}`) |
| DELETE | `/api/services/{id}` | admin | Remove service |
| POST | `/api/services/check` | admin | Manual check — all services |
| POST | `/api/services/{id}/check` | admin | Manual check — single service (409 when paused) |
| GET | `/api/services/settings` | login | Get check interval |
| POST | `/api/services/settings` | admin | Set check interval |
| POST | `/api/heartbeat/{id}` | token of the service | Receive heartbeat ping |
| GET | `/api/watchlist` | login | Watchlist entries (IP / prefix / CIDR) |
| POST | `/api/watchlist` | admin | Add entry `{"ip": "203.0.113.4"}` |
| DELETE | `/api/watchlist/{entry}` | admin | Remove entry |
| GET | `/api/ip/{ip}/intel` | login | IP intelligence — GeoIP, ASN, attack/ban history |
| GET | `/api/stats/trends?days=30` | login | Attacks per day per vector + period comparison |
| GET | `/api/reports` | login | List generated daily reports |
| GET | `/api/reports/{name}` | login | Serve a daily HTML report |
| POST | `/api/reports/generate` | admin | Generate today's report now |
| GET | `/api/mikrotik/data` | login | MikroTik address lists + firewall rules |
| POST | `/api/mikrotik/block` | admin | Block IP on MikroTik |
| POST | `/api/mikrotik/unblock` | admin | Remove IP from address list |
| GET | `/api/pihole/data` | login | PiHole instance stats |
| GET | `/healthz` | no (state only) | Health check — DB, modules, uptime |
| GET | `/api/stats/summary` | login | Dashboard summary — today vs. yesterday, top vector, hot zone |
| GET | `/api/export/{table}` | admin | Export table to CSV/JSON (`fmt`, optional `ip` filter) |
| GET | `/metrics` | login | Prometheus metrics exposition |
| POST | `/api/backup` | admin | Download a consistent SQLite backup |
| GET | `/api/2fa/status` | login | Whether TOTP 2FA is enabled |
| POST | `/api/2fa/setup` `enable` `disable` | admin | TOTP setup / confirm / disable |
| GET/POST | `/api/token`, `/api/token/generate\|revoke` | admin | Read-only API token management |
| GET | `/api/threatintel/status` | login | Threat-intel feed status |
| GET | `/api/stats/asn` | login | Top attacking ISP/ASN networks |
| GET | `/api/geoblock/preview` | login | Impact of blocking selected countries |
| POST | `/api/geoblock/apply` | admin | Block attacking IPs from countries on MikroTik |
| GET | `/api/fail2ban/jails` | login | Fail2ban jails across hosts |
| POST | `/api/fail2ban/unban` | admin | Unban an IP from a jail |
| POST | `/api/webhook` | token in `X-API-Token` | Ingest an external event |
| POST | `/api/webhook/{token}` | token in the path | The same, for callers that cannot set a header |
| WS | `/ws/live` | login | Live event stream |
| GET | `/api/ioc?days=30&format=json` | login | What the honeypot saw: addresses, JA3, captured commands (`json` or `csv`) |
| GET/POST/DELETE | `/api/feed/tokens` | admin | Keys of the blocklist feed |
| GET | `/feed/blocklist.txt`, `.csv`, `.json`, `/feed/fail2ban.txt` | feed key | Blocklist of the honeypot (`[feed] enabled`) |
| GET | `/feed/router`, `/feed/router/version`, `/feed/router/ack` | router key | The router fetches its blocks (`[feed] router`) |
| GET | `/api/mikrotik/blocked` | login or service token | Alert's own record of blocks |
| POST | `/api/mikrotik/block-batch`, `/api/mikrotik/rule/toggle` | admin | Bulk block, switch a router rule |
| POST | `/api/mikrotik/restore` | service token | Sentinel puts back blocks that are missing (only with `push = false`) |
| GET | `/api/phone/places`, `/api/phone/services` | service token | Attack places and watched services for Sentinel (no addresses) |

---

## Data files

| Path | Description |
|------|-------------|
| `data/alerts.db` | SQLite — attacks, bans, devices, service_checks |
| `data/topo.json` | Network topology |
| `data/net_settings.json` | Network Map device settings |
| `data/services.json` | Service Monitor config + last results |
| `data/svc_settings.json` | Service Monitor check interval |
| `data/sniproxy_stats.json` | Proxy monitor persisted stats |
| `data/domains.json` | Legacy (migrated to services.json on first start) |
| `data/GeoLite2-City.mmdb` | GeoIP city database (required) |
| `data/GeoLite2-ASN.mmdb` | GeoIP ASN/ISP database (optional) |
| `data/dbip-asn.mmdb` | Free DB-IP ASN database, used when the GeoLite2 one is missing; refreshed monthly |
| `data/dbip-asn.state` | Month of the installed DB-IP database; its time is that of the last check |
| `conf/id_ed25519` | SSH private key for remote access |
| `/etc/sentinel/sentinel-alert.conf` | Main configuration |

---

## Logs & diagnostics

```bash
# Live logs
journalctl -u sentinel-alert -f

# Last 100 lines
journalctl -u sentinel-alert -n 100 --no-pager

# Service status
systemctl status sentinel-alert

# Restart
sudo systemctl restart sentinel-alert
```

System logs are also visible in the dashboard **SYSTEM LOGS** panel (requires login).

## License

[PolyForm Noncommercial 1.0.0](LICENSE). You may use, study and modify the software for any noncommercial purpose (personal use, research, education, public institutions). Commercial use, including selling it or offering it as a paid service, requires written permission from the author.

Contributions are welcome as pull requests; the author decides what is merged.

Copyright © 2026 foxik0070.
