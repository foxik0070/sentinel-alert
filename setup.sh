#!/usr/bin/env bash
# Sentinel-Alert — installer / configurator
# Supports: Debian/Ubuntu/Raspbian, RHEL 8/9/10, AlmaLinux, Rocky Linux
#
# Usage:
#   sudo ./setup.sh            — first install
#   sudo ./setup.sh --reconf   — overwrite existing config
#   sudo ./setup.sh --uninstall
#   sudo ./setup.sh --deps     — install system dependencies only

set -euo pipefail

# ── colours ────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[1;33m'; CYN='\033[0;36m'; NC='\033[0m'
ok()   { echo -e "${GRN}[OK]${NC}  $*"; }
info() { echo -e "${CYN}[..] $*${NC}"; }
warn() { echo -e "${YLW}[!!]${NC}  $*"; }
die()  { echo -e "${RED}[ERR]${NC} $*" >&2; exit 1; }

# ── sanity checks ──────────────────────────────────────────────────────────
[[ $EUID -eq 0 ]] || die "Run as root: sudo $0"

MODE="install"
[[ "${1:-}" == "--reconf" ]]    && MODE="reconf"
[[ "${1:-}" == "--uninstall" ]] && MODE="uninstall"
[[ "${1:-}" == "--deps" ]]      && MODE="deps"

# ── paths ──────────────────────────────────────────────────────────────────
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_DIR="$SCRIPT_DIR"
CONF_DIR="/etc/sentinel"
CONF_FILE="$CONF_DIR/sentinel-alert.conf"
SERVICE_FILE="/etc/systemd/system/sentinel-alert.service"
SSH_KEY_PATH="$APP_DIR/conf/id_ed25519"
VENV_DIR="$APP_DIR/.venv"
VENV_PYTHON="$VENV_DIR/bin/python"

# Python 3.11 or newer (prefer 3.12); prints nothing when there is none
py_ok() { "$1" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)" &>/dev/null; }
pick_python() {
    for py in python3.12 python3.13 python3.11 python3; do
        if py_ok "$py"; then
            echo "$py"
            return
        fi
    done
}

# The locked versions with their hashes where there is a lock for this Python, the ranges otherwise
pip_requirements() {
    local pyv lock
    pyv=$("$VENV_PYTHON" -c 'import sys; print("%d%d" % sys.version_info[:2])')
    lock="$APP_DIR/requirements-py$pyv.lock"
    if [[ -f "$lock" ]]; then
        "$VENV_DIR/bin/pip" install --quiet --require-hashes --no-deps -r "$lock"
    else
        warn "No locked versions for Python $pyv, installing from requirements.txt without hashes"
        "$VENV_DIR/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"
    fi
}

# conf_value <section> <key>: a value of the existing config, empty when it is not there
conf_value() {
    awk -F'=' -v s="[$1]" -v k="$2" '/^\[/ { on = ($1 == s); next }
        on { key = $1; gsub(/[ \t]/, "", key); if (key == k) { gsub(/[ \t\r]/, "", $2); print $2; exit } }' "$CONF_FILE"
}

# ── distro detection ───────────────────────────────────────────────────────
detect_distro() {
    if [[ -f /etc/os-release ]]; then
        # shellcheck source=/dev/null
        source /etc/os-release
        echo "${ID:-unknown}"
    elif command -v apt-get &>/dev/null; then echo "debian"
    elif command -v dnf     &>/dev/null; then echo "fedora"
    elif command -v yum     &>/dev/null; then echo "rhel"
    else echo "unknown"; fi
}

DISTRO="$(detect_distro)"
info "Detected distro: $DISTRO"

# ── system dependency installer ────────────────────────────────────────────
install_system_deps() {
    info "Installing system dependencies..."
    case "$DISTRO" in
        ubuntu|debian|raspbian|linuxmint)
            apt-get update -qq
            apt-get install -y python3 python3-pip python3-venv python3-dev \
                               openssh-client nmap arp-scan curl
            ;;
        rhel|centos|almalinux|rocky)
            if ! rpm -q epel-release &>/dev/null; then
                dnf install -y epel-release 2>/dev/null || \
                yum install -y epel-release 2>/dev/null || true
            fi
            dnf install -y openssh-clients nmap arp-scan curl
            # The default python3 of RHEL 8 and 9 is too old; venv is part of these packages
            [[ -n "$(pick_python)" ]] || dnf install -y python3.12 python3.12-pip python3.12-devel \
                || dnf install -y python3.11 python3.11-pip python3.11-devel || true
            ;;
        fedora)
            dnf install -y python3 python3-pip python3-devel openssh-clients nmap curl
            ;;
        *)
            warn "Unknown distro '$DISTRO' — skipping system dep install."
            warn "Ensure python3, pip, venv, openssh-client, nmap are installed."
            ;;
    esac
    ok "System dependencies installed."
}

# ── GeoIP downloader ───────────────────────────────────────────────────────
download_geoip() {
    local key="$1"
    local data_dir="$APP_DIR/data"
    mkdir -p "$data_dir"
    local failed=0
    for edition in GeoLite2-City GeoLite2-ASN; do
        local mmdb="$data_dir/${edition}.mmdb"
        if [[ -f "$mmdb" ]]; then
            ok "$edition already present — skipping."
            continue
        fi
        info "Downloading ${edition}..."
        # a directory of our own: nobody can plant a file or a link under a name we are going to use
        local tmp_dir
        tmp_dir="$(mktemp -d)" || return 1
        local tmp_tar="$tmp_dir/${edition}.tar.gz"
        local url="https://download.maxmind.com/app/geoip_download?edition_id=${edition}&license_key=${key}&suffix=tar.gz"
        if curl -fsSL "$url" -o "$tmp_tar" 2>/dev/null; then
            tar -xzf "$tmp_tar" -C "$tmp_dir" 2>/dev/null || true
            local extracted
            extracted=$(find "$tmp_dir" -type f -name "${edition}.mmdb" | head -1)
            if [[ -n "$extracted" ]]; then
                mv -fT "$extracted" "$mmdb"
                ok "$edition installed → $mmdb"
            else
                warn "$edition: could not find .mmdb in archive (wrong license key?)"
                failed=1
            fi
        else
            warn "$edition: download failed — check license key and internet access."
            failed=1
        fi
        rm -rf "$tmp_dir"
    done
    return $failed
}

# ── venv setup ─────────────────────────────────────────────────────────────
setup_venv() {
    local SYS_PYTHON
    SYS_PYTHON="$(pick_python)"
    [[ -n "$SYS_PYTHON" ]] || die "Python 3.11 or newer is required (RHEL: dnf install python3.12)."
    info "Setting up Python virtual environment (using $SYS_PYTHON)..."
    # an environment made with an older Python cannot be upgraded in place
    if [[ -d "$VENV_DIR" ]] && ! py_ok "$VENV_PYTHON"; then
        warn "Rebuilding $VENV_DIR (older than Python 3.11)."
        rm -rf "$VENV_DIR"
    fi
    if [[ ! -d "$VENV_DIR" ]]; then
        "$SYS_PYTHON" -m venv "$VENV_DIR" || die "Failed to create venv. Install python3-venv / python3.12 first."
    fi
    "$VENV_DIR/bin/pip" install --quiet --upgrade pip
    pip_requirements
    ok "Python venv ready: $VENV_DIR ($("$VENV_PYTHON" --version 2>&1))"
}

# ── deps-only mode ─────────────────────────────────────────────────────────
if [[ "$MODE" == "deps" ]]; then
    install_system_deps
    setup_venv
    ok "Done. Run setup.sh without --deps to configure and install."
    exit 0
fi

# ── uninstall ──────────────────────────────────────────────────────────────
if [[ "$MODE" == "uninstall" ]]; then
    info "Stopping and disabling sentinel-alert service..."
    systemctl stop sentinel-alert 2>/dev/null || true
    systemctl disable sentinel-alert 2>/dev/null || true
    rm -f "$SERVICE_FILE"
    systemctl daemon-reload
    warn "Service removed. Config at $CONF_FILE was NOT deleted."
    warn "To also remove config: rm -rf $CONF_DIR"
    exit 0
fi

# ── header ─────────────────────────────────────────────────────────────────
echo ""
echo -e "${CYN}╔═══════════════════════════════════════════════╗${NC}"
echo -e "${CYN}║      SENTINEL-ALERT  —  Setup & Install       ║${NC}"
echo -e "${CYN}╚═══════════════════════════════════════════════╝${NC}"
echo ""
echo "  App dir : $APP_DIR"
echo "  Config  : $CONF_FILE"
echo "  Service : $SERVICE_FILE"
echo ""

# ── ensure system deps + venv ──────────────────────────────────────────────
if [[ ! -x "$VENV_PYTHON" ]]; then
    info "Virtual environment not found — installing dependencies first..."
    install_system_deps
    setup_venv
else
    info "Updating Python dependencies..."
    "$VENV_DIR/bin/pip" install --quiet --upgrade pip
    pip_requirements
    ok "Dependencies up to date."
fi

echo "  Python  : $VENV_PYTHON"
echo ""

# ── helpers ────────────────────────────────────────────────────────────────
ask() {
    local var="$1" prompt="$2" default="${3:-}"
    local label="$prompt"
    [[ -n "$default" ]] && label="$prompt [${default}]"
    read -rp "  $label: " val
    val="${val:-$default}"
    printf -v "$var" '%s' "$val"
}

ask_secret() {
    local var="$1" prompt="$2" default="${3:-}"
    local label="$prompt"
    [[ -n "$default" ]] && label="$prompt [leave blank = keep '${default}']"
    read -rsp "  $label: " val
    echo ""
    val="${val:-$default}"
    printf -v "$var" '%s' "$val"
}

# ask_password VAR "prompt" — VAR gets a scrypt hash of a password of 12+ characters, or stays empty
ask_password() {
    local var="$1" first="" again=""
    while true; do
        ask_secret first "$2" ""
        [[ -z "$first" ]] && break
        if (( ${#first} < 12 )); then warn "Too short."; continue; fi
        ask_secret again "Once more" ""
        [[ "$first" == "$again" ]] && break
        warn "The two differ."
    done
    if [[ -n "$first" ]]; then
        first=$(printf '%s' "$first" | "$VENV_PYTHON" -c 'import hashlib, os, sys
salt = os.urandom(16)
key = hashlib.scrypt(sys.stdin.buffer.read(), salt=salt, n=2 ** 14, r=8, p=1)
print(f"scrypt:{salt.hex()}:{key.hex()}")') || { warn "The password could not be hashed, no account."; first=""; }
    fi
    printf -v "$var" '%s' "$first"
}

# ── improved interactive helpers with explanations ───────────────────────────
# section "NAME" "description of what the section configures"
section() {
    echo ""
    echo -e "${CYN}── $1 ──────────────────────────────────────${NC}"
    [[ -n "${2:-}" ]] && echo -e "${YLW}  ${2}${NC}"
}
# explain "text" — multi-line explanation for a single option
explain() { echo -e "     ${CYN}› ${1}${NC}"; }
# ask_yn VAR "question" default(y/n) — returns true/false
ask_yn() {
    local var="$1" prompt="$2" def="${3:-n}"
    local hint="[y/N]"; [[ "$def" == "y" ]] && hint="[Y/n]"
    read -rp "  $prompt $hint: " _yn
    _yn="${_yn:-$def}"
    [[ "${_yn,,}" == "y" ]] && printf -v "$var" 'true' || printf -v "$var" 'false'
}

# ── skip config if exists and not --reconf ──────────────────────────────────
if [[ -f "$CONF_FILE" && "$MODE" == "install" ]]; then
    warn "Config already exists at $CONF_FILE"
    warn "Use --reconf to overwrite, or edit it manually."
    SKIP_CONF=true
else
    SKIP_CONF=false
fi

# ── interactive config ──────────────────────────────────────────────────────
if [[ "$SKIP_CONF" == "false" ]]; then

    echo -e "${CYN}── Deployment Mode ──────────────────────────────${NC}"
    warn "Choose 'work' for a work/corporate deployment."
    warn "  work: hides Local Network, Proxy Monitor, Network Map, Settings"
    warn "        shows USERS panel (from who_file) and IPS attackers on globe"
    read -rp "  Deployment mode [home/work, default: home]: " _mode
    _mode="${_mode:-home}"
    [[ "$_mode" == "work" ]] && MODE_TYPE="work" || MODE_TYPE="home"

    MODE_IPS_FILE=""
    MODE_WHO_FILE=""
    if [[ "$MODE_TYPE" == "work" ]]; then
        warn "IPS file: one blocked IP per line — visualized on globe as attackers."
        ask MODE_IPS_FILE "Path to IPS file (empty to skip)" ""
        warn "WHO file: CSV — name,department,ip,note"
        ask MODE_WHO_FILE "Path to WHO file (empty to skip)" ""
    fi

    echo ""
    echo -e "${CYN}── Authentication ───────────────────────────────${NC}"
    warn "Sign-in goes through LDAP ([ldap] in the config). The local account is for emergencies"
    warn "and works only from this machine (directly or through an SSH tunnel)."
    ask AUTH_USER "Username" "admin"
    ask_password AUTH_PASS "Password, at least 12 characters (empty = no local account)"
    AUTH_SECRET=""   # generated randomly at runtime if empty

    echo ""
    echo -e "${CYN}── Server ──────────────────────────────────────${NC}"
    ask SERVER_HOST "Listen address" "0.0.0.0"
    ask SERVER_PORT "Web UI port"    "5056"

    echo ""
    echo -e "${CYN}── GeoIP (MaxMind GeoLite2) ─────────────────────${NC}"
    warn "The GeoLite2 database provides accurate attacker coordinates."
    warn "Without the database, attacker location and ISP stay unknown (no online lookups)."
    warn "Free: https://www.maxmind.com/en/geolite2/signup"
    _EXISTING_MM_KEY=""
    if [[ -f "$CONF_FILE" ]]; then
        _EXISTING_MM_KEY=$(conf_value geoip license_key)
    fi
    ask MAXMIND_KEY "MaxMind license key (empty = skip)" "$_EXISTING_MM_KEY"

    echo ""
    echo -e "${CYN}── Home Location (leave blank for auto-detect) ─${NC}"
    ask HOME_LAT "Latitude  (e.g. 50.0, 0 = auto)" "0"
    ask HOME_LON "Longitude (e.g. 10.0, 0 = auto)" "0"
    ask HOME_IP  "Public IP (empty = auto-detect)"     ""

    echo ""
    echo -e "${CYN}── Sentinel Central (optional) ─────────────────${NC}"
    ask SENTINEL_URL      "Sentinel URL (empty to skip)" ""
    if [[ -n "$SENTINEL_URL" ]]; then
        ask_secret SENTINEL_TOKEN    "Sentinel token" ""
        ask SENTINEL_HOSTNAME "Agent hostname" "$(hostname -s)"
    else
        SENTINEL_TOKEN=""; SENTINEL_HOSTNAME="$(hostname -s)"
    fi

    echo ""
    echo -e "${CYN}── Honeypot Ports ───────────────────────────────${NC}"
    ask HONEYPOT_SSH_PORT  "Fake SSH port"  "2222"
    ask HONEYPOT_HTTP_PORT "Fake HTTP port" "8080"

    echo ""
    echo -e "${CYN}── Collector (fail2ban polling) ─────────────────${NC}"
    ask COLLECTOR_SSH_USER   "SSH user for fail2ban polling" "root"
    ask COLLECTOR_HOSTS_FILE "Hosts file to scan"            "/etc/hosts"
    warn "Explicit host list for fail2ban polling (comma-separated, e.g. gitea,proxy)."
    warn "Leave empty to auto-discover all hosts from hosts file."
    ask COLLECTOR_MONITOR_HOSTS "Monitor hosts (empty = auto)" ""

    if [[ "$MODE_TYPE" == "home" ]]; then
        echo ""
        echo -e "${CYN}── Proxy Monitor — Sniproxy ─────────────────────${NC}"
        warn "Sniproxy reads access logs from a REMOTE proxy server via SSH."
        ask SNIPROXY_SERVER   "Proxy server hostname/IP (empty to disable)" ""
        if [[ -n "$SNIPROXY_SERVER" ]]; then
            ask SNIPROXY_SSH_USER  "SSH user on proxy server" "root"
            ask SNIPROXY_LOG_FILES "Log files (comma-separated)" \
                "/var/log/nginx/proxy_public.log,/var/log/nginx/proxy_internal.log"
        else
            SNIPROXY_SSH_USER="root"
            SNIPROXY_LOG_FILES="/var/log/nginx/proxy_public.log,/var/log/nginx/proxy_internal.log"
        fi

        echo ""
        echo -e "${CYN}── LAN Scanner (Network Map tab) ────────────────${NC}"
        warn "Enable ARP-based LAN scanning and the Network Map tab."
        read -rp "  Enable LAN scanner? [y/N]: " _scan
        [[ "${_scan,,}" == "y" ]] && SCANNER_ENABLED=true || SCANNER_ENABLED=false

        echo ""
        echo -e "${CYN}── Blocked IPs Visualization ────────────────────${NC}"
        warn "Path to a file with one IP per line to visualize on the globe."
        ask BLOCKS_IPS_FILE "Blocked IPs file (empty to disable)" ""

        section "MikroTik Router" "Firewall on MikroTik over SSH — manual and automatic blocking of attackers."
        explain "Empty host = MikroTik integration disabled (LOCAL NETWORK tab without firewall)."
        ask MIKROTIK_HOST "MikroTik IP/hostname (empty = disable)" ""
        if [[ -n "$MIKROTIK_HOST" ]]; then
            ask MIKROTIK_SSH_USER "SSH user on MikroTik (dedicated limited account)" "sentinel-user"
            explain "Auto-block: a fail2ban ban is blocked immediately, a honeypot/proxy attack after N hits."
            ask_yn MIKROTIK_AUTO_BLOCK "Zapnout automatickou blokaci?" "n"
            ask MIKROTIK_AB_THRESHOLD "  Hit threshold for honeypot/proxy attacks" "3"
        else
            MIKROTIK_SSH_USER="sentinel-user"; MIKROTIK_AUTO_BLOCK=false; MIKROTIK_AB_THRESHOLD=3
        fi

        section "PiHole" "DNS statistics from PiHole v6 (queries, blocks, top domains)."
        explain "Separate multiple instances with commas; primary is the one charts are taken from."
        ask PIHOLE_HOSTS "PiHole IP/hostname(y), comma-sep (empty = disable)" ""
        if [[ -n "$PIHOLE_HOSTS" ]]; then
            ask PIHOLE_PRIMARY "Primary instance" "${PIHOLE_HOSTS%%,*}"
            ask_secret PIHOLE_PASSWORD "PiHole password (web admin)" ""
        else
            PIHOLE_PRIMARY=""; PIHOLE_PASSWORD=""
        fi

        section "Threat Intel" "Import of public blocklists (blocklist.de/Spamhaus/FireHOL) — known-bad IPs are marked ☠."
        ask_yn THREAT_INTEL_ENABLED "Enable threat-intel blocklist import?" "n"
        if [[ "$THREAT_INTEL_ENABLED" == "true" && "$MIKROTIK_AUTO_BLOCK" == "true" ]]; then
            explain "Auto-block known-bad IPs on MikroTik (4 weeks)."
            ask_yn THREAT_INTEL_AUTOBLOCK "Auto-block known-bad on MikroTik?" "n"
        else
            THREAT_INTEL_AUTOBLOCK=false
        fi

        section "Honeypot deception (extra services)" "Optional fake services luring attackers (require root — ports below 1024)."
        explain "Enter comma-separated: ftp,telnet,smtp,rdp,smb — or leave empty (SSH+HTTP only)."
        ask HONEYPOT_EXTRA "Extra services (empty = none)" ""
    else
        # Work mode — home-only features disabled
        SNIPROXY_SERVER=""; SNIPROXY_SSH_USER="root"
        SNIPROXY_LOG_FILES="/var/log/nginx/proxy_public.log,/var/log/nginx/proxy_internal.log"
        SCANNER_ENABLED=false
        BLOCKS_IPS_FILE=""
        MIKROTIK_HOST=""; MIKROTIK_SSH_USER="sentinel-user"; MIKROTIK_AUTO_BLOCK=false; MIKROTIK_AB_THRESHOLD=3
        PIHOLE_HOSTS=""; PIHOLE_PRIMARY=""; PIHOLE_PASSWORD=""
        THREAT_INTEL_ENABLED=false; THREAT_INTEL_AUTOBLOCK=false
        HONEYPOT_EXTRA=""
        ok "Work mode: LAN scanner, Proxy Monitor, MikroTik, PiHole disabled."
    fi

    # ── Alerting (both modes) ──────────────────────────────────────────────────
    section "Alerting" "Push notifications: new device in the LAN, host offline, watchlist hit, attack spike."
    ask_yn ALERTS_ENABLED "Zapnout alerting?" "n"
    ALERTS_NTFY_URL=""; ALERTS_TG_TOKEN=""; ALERTS_TG_CHAT=""
    ALERTS_SLACK=""; ALERTS_DISCORD=""; ALERTS_ROCKET=""
    ALERTS_SMTP_HOST=""; ALERTS_SMTP_PORT=587; ALERTS_SMTP_USER=""; ALERTS_SMTP_PASS=""; ALERTS_SMTP_TO=""
    ALERTS_SYSLOG_HOST=""; ALERTS_SYSLOG_PORT=514
    if [[ "$ALERTS_ENABLED" == "true" ]]; then
        explain "ntfy: public/self-hosted topic URL, e.g. https://ntfy.sh/my-sentinel"
        ask ALERTS_NTFY_URL "ntfy topic URL (empty = skip)" ""
        explain "Telegram bot: token from @BotFather + the recipient's chat_id."
        ask ALERTS_TG_TOKEN "Telegram bot token (empty = skip)" ""
        [[ -n "$ALERTS_TG_TOKEN" ]] && ask ALERTS_TG_CHAT "Telegram chat ID" ""
        explain "Webhooks (Slack/Discord/Rocket.Chat) — paste the incoming webhook URL."
        ask ALERTS_SLACK   "Slack webhook URL (empty = skip)" ""
        ask ALERTS_DISCORD "Discord webhook URL (empty = skip)" ""
        ask ALERTS_ROCKET  "Rocket.Chat webhook URL (empty = skip)" ""
        explain "E-mail via SMTP (STARTTLS)."
        ask ALERTS_SMTP_HOST "SMTP server (empty = skip)" ""
        if [[ -n "$ALERTS_SMTP_HOST" ]]; then
            ask ALERTS_SMTP_PORT "SMTP port" "587"
            ask ALERTS_SMTP_USER "SMTP user" ""
            ask_secret ALERTS_SMTP_PASS "SMTP password" ""
            ask ALERTS_SMTP_TO "Recipient (To)" ""
        fi
        explain "Syslog forwarding do SIEM (RFC 5424, UDP)."
        ask ALERTS_SYSLOG_HOST "Syslog host (empty = skip)" ""
        [[ -n "$ALERTS_SYSLOG_HOST" ]] && ask ALERTS_SYSLOG_PORT "Syslog port" "514"
    fi

    # ── External IP lookup (both modes) ─────────────────────────────────────────
    section "External IP Lookup" "Enrich the IP intel card with external reputation (optional, needs API keys)."
    ask_yn WANT_INTEGRATIONS "Configure external lookup services?" "n"
    INTEG_ABUSE=""; INTEG_VT=""; INTEG_SHODAN=""; INTEG_GREY=""
    if [[ "$WANT_INTEGRATIONS" == "true" ]]; then
        explain "AbuseIPDB — abuse score + reports (abuseipdb.com/account/api)."
        ask_secret INTEG_ABUSE "AbuseIPDB API key" ""
        explain "VirusTotal — number of malicious/harmless detections."
        ask_secret INTEG_VT "VirusTotal API key" ""
        explain "Shodan — open ports/services of the attacking IP."
        ask_secret INTEG_SHODAN "Shodan API key" ""
        explain "GreyNoise — targeted attack vs. internet noise."
        ask_secret INTEG_GREY "GreyNoise API key" ""
    fi

    # ── SIEM export (both modes) ───────────────────────────────────────────────
    section "SIEM Export (OpenSearch/Elasticsearch)" "Streaming attacks to OpenSearch/Elasticsearch via the _bulk API for long-term analysis."
    explain "Instance URL, e.g. https://opensearch.local:9200 — empty = disabled."
    ask SIEM_URL "OpenSearch/Elastic URL (empty = disable)" ""
    SIEM_INDEX="sentinel-attacks"; SIEM_USER=""; SIEM_PASSWORD=""
    if [[ -n "$SIEM_URL" ]]; then
        ask SIEM_INDEX "Index" "sentinel-attacks"
        ask SIEM_USER "User (empty = no auth)" ""
        [[ -n "$SIEM_USER" ]] && ask_secret SIEM_PASSWORD "Heslo" ""
    fi

    # ── MQTT (both modes) ─────────────────────────────────────
    section "MQTT" "Publishing metrics (attacks, hot zone, devices) to an MQTT broker."
    explain "IP/hostname of the MQTT broker — empty = disabled."
    ask MQTT_HOST "MQTT broker host (empty = disable)" ""
    MQTT_PORT=1883; MQTT_USER=""; MQTT_PASSWORD=""; MQTT_PREFIX="sentinel"
    if [[ -n "$MQTT_HOST" ]]; then
        ask MQTT_PORT "MQTT port" "1883"
        ask MQTT_USER "MQTT user (empty = anonymous)" ""
        [[ -n "$MQTT_USER" ]] && ask_secret MQTT_PASSWORD "MQTT password" ""
        ask MQTT_PREFIX "Topic prefix" "sentinel"
    fi

    # ── DB maintenance (both modes) ─────────────────────────────────────────────────
    section "Database Maintenance" "Automatic SQLite maintenance: retention, VACUUM, nightly backup."
    ask DB_RETENTION "Retention of attacks/bans in days" "90"
    explain "Offsite backup copy via rsync (user@host:/path) — empty = local only."
    ask DB_RSYNC "rsync backup target (empty = local only)" ""

    # ── Extra security (both modes) ─────────────────────────────────────────
    section "Extra Security" "Read-only account, API rate limit, trusting reverse-proxy authentication."
    explain "The viewer account sees everything but cannot change anything (no blocks/deletes/config)."
    ask AUTH_VIEWER_USER "Viewer username (empty = disable)" ""
    [[ -n "$AUTH_VIEWER_USER" ]] && ask_password AUTH_VIEWER_PASS "Viewer password, at least 12 characters" || AUTH_VIEWER_PASS=""
    explain "Rate limit for /api per IP (0 = disabled). Protects against flooding."
    ask AUTH_RATE_LIMIT "API rate-limit (req/min, 0 = off)" "0"
    explain "Behind oauth2-proxy/OIDC: a header with the verified user = auto-login (e.g. X-Forwarded-User). Empty = disabled."
    ask AUTH_TRUST_HEADER "Trust proxy auth header (empty = off)" ""

    # ── write config ───────────────────────────────────────────────────────
    info "Creating $CONF_DIR ..."
    mkdir -p "$CONF_DIR"
    chmod 750 "$CONF_DIR"

    info "Writing $CONF_FILE ..."
    cat > "$CONF_FILE" << CONF
# Sentinel-Alert configuration
# /etc/sentinel/sentinel-alert.conf
#
# Edit this file and restart the service:
#   sudo systemctl restart sentinel-alert
#
# Re-run setup:   sudo $APP_DIR/setup.sh --reconf
# Uninstall:      sudo $APP_DIR/setup.sh --uninstall

[mode]
# Deployment type: 'home' or 'work'
# work: hides Local Network, Proxy Monitor, Network Map, Settings
#       shows USERS panel (who_file) and IPS file attackers on the globe
type     = ${MODE_TYPE}
# Path to file with one blocked/monitored IP per line (visualized on globe)
ips_file = ${MODE_IPS_FILE}
# Path to CSV file with users: name,department,ip,note
who_file = ${MODE_WHO_FILE}

[auth]
# Dashboard login credentials
# Change before exposing to any network!
username = ${AUTH_USER}
password = ${AUTH_PASS}
# HMAC secret for session tokens — leave blank to generate it once and keep it in the data directory
secret   =
# 2FA (TOTP) and read-only API token — managed from Settings UI
totp_secret =
api_token   =
# Optional read-only viewer account (can view, cannot change anything)
viewer_username = ${AUTH_VIEWER_USER}
viewer_password = ${AUTH_VIEWER_PASS}
# Trust reverse-proxy auth header (oauth2-proxy/OIDC), e.g. X-Forwarded-User. Empty = off.
trust_proxy_header = ${AUTH_TRUST_HEADER}
# General API rate-limit (requests/min per IP; 0 = off)
api_rate_limit = ${AUTH_RATE_LIMIT}

[ldap]
# Login against LDAP — the same model Sentinel uses: a service account finds
# the user's DN and then a bind with THEIR password is tried. The password is never
# stored here; the server verifies it.
#
# It is tried only AFTER the local accounts above, so an unavailable LDAP does not mean
# nobody can get in.
#
# The setup for individual servers differs only in these two entries:
#   OpenLDAP / lldap:  user_login_attr = uid             search_user_dn = ou=people
#   Active Directory:  user_login_attr = sAMAccountName  search_user_dn = cn=Users
enabled = false
host =
port = 389
use_ssl = false
base_dn = dc=example,dc=org
search_user_dn = ou=people
user_login_attr = uid
# Service account used to look up the user's DN (read access is enough).
bind_dn =
bind_password =
# Who may get in (comma separated login names). An account on neither list has no access: after the login it sees
# only a page asking it to request a role from the superadmin.
admins =
viewers =
# default_role = viewer                      # every account of the directory may sign in and read
# role_request_contact = admins@example.org  # e-mail or https:// URL offered on that page

[server]
# Address and port for the web UI
host     = ${SERVER_HOST}
port     = ${SERVER_PORT}

[home]
# Geographic coordinates of this installation (0 = auto-detect from public IP)
lat      = ${HOME_LAT}
lon      = ${HOME_LON}
# Pin your public IP instead of auto-detecting (optional):
ip       = ${HOME_IP}

[sentinel]
# Sentinel central server — leave url blank to disable forwarding
url      = ${SENTINEL_URL}
token    = ${SENTINEL_TOKEN}
hostname = ${SENTINEL_HOSTNAME}

[honeypot]
# Ports the fake services listen on (must be > 1024 unless running as root)
ssh_port  = ${HONEYPOT_SSH_PORT}
http_port = ${HONEYPOT_HTTP_PORT}
# Extra deception services (comma-separated: ftp,telnet,smtp,rdp,smb). Need root for <1024.
extra_services = ${HONEYPOT_EXTRA}

[collector]
# SSH settings for fail2ban ban polling across hosts
ssh_user      = ${COLLECTOR_SSH_USER}
hosts_file    = ${COLLECTOR_HOSTS_FILE}
# Explicit poll targets (comma-separated hostnames). Empty = auto-discover from hosts_file.
# Example: gitea,proxy,nas
monitor_hosts = ${COLLECTOR_MONITOR_HOSTS}

[proxy]
# Proxy server running sniproxy — logs are read via SSH
# Leave server empty to disable the Proxy Monitor tab
server    = ${SNIPROXY_SERVER}
ssh_user  = ${SNIPROXY_SSH_USER}
log_files = ${SNIPROXY_LOG_FILES}

[scanner]
# Enable ARP-based LAN scanning and the Network Map tab
enabled = ${SCANNER_ENABLED}

[threat]
# Optional: path to a file with one blocked IP per line (visualized on the globe)
blocks_ips_file = ${BLOCKS_IPS_FILE}
# Import public threat-intel blocklists (blocklist.de/Spamhaus/FireHOL) → known-bad ☠
intel_enabled   = ${THREAT_INTEL_ENABLED}
# Auto-block known-bad IPs on MikroTik (needs mikrotik.auto_block)
intel_autoblock = ${THREAT_INTEL_AUTOBLOCK}

[mikrotik]
# MikroTik firewall integration over SSH (address lists, filter/NAT, blocking).
# Empty host = disabled. HOME instance only.
host                 = ${MIKROTIK_HOST}
ssh_user             = ${MIKROTIK_SSH_USER}
# Auto-block: fail2ban ban → immediately, honeypot/proxy → after N hits
auto_block           = ${MIKROTIK_AUTO_BLOCK}
auto_block_threshold = ${MIKROTIK_AB_THRESHOLD}

[pihole]
# PiHole v6 DNS stats (comma-separated hosts, one primary). Empty = disabled.
hosts    = ${PIHOLE_HOSTS}
primary  = ${PIHOLE_PRIMARY}
password = ${PIHOLE_PASSWORD}

[alerts]
# Push notifications: new LAN device, host offline, watchlist hit, attack spike
enabled            = ${ALERTS_ENABLED}
ntfy_url           = ${ALERTS_NTFY_URL}
telegram_token     = ${ALERTS_TG_TOKEN}
telegram_chat      = ${ALERTS_TG_CHAT}
slack_webhook      = ${ALERTS_SLACK}
discord_webhook    = ${ALERTS_DISCORD}
rocketchat_webhook = ${ALERTS_ROCKET}
# E-mail (SMTP, STARTTLS)
smtp_host = ${ALERTS_SMTP_HOST}
smtp_port = ${ALERTS_SMTP_PORT}
smtp_user = ${ALERTS_SMTP_USER}
smtp_pass = ${ALERTS_SMTP_PASS}
smtp_to   = ${ALERTS_SMTP_TO}
# Syslog forwarding (RFC 5424, UDP) to a SIEM
syslog_host = ${ALERTS_SYSLOG_HOST}
syslog_port = ${ALERTS_SYSLOG_PORT}

[integrations]
# External IP lookup services (blank = disabled). Shown on-demand in the IP card.
abuseipdb_key  = ${INTEG_ABUSE}
virustotal_key = ${INTEG_VT}
shodan_key     = ${INTEG_SHODAN}
greynoise_key  = ${INTEG_GREY}
# MISP threat-intel feed (imported alongside public blocklists)
misp_url =
misp_key =

[siem]
# Stream attacks to OpenSearch/Elasticsearch via _bulk (blank url = disabled)
url      = ${SIEM_URL}
index    = ${SIEM_INDEX}
user     = ${SIEM_USER}
password = ${SIEM_PASSWORD}

[mqtt]
# Publish metrics to an MQTT broker (blank host = disabled)
host     = ${MQTT_HOST}
port     = ${MQTT_PORT}
user     = ${MQTT_USER}
password = ${MQTT_PASSWORD}
prefix   = ${MQTT_PREFIX}

[db]
# Retention for attacks + ban history (daily prune at 04:30 + VACUUM)
retention_days = ${DB_RETENTION}
# Optional offsite backup target (rsync over SSH); empty = local only
backup_rsync_target = ${DB_RSYNC}

[geoip]
# MaxMind license key for automatic GeoLite2 database download
# Free sign-up: https://www.maxmind.com/en/geolite2/signup
# Leave empty to skip the download (location and ISP then stay unknown)
license_key = ${MAXMIND_KEY}
# Monthly refresh of the free DB-IP provider database (download.db-ip.com), only when data/dbip-asn.mmdb is in use
asn_refresh = true
# The same for the city database, when data/GeoLite2-City.mmdb is the one from DB-IP (about 60 MB)
city_refresh = true
CONF

    chmod 640 "$CONF_FILE"
    ok "Config written to $CONF_FILE"
fi

# ── initialise database ────────────────────────────────────────────────────
echo ""
echo -e "${CYN}── Database ──────────────────────────────────────${NC}"
info "Initialising SQLite database..."
SENTINEL_CONF="$CONF_FILE" "$VENV_PYTHON" "$APP_DIR/db_init.py"
ok "Database ready."

# ── GeoIP databases ────────────────────────────────────────────────────────
echo ""
echo -e "${CYN}── GeoIP Databases ──────────────────────────────────${NC}"
_MM_KEY=""
if [[ -f "$CONF_FILE" ]]; then
    _MM_KEY=$(conf_value geoip license_key)
fi
if [[ -n "$_MM_KEY" ]]; then
    download_geoip "$_MM_KEY" || warn "Some GeoIP files were not downloaded — location/ISP lookups for them are disabled."
else
    info "No MaxMind key was given — location and ISP stay unknown."
    info "Add the key to $CONF_FILE ([geoip] license_key) and run setup.sh again."
fi

# ── Data directory and default files ──────────────────────────────────────
mkdir -p "$APP_DIR/data"
[[ -f "$APP_DIR/data/domains.json" ]] || echo '[]' > "$APP_DIR/data/domains.json"
[[ -f "$APP_DIR/data/services.json" ]] || echo '[]' > "$APP_DIR/data/services.json"
[[ -f "$APP_DIR/data/svc_settings.json" ]] || echo '{"interval_min":5}' > "$APP_DIR/data/svc_settings.json"

# ── SSH key for collector ──────────────────────────────────────────────────
echo ""
echo -e "${CYN}── SSH Key (fail2ban collector) ─────────────────${NC}"
mkdir -p "$APP_DIR/conf"
if [[ -f "$SSH_KEY_PATH" ]]; then
    ok "SSH key already exists: $SSH_KEY_PATH"
    if [[ ! -f "${SSH_KEY_PATH}.pub" ]]; then
        info "Public key missing — regenerating from private key..."
        ssh-keygen -y -f "$SSH_KEY_PATH" > "${SSH_KEY_PATH}.pub" \
            || die "Failed to extract public key from $SSH_KEY_PATH"
        ok "Public key recovered: ${SSH_KEY_PATH}.pub"
    fi
else
    info "Generating ed25519 SSH key for fail2ban collector..."
    ssh-keygen -t ed25519 -f "$SSH_KEY_PATH" -N "" -C "sentinel-alert-collector" -q
    ok "Key generated: $SSH_KEY_PATH"
fi

PUB_KEY="$(cat "${SSH_KEY_PATH}.pub")"
echo ""
echo -e "${YLW}  Distribute this public key to every host you want to monitor:${NC}"
echo ""
echo "  $PUB_KEY"
echo ""
echo "  Quick deploy command (replace HOST):"
echo "    ssh-copy-id -i ${SSH_KEY_PATH}.pub ${COLLECTOR_SSH_USER:-root}@HOST"
echo ""

# ── detect run user ─────────────────────────────────────────────────────────
echo -e "${CYN}── Service User ─────────────────────────────────${NC}"
SUGGESTED_USER=$(stat -c '%U' "$APP_DIR" 2>/dev/null || logname 2>/dev/null || echo root)
ask RUN_USER "User to run the service as" "$SUGGESTED_USER"

id "$RUN_USER" &>/dev/null || die "User '$RUN_USER' does not exist."
RUN_GROUP=$(id -gn "$RUN_USER")

# Config readable by the run user
chown root:"$RUN_GROUP" "$CONF_DIR" "$CONF_FILE" 2>/dev/null || true

# The service reads the key itself (-h: never through a link)
chown -h "$RUN_USER":"$RUN_GROUP" "$SSH_KEY_PATH" "${SSH_KEY_PATH}.pub" 2>/dev/null || true

# Data dir writable by the run user
chown -R "$RUN_USER":"$RUN_GROUP" "$APP_DIR/data" 2>/dev/null || true

# ── write systemd unit ─────────────────────────────────────────────────────
echo ""
echo -e "${CYN}── Systemd Service ──────────────────────────────${NC}"
info "Writing $SERVICE_FILE ..."

cat > "$SERVICE_FILE" << UNIT
[Unit]
Description=Sentinel Alert — Network Monitoring & Honeypot Visualization
Documentation=file://${APP_DIR}/README.md
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
Group=${RUN_GROUP}
WorkingDirectory=${APP_DIR}
Environment=SENTINEL_CONF=${CONF_FILE}
ExecStart=${VENV_PYTHON} ${APP_DIR}/app.py
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=sentinel-alert

# Hardening
PrivateTmp=yes
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
UNIT

ok "Service file written."

# ── enable & start ─────────────────────────────────────────────────────────
echo ""
echo -e "${CYN}── Enabling Service ─────────────────────────────${NC}"
systemctl daemon-reload
systemctl enable sentinel-alert
ok "Enabled (will start on boot)."

echo ""
read -rp "  Start sentinel-alert now? [Y/n]: " START_NOW
START_NOW="${START_NOW:-y}"
if [[ "${START_NOW,,}" == "y" ]]; then
    systemctl restart sentinel-alert
    sleep 2
    if systemctl is-active --quiet sentinel-alert; then
        ok "Service is running."
    else
        warn "Service failed to start. Check logs:"
        warn "  journalctl -u sentinel-alert -n 40 --no-pager"
        exit 1
    fi
else
    info "Start manually: sudo systemctl start sentinel-alert"
fi

# ── summary ────────────────────────────────────────────────────────────────
# Read port from config if available, fallback to what was configured
_PORT="${SERVER_PORT:-5056}"
if [[ -f "$CONF_FILE" ]]; then
    _PORT=$(conf_value server port)
    _PORT="${_PORT:-5056}"
fi

echo ""
echo -e "${CYN}╔═══════════════════════════════════════════════╗${NC}"
echo -e "${CYN}║              Setup complete!                  ║${NC}"
echo -e "${CYN}╚═══════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  Web UI   : ${GRN}http://$(hostname -I | awk '{print $1}'):${_PORT}${NC}"
echo -e "  Login    : ${GRN}LDAP ([ldap] in the config)${NC}; the local account '${AUTH_USER:-admin}' only from this machine:"
echo -e "             ${CYN}ssh -L ${_PORT}:127.0.0.1:${_PORT} <this host>${NC}, then http://localhost:${_PORT}"
echo -e "  Config   : ${CYN}$CONF_FILE${NC}"
echo -e "  Logs     : ${CYN}journalctl -u sentinel-alert -f${NC}"
echo -e "  Status   : ${CYN}systemctl status sentinel-alert${NC}"
echo -e "  Restart  : ${CYN}sudo systemctl restart sentinel-alert${NC}"
echo ""
if [[ -f "$APP_DIR/data/GeoLite2-City.mmdb" ]]; then
    echo -e "  GeoIP    : ${GRN}GeoLite2-City installed${NC}"
else
    echo -e "  GeoIP    : ${YLW}Missing — set the MaxMind key in $CONF_FILE ([geoip] license_key)${NC}"
    echo -e "             ${YLW}and run: sudo $APP_DIR/setup.sh --reconf${NC}"
fi
echo ""
