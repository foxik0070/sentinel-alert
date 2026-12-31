"""Server-generated texts in Czech and English.

Push notifications and scheduled reports use the configured language
(``[ui] language``). Live log events carry both variants (``msg_i18n``) and the
browser shows the one matching its UI language; ``msg`` stays English for
other consumers.
"""
import conf

TEXTS = {
    "alert_test": {"cs": "Zkušební zpráva: tento kanál upozornění funguje", "en": "Test message: this alert channel works"},
    "svc_down_title": {"cs": "SLUŽBA NEDOSTUPNÁ", "en": "SERVICE DOWN"},
    "svc_down_body": {"cs": "{name}: {n}× po sobě neúspěch ({why})", "en": "{name}: failed {n} times in a row ({why})"},
    "svc_up_title": {"cs": "SLUŽBA OPĚT BĚŽÍ", "en": "SERVICE UP AGAIN"},
    "svc_up_body": {"cs": "{name} opět odpovídá", "en": "{name} answers again"},
    "svc_cert_title": {"cs": "KONČÍ CERTIFIKÁT", "en": "CERTIFICATE EXPIRES"},
    "svc_cert_body": {"cs": "{name}: certifikát vyprší za {n} dní", "en": "{name}: the certificate expires in {n} days"},
    "port_title": {"cs": "NOVÝ OTEVŘENÝ PORT", "en": "NEW OPEN PORT"},
    "port_body": {"cs": "{name} ({ip}) má nově otevřené porty: {ports}", "en": "{name} ({ip}) has newly open ports: {ports}"},
    "spike_title": {"cs": "ŠPIČKA ÚTOKŮ", "en": "ATTACK SPIKE"},
    "spike_body": {"cs": "{n} útoků za 10 min ({f}× nad normálem)",
                   "en": "{n} attacks in 10 min ({f}× above normal)"},
    "spike_log": {"cs": "⚠ ŠPIČKA ÚTOKŮ: {n} útoků/10 min ({f}× nad normálem)",
                  "en": "⚠ ATTACK SPIKE: {n} attacks/10 min ({f}× baseline)"},
    "newdev_title": {"cs": "NOVÉ ZAŘÍZENÍ", "en": "NEW DEVICE"},
    "newdev_body": {"cs": "{name} ({ip}) se objevilo v LAN",
                    "en": "{name} ({ip}) appeared in the LAN"},
    "newdev_log": {"cs": "NOVÉ ZAŘÍZENÍ v LAN: {name} ({ip})",
                   "en": "NEW DEVICE in LAN: {name} ({ip})"},
    "offline_title": {"cs": "ZAŘÍZENÍ OFFLINE", "en": "DEVICE OFFLINE"},
    "offline_body": {"cs": "{name} ({ip}) přestalo odpovídat",
                     "en": "{name} ({ip}) stopped responding"},
    "offline_log": {"cs": "ZAŘÍZENÍ OFFLINE: {name} ({ip})",
                    "en": "DEVICE OFFLINE: {name} ({ip})"},
    "watch_title": {"cs": "SLEDOVANÁ IP", "en": "WATCHLIST HIT"},
    "watch_body": {"cs": "{ip} — {proto} ({country})", "en": "{ip} — {proto} ({country})"},
    "repeated": {"cs": "(a dalších {n} od minulé zprávy)", "en": "(and {n} more since the last message)"},
    "watch_log": {"cs": "⭐ SLEDOVANÁ IP {ip} — {proto} ({country})",
                  "en": "⭐ WATCHLIST {ip} — {proto} ({country})"},
    "selftest_down": {"cs": "SELF-TEST: {name} nedostupný ({host})",
                      "en": "SELF-TEST: {name} unreachable ({host})"},
    "selftest_bad": {"cs": "SELF-TEST: nedostupné hosty ({n}) — {names}",
                     "en": "SELF-TEST: {n} host(s) unreachable — {names}"},
    "selftest_ok": {"cs": "SELF-TEST: všech {n} hostů OK",
                    "en": "SELF-TEST: all {n} hosts OK"},
    "webmaze_log": {"cs": "webové bludiště: {ip}, hloubka {depth}, {requests} požadavků ({services})",
                    "en": "web maze: {ip}, depth {depth}, {requests} requests ({services})"},
    "hp_delivery_title": {"cs": "HONEYPOT NEPŘEDÁVÁ UDÁLOSTI", "en": "HONEYPOT CANNOT DELIVER"},
    "hp_delivery_body": {"cs": "Honeypot nemůže předat události webové službě, útoky se neukládají ani neblokují",
                         "en": "The honeypot cannot deliver events to the web service: attacks are not stored or blocked"},
    "hp_delivery_ok_title": {"cs": "HONEYPOT OPĚT PŘEDÁVÁ", "en": "HONEYPOT DELIVERS AGAIN"},
    "hp_delivery_ok_body": {"cs": "Honeypot opět předává události", "en": "The honeypot delivers events again"},
    "hp_reopened_title": {"cs": "HONEYPOT: SOCKET OBNOVEN", "en": "HONEYPOT: SOCKET REOPENED"},
    "hp_reopened_body": {"cs": "Socket pro události honeypotu nefungoval, byl znovu otevřen",
                         "en": "The honeypot's event socket was not working and has been reopened"},
    "hp_silence_title": {"cs": "HONEYPOT MLČÍ", "en": "HONEYPOT SILENT"},
    "hp_silence_body": {"cs": "Honeypot nezaznamenal nic od {since}, na tuto instanci neobvykle dlouho",
                        "en": "The honeypot has recorded nothing since {since}, unusually long for this instance"},
    "hp_silence_ok_title": {"cs": "HONEYPOT OPĚT ZAZNAMENÁVÁ", "en": "HONEYPOT RECORDS AGAIN"},
    "hp_silence_ok_body": {"cs": "Honeypot opět zaznamenává útoky", "en": "The honeypot records attacks again"},
    "hp_off_body": {"cs": "Honeypot je vypnutý v konfiguraci", "en": "The honeypot is switched off in the configuration"},
    "backup_plain_log": {"cs": "Zálohy nejsou šifrované; klíč vyrobí backup_cli.py --new-key (viz dokumentace)",
                         "en": "Backups are not encrypted; backup_cli.py --new-key makes the key (see the documentation)"},
    "job_db_failed_log": {"cs": "Noční údržba databáze selhala: {why}", "en": "Nightly database maintenance failed: {why}"},
    "job_report_failed_log": {"cs": "Denní report se nevytvořil: {why}", "en": "The daily report was not made: {why}"},
    "backup_failed_log": {"cs": "Záloha se nezapisuje: {why}", "en": "Backups cannot be written: {why}"},
    "rt_key_title": {"cs": "ROUTER: BLOKOVÁNÍ NEFUNGUJE", "en": "ROUTER: BLOCKING FAILS"},
    "rt_key_body": {"cs": "SSH klíč k routeru chybí nebo nejde přečíst a přihlášení selhává, útočníci se neblokují",
                    "en": "The SSH key for the router is missing or not readable and the login fails: attackers are not blocked"},
    "rt_connect_title": {"cs": "ROUTER: BLOKOVÁNÍ NEFUNGUJE", "en": "ROUTER: BLOCKING FAILS"},
    "rt_connect_body": {"cs": "K routeru se nelze přihlásit (odmítnutý klíč nebo router neodpovídá), útočníci se neblokují",
                        "en": "Cannot log in to the router (key refused or router not answering): attackers are not blocked"},
    "rt_block_title": {"cs": "ROUTER: BLOKOVÁNÍ NEFUNGUJE", "en": "ROUTER: BLOCKING FAILS"},
    "rt_block_body": {"cs": "Router odmítá příkazy k blokování, útočníci se neblokují",
                      "en": "The router refuses the block commands: attackers are not blocked"},
    "rt_ok_title": {"cs": "ROUTER: BLOKOVÁNÍ OBNOVENO", "en": "ROUTER: BLOCKING WORKS AGAIN"},
    "rt_ok_body": {"cs": "Blokování na routeru opět funguje", "en": "Blocking on the router works again"},
    "rt_off_title": {"cs": "ROUTER: BLOKOVÁNÍ VYPNUTO", "en": "ROUTER: BLOCKING SWITCHED OFF"},
    "rt_off_body": {"cs": "Automatické blokování na routeru je vypnuté, nehlídá se",
                    "en": "Automatic blocking on the router is switched off and no longer watched"},
    "rt_push_off_title": {"cs": "ROUTER: SSH POSÍLÁNÍ VYPNUTO", "en": "ROUTER: SSH PUSH SWITCHED OFF"},
    "rt_push_off_body": {"cs": "Posílání bloků na router přes SSH je vypnuté, nehlídá se",
                         "en": "Sending blocks to the router over SSH is switched off and no longer watched"},
    "rp_silent_title": {"cs": "ROUTER: NESTAHUJE SEZNAM", "en": "ROUTER: NOT FETCHING"},
    "rp_silent_body": {"cs": "Router {name} si od {since} nestáhl seznam blokovaných adres, změny se k němu touto cestou nedostávají",
                       "en": "Router {name} has not asked for its block list since {since}: changes do not reach it this way"},
    "rp_ok_title": {"cs": "ROUTER: OPĚT STAHUJE", "en": "ROUTER: FETCHING AGAIN"},
    "rp_ok_body": {"cs": "Router {name} si opět stahuje seznam blokovaných adres",
                   "en": "Router {name} fetches its block list again"},
    "rp_off_title": {"cs": "ROUTER: STAHOVÁNÍ SE NEHLÍDÁ", "en": "ROUTER: FETCHING NOT WATCHED"},
    "rp_off_body": {"cs": "Klíč routeru {name} je zrušený nebo je stahování vypnuté, nehlídá se",
                    "en": "The key of router {name} is revoked or fetching is switched off: no longer watched"},
    "rf_full_title": {"cs": "ROUTER: SEZNAM JE PŘÍLIŠ DLOUHÝ", "en": "ROUTER: LIST TOO LONG"},
    "rf_full_body": {"cs": "Blokovaných adres je {n}, router si jich stáhne nejvýš {limit}: nejstarší na něm blokované nejsou",
                     "en": "{n} addresses are blocked, the router can fetch at most {limit}: the oldest are not blocked there"},
    "rf_ok_title": {"cs": "ROUTER: SEZNAM SE OPĚT VEJDE", "en": "ROUTER: LIST FITS AGAIN"},
    "rf_ok_body": {"cs": "Router si opět stahuje všechny blokované adresy", "en": "The router fetches every blocked address again"},
    "rep_title": {"cs": "DENNÍ REPORT", "en": "DAILY REPORT"},
    "rep_attacks": {"cs": "útoků / 24h", "en": "attacks / 24h"},
    "rep_bans": {"cs": "fail2ban banů", "en": "fail2ban bans"},
    "rep_devices": {"cs": "zařízení online", "en": "devices online"},
    "rep_by_vector": {"cs": "ÚTOKY PODLE VEKTORU", "en": "ATTACKS BY VECTOR"},
    "rep_top": {"cs": "TOP ÚTOČNÍCI", "en": "TOP ATTACKERS"},
    "rep_country": {"cs": "Země", "en": "Country"},
    "rep_count": {"cs": "Útoků", "en": "Attacks"},
    "rep_footer": {"cs": "Vygenerováno automaticky · Sentinel-Alert",
                   "en": "Generated automatically · Sentinel-Alert"},
}


def lang_or_default(lang=None) -> str:
    lang = (lang or "").lower()
    return lang if lang in ("cs", "en") else conf.LANGUAGE


def t(key: str, lang=None, **kw) -> str:
    return TEXTS[key][lang_or_default(lang)].format(**kw)


def both(key: str, **kw) -> dict:
    return {lang: text.format(**kw) for lang, text in TEXTS[key].items()}


def log_event(key: str, **kw) -> dict:
    """Fields for a live log event: English ``msg`` plus both variants."""
    variants = both(key, **kw)
    return {"msg": variants["en"], "msg_i18n": variants}
