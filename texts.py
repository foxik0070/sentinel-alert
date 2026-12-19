"""Server-generated texts in Czech and English.

Push notifications and scheduled reports use the configured language
(``[ui] language``). Live log events carry both variants (``msg_i18n``) and the
browser shows the one matching its UI language; ``msg`` stays English for
other consumers.
"""
import conf

TEXTS = {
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
    "watch_log": {"cs": "⭐ SLEDOVANÁ IP {ip} — {proto} ({country})",
                  "en": "⭐ WATCHLIST {ip} — {proto} ({country})"},
    "selftest_down": {"cs": "SELF-TEST: {name} nedostupný ({host})",
                      "en": "SELF-TEST: {name} unreachable ({host})"},
    "selftest_bad": {"cs": "SELF-TEST: nedostupné hosty ({n}) — {names}",
                     "en": "SELF-TEST: {n} host(s) unreachable — {names}"},
    "selftest_ok": {"cs": "SELF-TEST: všech {n} hostů OK",
                    "en": "SELF-TEST: all {n} hosts OK"},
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
