"""Prihlaseni proti LDAP — stejny model jako ma Sentinel.

Funguje proti OpenLDAP, lldap i jinemu serveru, ktery umi obycejny LDAP:
rozdil je jen v konfiguraci (jmenny atribut a podoba DN), ne v kodu.

Postup je zamerne dvoufazovy: servisnim uctem se najde DN uzivatele a pak
se zkusi bind JEHO heslem. Overuje tedy server, heslo se nikde neporovnava
ani neuklada.

Kdyz LDAP neni zapnuty, neni dostupny nebo `ldap3` chybi, vraci se None
a volajici pokracuje lokalnimi ucty. Nedostupny LDAP nesmi znamenat, ze
se nedostane dovnitr nikdo.
"""
import logging

import conf

log = logging.getLogger("ldapauth")

# Role se vraci v tomtez tvaru, jaky uz pouziva token: "a" = admin,
# "v" = viewer (jen cteni).
ROLE_ADMIN = "a"
ROLE_VIEWER = "v"


def je_zapnuty():
    return bool(getattr(conf, "LDAP_ENABLED", False))


def _server_url():
    host = (getattr(conf, "LDAP_HOST", "") or "").strip()
    if not host:
        return ""
    if host.startswith(("ldap://", "ldaps://")):
        return host
    return "ldaps://%s" % host if getattr(conf, "LDAP_USE_SSL", False) else "ldap://%s" % host


def _role_z_konfigurace(username):
    """Role podle seznamu v konfiguraci. Nenajde-li se, je to ctenar.

    Zamerne NE opacne: nove jmeno v LDAPu nema dostat pravo zapisu jen
    tim, ze se objevi.
    """
    jmeno = (username or "").strip().lower()
    admins = [x.strip().lower() for x in (getattr(conf, "LDAP_ADMINS", []) or [])]
    viewers = [x.strip().lower() for x in (getattr(conf, "LDAP_VIEWERS", []) or [])]
    if jmeno in admins:
        return ROLE_ADMIN
    if jmeno in viewers:
        return ROLE_VIEWER
    return ROLE_VIEWER


def authenticate(username, password):
    """Vraci "a"/"v" pri uspechu, None kdyz se overit nepodarilo."""
    if not je_zapnuty():
        return None
    if not username or not password:
        # Prazdne heslo prijme nekonfigurovany server jako anonymni bind,
        # cimz by prosel kdokoli. Proto se sem vubec nepusti.
        return None

    url = _server_url()
    if not url:
        log.warning("LDAP: neni nastaven host, prihlaseni se preskakuje")
        return None

    try:
        import ldap3
        from ldap3.utils.conv import escape_filter_chars
    except Exception:
        log.warning("LDAP: chybi knihovna ldap3, prihlaseni se preskakuje")
        return None

    server = ldap3.Server(url, port=int(getattr(conf, "LDAP_PORT", 389) or 389),
                          use_ssl=bool(getattr(conf, "LDAP_USE_SSL", False)),
                          connect_timeout=5)
    base = ",".join(x for x in (getattr(conf, "LDAP_SEARCH_USER_DN", ""),
                                getattr(conf, "LDAP_BASE_DN", "")) if x)
    attr = getattr(conf, "LDAP_USER_LOGIN_ATTR", "uid") or "uid"

    sluzba = None
    try:
        sluzba = ldap3.Connection(
            server,
            user=getattr(conf, "LDAP_BIND_DN", None) or None,
            password=getattr(conf, "LDAP_BIND_PASSWORD", None) or None,
            auto_bind=True)
        # Jmeno od uzivatele se MUSI escapovat: jinak by se znaky jako
        # `*` nebo `)` staly soucasti filtru a dotaz by slo prepsat.
        filtr = "(%s=%s)" % (attr, escape_filter_chars(username))
        sluzba.search(base, filtr, attributes=[attr])
        if not sluzba.entries:
            log.warning("LDAP: uzivatel nenalezen")
            return None
        dn = sluzba.entries[0].entry_dn
    except Exception as e:
        log.error("LDAP: vyhledani selhalo: %s: %s", type(e).__name__, e)
        return None
    finally:
        try:
            if sluzba is not None:
                sluzba.unbind()
        except Exception:
            pass

    uzivatel = None
    try:
        uzivatel = ldap3.Connection(server, user=dn, password=password, auto_bind=True)
        if not uzivatel.bound:
            return None
    except Exception as e:
        # Spatne heslo je bezny stav, ne porucha — proto jen zaznam.
        log.warning("LDAP: bind uzivatele neprosel: %s", type(e).__name__)
        return None
    finally:
        try:
            if uzivatel is not None:
                uzivatel.unbind()
        except Exception:
            pass

    role = _role_z_konfigurace(username)
    log.info("LDAP: prihlaseni proslo, role=%s", role)
    return role
