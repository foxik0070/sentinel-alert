"""Login against LDAP — the same model Sentinel uses.

Works against OpenLDAP, lldap and any other server that speaks plain LDAP:
the only difference is in the configuration (name attribute and DN shape), not in the code.

The procedure is deliberately two-phase: a service account finds the user's DN and then
a bind with THEIR password is tried. So the server verifies it; the password is never compared
or stored.

When LDAP is not enabled, not reachable or `ldap3` is missing, None is returned
and the caller continues with local accounts. An unavailable LDAP must not mean that
nobody can get in.
"""
import logging

import conf

log = logging.getLogger("ldapauth")

# The role is returned in the same form the token already uses: "a" = admin,
# "v" = viewer (read only).
ROLE_ADMIN = "a"
ROLE_VIEWER = "v"
# A right password of an account nobody gave a role: it is never put into a session token.
ROLE_NONE = "n"


def is_enabled():
    return bool(getattr(conf, "LDAP_ENABLED", False))


def _server_url():
    host = (getattr(conf, "LDAP_HOST", "") or "").strip()
    if not host:
        return ""
    if host.startswith(("ldap://", "ldaps://")):
        return host
    return "ldaps://%s" % host if getattr(conf, "LDAP_USE_SSL", False) else "ldap://%s" % host


def _role_from_config(username):
    """Role from the lists in the configuration (or default_role); None when the account has none."""
    name = (username or "").strip().lower()
    admins = [x.strip().lower() for x in (getattr(conf, "LDAP_ADMINS", []) or [])]
    viewers = [x.strip().lower() for x in (getattr(conf, "LDAP_VIEWERS", []) or [])]
    if name in admins:
        return ROLE_ADMIN
    if name in viewers or getattr(conf, "LDAP_DEFAULT_ROLE", "") == "viewer":
        return ROLE_VIEWER
    return None


def authenticate(username, password):
    """Returns "a"/"v" on success, ROLE_NONE when the password is right but no role is assigned, None when
    verification failed."""
    if not is_enabled():
        return None
    if not username or not password:
        # An unconfigured server accepts an empty password as an anonymous bind,
        # which would let anyone through. So it is not let in here at all.
        return None

    url = _server_url()
    if not url:
        log.warning("LDAP: host is not set, skipping login")
        return None

    try:
        import ldap3
        from ldap3.utils.conv import escape_filter_chars
    except Exception:
        log.warning("LDAP: the ldap3 library is missing, skipping login")
        return None

    import ldaptls
    server = ldaptls.server(url, getattr(conf, "LDAP_PORT", 389) or 389, getattr(conf, "LDAP_USE_SSL", False),
                            getattr(conf, "LDAP_VERIFY_TLS", True), getattr(conf, "LDAP_CA_CERT", ""),
                            connect_timeout=5)
    base = ",".join(x for x in (getattr(conf, "LDAP_SEARCH_USER_DN", ""),
                                getattr(conf, "LDAP_BASE_DN", "")) if x)
    attr = getattr(conf, "LDAP_USER_LOGIN_ATTR", "uid") or "uid"

    service = None
    try:
        service = ldap3.Connection(
            server,
            user=getattr(conf, "LDAP_BIND_DN", None) or None,
            password=getattr(conf, "LDAP_BIND_PASSWORD", None) or None,
            auto_bind=True)
        # The name from the user MUST be escaped: otherwise characters like
        # `*` or `)` would become part of the filter and the query could be rewritten.
        search_filter = "(%s=%s)" % (attr, escape_filter_chars(username))
        service.search(base, search_filter, attributes=[attr])
        if not service.entries:
            log.warning("LDAP: user not found")
            return None
        dn = service.entries[0].entry_dn
    except Exception as e:
        hint = " - the server certificate is not trusted: set [ldap] ca_cert (or verify_tls = false)" \
            if "certificate" in str(e).lower() else ""
        log.error("LDAP: search failed: %s: %s%s", type(e).__name__, e, hint)
        return None
    finally:
        try:
            if service is not None:
                service.unbind()
        except Exception:
            pass

    user = None
    try:
        user = ldap3.Connection(server, user=dn, password=password, auto_bind=True)
        if not user.bound:
            return None
    except Exception as e:
        # A wrong password is a normal state, not a fault — hence only a log entry.
        log.warning("LDAP: user bind failed: %s", type(e).__name__)
        return None
    finally:
        try:
            if user is not None:
                user.unbind()
        except Exception:
            pass

    role = _role_from_config(username)
    if not role:
        log.warning("LDAP: the password is right, but the account is on no list of [ldap] - no access")
        return ROLE_NONE
    log.info("LDAP: login succeeded, role=%s", role)
    return role
