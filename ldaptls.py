"""The LDAP server object with certificate verification.

ldap3 verifies nothing by default (CERT_NONE), so a machine on the path could answer any login with "yes" and read
the passwords. And with Python 3.12+ its own host name check does not know addresses: a certificate issued for an IP
address was never matched."""
import ipaddress
import ssl

import ldap3
import ldap3.core.tls as _ldap3_tls

_match_name = _ldap3_tls.match_hostname


def _match_hostname(cert, hostname):
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        return _match_name(cert, hostname)
    for kind, value in (cert or {}).get("subjectAltName", ()):
        if kind == "IP Address" and ipaddress.ip_address(value.strip()) == address:
            return None
    raise _ldap3_tls.CertificateError("the certificate is not issued for the address %s" % hostname)


_ldap3_tls.match_hostname = _match_hostname


def server(host, port, use_ssl, verify=True, ca_cert="", **kwargs):
    """`host` may carry ldap:// or ldaps://. With TLS the certificate is checked against `ca_cert`, or against the
    system certificate store when no file is given."""
    secure = bool(use_ssl) or str(host).lower().startswith("ldaps://")
    tls = None
    if secure:
        tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if verify else ssl.CERT_NONE,
                        ca_certs_file=(ca_cert or None) if verify else None)
    return ldap3.Server(host, port=int(port), use_ssl=secure, tls=tls, **kwargs)
