"""LDAPS must check the server certificate."""
import pathlib
import ssl

import ldaptls


def test_tls_is_verified_by_default_and_can_be_switched_off():
    assert ldaptls.server("ldaps://ldap.example.org", 636, True).tls.validate == ssl.CERT_REQUIRED
    assert ldaptls.server("ldap.example.org", 636, True, verify=False).tls.validate == ssl.CERT_NONE
    assert ldaptls.server("ldap.example.org", 389, False).tls is None


def test_login_uses_it():
    root = pathlib.Path(__file__).resolve().parent.parent
    text = (root / "ldapauth.py").read_text()
    assert "ldaptls.server(" in text and "ldap3.Server(" not in text
