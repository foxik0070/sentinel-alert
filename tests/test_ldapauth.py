"""Prihlaseni proti LDAP.

Hlida se hlavne to, co by tise oslabilo bezpecnost: ze prazdne heslo
neprojde jako anonymni bind, ze se jmeno od uzivatele escapuje (jinak by
slo prepsat filtr) a ze nenalezeny uzivatel ani spatne heslo nedostanou
roli. A ze nedostupny LDAP neznamena, ze se nedostane dovnitr nikdo.
"""
import sys
import types
import unittest
from unittest import mock

import conf
import ldapauth


class _FalesnyZaznam(object):
    def __init__(self, dn):
        self.entry_dn = dn


class _FalesneSpojeni(object):
    def __init__(self, server, user=None, password=None, auto_bind=False):
        self.user = user
        self.password = password
        self.bound = True
        self.entries = []
        _FalesneSpojeni.volani.append({"user": user, "password": password})
        if _FalesneSpojeni.selhat_bind_pro == user:
            raise RuntimeError("bind failed")

    def search(self, base, filtr, attributes=None):
        _FalesneSpojeni.filtry.append(filtr)
        self.entries = list(_FalesneSpojeni.nalezy)

    def unbind(self):
        pass


def _nainstaluj_falesne_ldap3():
    _FalesneSpojeni.volani = []
    _FalesneSpojeni.filtry = []
    _FalesneSpojeni.nalezy = [_FalesnyZaznam("uid=jdoe,ou=people,dc=x")]
    _FalesneSpojeni.selhat_bind_pro = None

    m = types.ModuleType("ldap3")
    m.Server = lambda *a, **kw: object()
    m.Connection = _FalesneSpojeni
    utils = types.ModuleType("ldap3.utils")
    conv = types.ModuleType("ldap3.utils.conv")

    def _escape(s):
        # Zjednoduseni skutecneho escapovani — pro test staci, ze se znaky
        # NEPROPUSTI tak, jak prisly.
        return (s.replace("\\", r"\5c").replace("*", r"\2a")
                 .replace("(", r"\28").replace(")", r"\29"))

    conv.escape_filter_chars = _escape
    utils.conv = conv
    m.utils = utils
    sys.modules["ldap3"] = m
    sys.modules["ldap3.utils"] = utils
    sys.modules["ldap3.utils.conv"] = conv
    return m


class Zaklad(unittest.TestCase):
    def setUp(self):
        _nainstaluj_falesne_ldap3()
        self.p = [
            mock.patch.object(conf, "LDAP_ENABLED", True, create=True),
            mock.patch.object(conf, "LDAP_HOST", "ldap.example", create=True),
            mock.patch.object(conf, "LDAP_PORT", 389, create=True),
            mock.patch.object(conf, "LDAP_USE_SSL", False, create=True),
            mock.patch.object(conf, "LDAP_BASE_DN", "dc=x", create=True),
            mock.patch.object(conf, "LDAP_SEARCH_USER_DN", "ou=people", create=True),
            mock.patch.object(conf, "LDAP_USER_LOGIN_ATTR", "uid", create=True),
            mock.patch.object(conf, "LDAP_BIND_DN", "cn=svc,dc=x", create=True),
            mock.patch.object(conf, "LDAP_BIND_PASSWORD", "svcpass", create=True),
            mock.patch.object(conf, "LDAP_ADMINS", ["spravce"], create=True),
            mock.patch.object(conf, "LDAP_VIEWERS", ["ctenar"], create=True),
        ]
        for x in self.p:
            x.start()
            self.addCleanup(x.stop)
        self.addCleanup(lambda: sys.modules.pop("ldap3", None))


class TestVypnuto(Zaklad):
    def test_vypnuty_ldap_nic_nedela(self):
        with mock.patch.object(conf, "LDAP_ENABLED", False):
            self.assertIsNone(ldapauth.authenticate("jdoe", "tajne"))

    def test_bez_hostu_nic_nedela(self):
        with mock.patch.object(conf, "LDAP_HOST", ""):
            self.assertIsNone(ldapauth.authenticate("jdoe", "tajne"))


class TestBezpecnost(Zaklad):
    def test_prazdne_heslo_neprojde(self):
        """Nekonfigurovany server by prazdne heslo vzal za anonymni bind."""
        self.assertIsNone(ldapauth.authenticate("jdoe", ""))
        self.assertIsNone(ldapauth.authenticate("jdoe", None))
        self.assertEqual(_FalesneSpojeni.volani, [], "nemelo se vubec spojovat")

    def test_prazdne_jmeno_neprojde(self):
        self.assertIsNone(ldapauth.authenticate("", "tajne"))

    def test_jmeno_se_escapuje(self):
        """Bez escapovani by `*` nebo `)` prepsaly filtr."""
        ldapauth.authenticate("jd*oe)", "tajne")
        self.assertTrue(_FalesneSpojeni.filtry, "filtr se nesestavil")
        filtr = _FalesneSpojeni.filtry[0]
        self.assertNotIn("*", filtr)
        self.assertNotIn("jd*oe)", filtr)

    def test_heslo_uzivatele_jde_jen_na_jeho_bind(self):
        """Heslo se nikde neporovnava — overuje ho server."""
        ldapauth.authenticate("jdoe", "tajneheslo")
        prvni = _FalesneSpojeni.volani[0]
        self.assertEqual(prvni["user"], "cn=svc,dc=x")
        self.assertNotEqual(prvni["password"], "tajneheslo")
        druhy = _FalesneSpojeni.volani[1]
        self.assertEqual(druhy["user"], "uid=jdoe,ou=people,dc=x")
        self.assertEqual(druhy["password"], "tajneheslo")


class TestVysledek(Zaklad):
    def test_nenalezeny_uzivatel(self):
        _FalesneSpojeni.nalezy = []
        self.assertIsNone(ldapauth.authenticate("nikdo", "tajne"))

    def test_spatne_heslo(self):
        _FalesneSpojeni.selhat_bind_pro = "uid=jdoe,ou=people,dc=x"
        self.assertIsNone(ldapauth.authenticate("jdoe", "spatne"))

    def test_role_spravce_ze_seznamu(self):
        _FalesneSpojeni.nalezy = [_FalesnyZaznam("uid=spravce,ou=people,dc=x")]
        self.assertEqual(ldapauth.authenticate("spravce", "tajne"), ldapauth.ROLE_ADMIN)

    def test_kdo_neni_v_seznamu_je_ctenar(self):
        """Nove jmeno v LDAPu nema dostat pravo zapisu jen tim, ze se objevi."""
        self.assertEqual(ldapauth.authenticate("kdokoli", "tajne"), ldapauth.ROLE_VIEWER)

    def test_nedostupny_server_vraci_none(self):
        def _vybuch(*a, **kw):
            raise OSError("spojeni odmitnuto")
        sys.modules["ldap3"].Connection = _vybuch
        self.assertIsNone(ldapauth.authenticate("jdoe", "tajne"))


class TestUrlServeru(Zaklad):
    def test_bez_ssl(self):
        self.assertEqual(ldapauth._server_url(), "ldap://ldap.example")

    def test_se_ssl(self):
        with mock.patch.object(conf, "LDAP_USE_SSL", True):
            self.assertEqual(ldapauth._server_url(), "ldaps://ldap.example")

    def test_uvedene_schema_se_zachova(self):
        with mock.patch.object(conf, "LDAP_HOST", "ldaps://jiny:636"):
            self.assertEqual(ldapauth._server_url(), "ldaps://jiny:636")


if __name__ == "__main__":
    unittest.main()
