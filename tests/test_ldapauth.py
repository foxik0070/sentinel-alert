"""Login against LDAP.

Mainly guards what would silently weaken security: that an empty password
does not pass as an anonymous bind, that the name from the user is escaped (otherwise
the filter could be rewritten) and that neither an unknown user nor a wrong password gets
a role. And that an unavailable LDAP does not mean nobody can get in.
"""
import sys
import types
import unittest
from unittest import mock

import conf
import ldaptls  # noqa: F401  (loads the real ldap3 before the fake one takes its place)
import ldapauth


class _FakeEntry(object):
    def __init__(self, dn):
        self.entry_dn = dn


class _FakeConnection(object):
    def __init__(self, server, user=None, password=None, auto_bind=False):
        self.user = user
        self.password = password
        self.bound = True
        self.entries = []
        _FakeConnection.calls.append({"user": user, "password": password})
        if _FakeConnection.fail_bind_for == user:
            raise RuntimeError("bind failed")

    def search(self, base, search_filter, attributes=None):
        _FakeConnection.filters.append(search_filter)
        self.entries = list(_FakeConnection.findings)

    def unbind(self):
        pass


def _install_fake_ldap3():
    _FakeConnection.calls = []
    _FakeConnection.filters = []
    _FakeConnection.findings = [_FakeEntry("uid=jdoe,ou=people,dc=x")]
    _FakeConnection.fail_bind_for = None

    m = types.ModuleType("ldap3")
    m.Server = lambda *a, **kw: object()
    m.Connection = _FakeConnection
    utils = types.ModuleType("ldap3.utils")
    conv = types.ModuleType("ldap3.utils.conv")

    def _escape(s):
        # Simplification of real escaping — for the test it is enough that the characters
        # are NOT passed through as they came.
        return (s.replace("\\", r"\5c").replace("*", r"\2a")
                 .replace("(", r"\28").replace(")", r"\29"))

    conv.escape_filter_chars = _escape
    utils.conv = conv
    m.utils = utils
    sys.modules["ldap3"] = m
    sys.modules["ldap3.utils"] = utils
    sys.modules["ldap3.utils.conv"] = conv
    return m


class Base(unittest.TestCase):
    def setUp(self):
        _install_fake_ldap3()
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
            mock.patch.object(conf, "LDAP_ADMINS", ["adminuser"], create=True),
            mock.patch.object(conf, "LDAP_VIEWERS", ["reader"], create=True),
        ]
        for x in self.p:
            x.start()
            self.addCleanup(x.stop)
        self.addCleanup(lambda: sys.modules.pop("ldap3", None))


class TestDisabled(Base):
    def test_disabled_ldap_does_nothing(self):
        with mock.patch.object(conf, "LDAP_ENABLED", False):
            self.assertIsNone(ldapauth.authenticate("jdoe", "secret"))

    def test_no_hosts_does_nothing(self):
        with mock.patch.object(conf, "LDAP_HOST", ""):
            self.assertIsNone(ldapauth.authenticate("jdoe", "secret"))


class TestSecurity(Base):
    def test_empty_password_rejected(self):
        """An unconfigured server would take an empty password as an anonymous bind."""
        self.assertIsNone(ldapauth.authenticate("jdoe", ""))
        self.assertIsNone(ldapauth.authenticate("jdoe", None))
        self.assertEqual(_FakeConnection.calls, [], "it should not have connected at all")

    def test_empty_name_rejected(self):
        self.assertIsNone(ldapauth.authenticate("", "secret"))

    def test_name_is_escaped(self):
        """Without escaping `*` or `)` would rewrite the filter."""
        ldapauth.authenticate("jd*oe)", "secret")
        self.assertTrue(_FakeConnection.filters, "the filter was not built")
        search_filter = _FakeConnection.filters[0]
        self.assertNotIn("*", search_filter)
        self.assertNotIn("jd*oe)", search_filter)

    def test_user_password_goes_only_to_their_bind(self):
        """The password is never compared — the server verifies it."""
        ldapauth.authenticate("jdoe", "secretpass")
        first = _FakeConnection.calls[0]
        self.assertEqual(first["user"], "cn=svc,dc=x")
        self.assertNotEqual(first["password"], "secretpass")
        second = _FakeConnection.calls[1]
        self.assertEqual(second["user"], "uid=jdoe,ou=people,dc=x")
        self.assertEqual(second["password"], "secretpass")


class TestResult(Base):
    def test_user_not_found(self):
        _FakeConnection.findings = []
        self.assertIsNone(ldapauth.authenticate("nobody", "secret"))

    def test_wrong_password(self):
        _FakeConnection.fail_bind_for = "uid=jdoe,ou=people,dc=x"
        self.assertIsNone(ldapauth.authenticate("jdoe", "wrongpass"))

    def test_admin_role_from_list(self):
        _FakeConnection.findings = [_FakeEntry("uid=adminuser,ou=people,dc=x")]
        self.assertEqual(ldapauth.authenticate("adminuser", "secret"), ldapauth.ROLE_ADMIN)

    def test_unlisted_user_has_no_role(self):
        """A right password alone gives nothing: a role has to be assigned."""
        with mock.patch.object(conf, "LDAP_DEFAULT_ROLE", "", create=True):
            self.assertEqual(ldapauth.authenticate("anyone", "secret"), ldapauth.ROLE_NONE)

    def test_unreachable_server_returns_none(self):
        def _explode(*a, **kw):
            raise OSError("connection refused")
        sys.modules["ldap3"].Connection = _explode
        self.assertIsNone(ldapauth.authenticate("jdoe", "secret"))


class TestServerUrl(Base):
    def test_without_ssl(self):
        self.assertEqual(ldapauth._server_url(), "ldap://ldap.example")

    def test_with_ssl(self):
        with mock.patch.object(conf, "LDAP_USE_SSL", True):
            self.assertEqual(ldapauth._server_url(), "ldaps://ldap.example")

    def test_given_scheme_is_kept(self):
        with mock.patch.object(conf, "LDAP_HOST", "ldaps://jiny:636"):
            self.assertEqual(ldapauth._server_url(), "ldaps://jiny:636")


if __name__ == "__main__":
    unittest.main()
