"""A logged-out user must be told to log in.

API data is behind login. The frontend reacted to a 401 response in only
one place out of ninety-nine `fetch` calls — everywhere else the response
was dropped and nothing was drawn, so the user saw empty panels without
any message. A single wrapper around `fetch` solves it; the test makes sure it
stays there and does not also take over the login path.
"""
import os
import re
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_UI = os.path.join(_ROOT, "static", "js", "00-ui.js")
_HTML = os.path.join(_ROOT, "static", "index.html")


def _source(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class Test401Message(unittest.TestCase):

    def setUp(self):
        self.ui = _source(_UI)

    def test_fetch_wrapper_exists(self):
        self.assertIn("window.fetch = async function", self.ui)
        self.assertIn("r.status === 401", self.ui)

    def test_wrapper_is_in_first_loaded_file(self):
        """Modules loaded later already call fetch — the wrapper must come first."""
        html = _source(_HTML)
        order = re.findall(r'static/js/(\d\d)-[a-z]+\.js', html)
        self.assertTrue(order, "index.html has no scripts")
        self.assertEqual(order[0], "00",
                         "00-ui.js must be loaded first")

    def test_login_path_is_exception(self):
        """There 401 means wrong credentials and the form shows the message."""
        self.assertIn("'/api/login'", self.ui)

    def test_message_is_not_repeated(self):
        """Otherwise parallel requests would show it several times."""
        self.assertIn("alreadyNotified", self.ui)

    def test_response_is_returned_unchanged(self):
        """The caller must still get its response, including the status code."""
        self.assertRegex(self.ui, r"return r;")

    def test_evaluation_must_not_break_response(self):
        self.assertIn("catch (e)", self.ui)

    def test_overlay_is_revealed(self):
        self.assertIn("classList.remove('hidden')", self.ui)
        self.assertIn("login-overlay", self.ui)


if __name__ == "__main__":
    unittest.main()

    def test_login_window_does_not_pop_up_by_itself(self):
        """A logged-out user should see the globe and the LOGIN button, not a window over it.
        The window opens by itself only when an existing login expires."""
        self.assertIn("_isAuthenticated", self.ui)

