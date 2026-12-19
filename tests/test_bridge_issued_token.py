"""The bridge keeps the token that Sentinel issues in answer to the shared registration token."""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import bridge  # noqa: E402


class R:
    def __init__(self, data):
        self._d = data

    def json(self):
        if isinstance(self._d, Exception):
            raise self._d
        return self._d


class TestAdopt(unittest.TestCase):
    def setUp(self):
        self._cfg, self._tok = bridge.CFG_PATH, bridge.SENTINEL_TOKEN
        self.tmp = tempfile.mkdtemp()
        bridge.CFG_PATH = Path(self.tmp) / "sentinel.json"
        self.shared = os.urandom(8).hex()
        self.own = os.urandom(8).hex()
        bridge.SENTINEL_TOKEN = self.shared

    def tearDown(self):
        bridge.CFG_PATH, bridge.SENTINEL_TOKEN = self._cfg, self._tok

    def test_the_issued_token_is_used_and_saved(self):
        self.assertTrue(bridge.adopt_issued_token(R({"status": "success", "issued_token": self.own})))
        self.assertEqual(bridge.SENTINEL_TOKEN, self.own)
        saved = json.loads(bridge.CFG_PATH.read_text())
        self.assertEqual(saved["token"], self.own)
        self.assertEqual(oct(os.stat(bridge.CFG_PATH).st_mode & 0o777), "0o600")

    def test_nothing_changes_without_an_issued_token(self):
        for body in ({"status": "success"}, {"issued_token": ""}, {"issued_token": 5}, ValueError("not json"), None):
            self.assertFalse(bridge.adopt_issued_token(R(body)))
        self.assertEqual(bridge.SENTINEL_TOKEN, self.shared)
        self.assertFalse(bridge.CFG_PATH.exists())

    def test_the_same_token_is_not_written_again(self):
        bridge.SENTINEL_TOKEN = self.own
        self.assertFalse(bridge.adopt_issued_token(R({"issued_token": self.own})))


if __name__ == "__main__":
    unittest.main()
