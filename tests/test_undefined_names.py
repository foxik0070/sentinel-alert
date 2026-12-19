"""No undefined names in the server code (pyflakes).

A missing name fails only when its line runs — often inside a try/except
that turns it into a quiet "error: ..." status, so the feature never works.
"""
import glob
import os

import pytest

pyflakes_api = pytest.importorskip("pyflakes.api")
from pyflakes import reporter  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _Collect(reporter.Reporter):
    def __init__(self):
        self.found = []

    def flake(self, message):
        if type(message).__name__ == "UndefinedName":
            self.found.append(str(message))

    def unexpectedError(self, filename, msg):
        self.found.append(f"{filename}: {msg}")

    def syntaxError(self, filename, msg, lineno, offset, text):
        self.found.append(f"{filename}:{lineno}: {msg}")


def test_no_undefined_names():
    rep = _Collect()
    for path in glob.glob(os.path.join(ROOT, "*.py")):
        with open(path, encoding="utf-8") as fh:
            pyflakes_api.check(fh.read(), path, rep)
    assert not rep.found, "\n".join(rep.found)
