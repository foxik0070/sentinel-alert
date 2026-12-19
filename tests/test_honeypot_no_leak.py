"""What the honeypot says to an attacker is fixed text; nothing about the machine it runs on (name, kernel, user, path,
Python version) may appear in it."""
import getpass
import os
import platform
import re
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import honeypot


def _all_banners():
    out = {"ssh": honeypot.SSH_BANNER, "http": honeypot.HTTP_RESPONSE}
    for name in dir(honeypot):
        v = getattr(honeypot, name)
        if name.endswith("_BANNER") and isinstance(v, bytes):
            out[name] = v
    return out


def _facts():
    base = os.path.dirname(os.path.abspath(honeypot.__file__))
    f = {socket.gethostname(), platform.node(), platform.release(), getpass.getuser(), base,
         "{}.{}.{}".format(*sys.version_info[:3]), platform.python_version()}
    return {x for x in f if x and len(x) > 3 and x not in ("root",)}


def test_there_are_banners_to_check():
    assert len(_all_banners()) >= 6


def test_no_banner_contains_a_fact_about_this_machine():
    facts = _facts()
    for name, data in _all_banners().items():
        text = data.decode("latin-1")
        for fact in facts:
            assert fact not in text, f"{name} leaks {fact!r}"


def test_banners_carry_no_path():
    for name, data in _all_banners().items():
        assert not re.search(r"/(home|root|opt|etc|var)/", data.decode("latin-1")), name


def test_the_server_banners_are_constants():
    assert isinstance(honeypot.SSH_BANNER, bytes) and honeypot.SSH_BANNER.startswith(b"SSH-2.0-")
