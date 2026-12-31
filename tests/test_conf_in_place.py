"""Settings are saved also where only the .conf itself is writable, not its directory."""
import configparser
import errno
import os

import pytest

import conf
from routes import public


@pytest.fixture
def saved(tmp_path, monkeypatch):
    path = tmp_path / "alert.conf"
    path.write_text("[server]\nport = 5056\n# " + "x" * 500 + "\n")
    monkeypatch.setattr(conf, "CONF_PATH", str(path))
    monkeypatch.setattr(public, "_is_authed", lambda *a, **k: True)
    monkeypatch.setattr(public, "_audit", lambda *a: None)
    monkeypatch.setattr(public, "_client_ip", lambda r: "192.0.2.1")

    def no_new_file(*a, **k):
        raise PermissionError(errno.EACCES, "Permission denied")
    monkeypatch.setattr(conf.tempfile, "mkstemp", no_new_file)
    return path


def _save():
    import asyncio
    return asyncio.run(public.config_update(None, {"server": {"port": "5057"}}))


def test_saved_in_place(saved):
    inode = os.stat(str(saved)).st_ino
    assert _save()["ok"] is True
    c = configparser.ConfigParser(interpolation=None)
    c.read(str(saved))
    assert c.get("server", "port") == "5057" and os.stat(str(saved)).st_ino == inode
    assert saved.read_text() == "[server]\nport = 5057\n# " + "x" * 500 + "\n"        # comments stay


def test_a_link_put_in_its_place_is_not_followed(saved, tmp_path, monkeypatch):
    target = tmp_path / "other"
    target.write_text("[server]\nport = 1\n")
    real = os.path.realpath
    saved.unlink()
    saved.symlink_to(target)
    monkeypatch.setattr(public.os.path, "realpath", lambda p: str(saved) if p == str(saved) else real(p))
    assert _save().status_code == 500
    assert target.read_text() == "[server]\nport = 1\n"
