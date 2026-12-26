"""[honeypot] enabled = false: no listeners, the honeypot's service ends for good, no "honeypot silent" alarm.
[home] lookup = false (or a configured public address): no request to the public-address services at start."""
import asyncio
import os
import subprocess
import sys
from datetime import timedelta

import httpx
import pytest

import app_core
import honeypot
import honeypot_conf
import honeypot_ipc
import honeypot_service
import honeypot_watch
import texts
from test_honeypot_watch import NOW, _fill, _tick, env  # noqa: F401 - env is a fixture

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _conf_value(tmp_path, text, name):
    path = tmp_path / "a.conf"
    path.write_text(text)
    environ = {k: v for k, v in os.environ.items() if not k.startswith("SENTINEL_")}
    environ["SENTINEL_CONF"] = str(path)
    return subprocess.run([sys.executable, "-B", "-c", f"import conf; print(conf.{name})"], cwd=ROOT, env=environ,
                          capture_output=True, text=True, check=True).stdout.strip()


@pytest.mark.parametrize("name, section, key", [("HONEYPOT_ENABLED", "honeypot", "enabled"),
                                                ("HOME_LOOKUP", "home", "lookup")])
def test_both_switches_are_on_unless_switched_off(tmp_path, name, section, key):
    assert _conf_value(tmp_path, "", name) == "True"
    assert _conf_value(tmp_path, f"[{section}]\n{key} =\n", name) == "True"
    assert _conf_value(tmp_path, f"[{section}]\n{key} = false\n", name) == "False"


@pytest.mark.parametrize("socket", ["", "/nonexistent/events.sock"])
def test_switched_off_opens_no_listener_and_no_event_socket(monkeypatch, socket):
    async def forbidden(*a, **kw):
        raise AssertionError("nothing may be opened")

    monkeypatch.setattr(honeypot_ipc.conf, "HONEYPOT_ENABLED", False)
    monkeypatch.setattr(honeypot_ipc.conf, "HONEYPOT_SOCKET", socket)
    monkeypatch.setattr(honeypot, "start", forbidden)
    monkeypatch.setattr(honeypot_ipc, "serve", forbidden)
    asyncio.run(honeypot_ipc.start(None))


def test_the_service_ends_with_a_status_systemd_does_not_restart(monkeypatch):
    async def forbidden(*a, **kw):
        raise AssertionError("nothing may be opened")

    monkeypatch.setattr(honeypot_service.conf, "HONEYPOT_ENABLED", False)
    monkeypatch.setattr(honeypot, "start", forbidden)
    with pytest.raises(SystemExit) as e:
        asyncio.run(honeypot_service.main())
    assert e.value.code == honeypot_service.EXIT_DISABLED
    with open(os.path.join(ROOT, "service", "sentinel-alert-honeypot.service")) as f:
        unit = f.read().splitlines()
    for line in ("Restart=always", f"SuccessExitStatus={e.value.code}", f"RestartPreventExitStatus={e.value.code}"):
        assert line in unit


def test_the_service_gets_the_switch(tmp_path):
    source, target = tmp_path / "full.conf", tmp_path / "part.conf"
    source.write_text("[honeypot]\nenabled = false\n")
    honeypot_conf.main(str(source), str(target))
    assert "enabled = false" in target.read_text()


def test_switched_off_is_never_silent(env, monkeypatch):    # noqa: F811
    db, sent = env
    _fill(db, timedelta(minutes=5))
    monkeypatch.setattr(honeypot_watch.conf, "HONEYPOT_ENABLED", False)
    monkeypatch.setattr(honeypot_ipc, "listening", lambda path: False)   # there is no socket to reopen
    _tick(NOW + timedelta(days=2))
    assert not sent and honeypot_watch.finding() is None


def test_an_alarm_left_from_before_is_closed(env, monkeypatch):    # noqa: F811
    db, sent = env
    _fill(db, timedelta(minutes=5))
    _tick(NOW + timedelta(hours=3))
    assert honeypot_watch.finding()["status"] == "active"
    monkeypatch.setattr(honeypot_watch.conf, "HONEYPOT_ENABLED", False)
    _tick(NOW + timedelta(hours=4))
    found = honeypot_watch.finding()
    assert found["status"] == "ok" and found["message"] == texts.t("hp_off_body")
    assert len(sent) == 1


@pytest.mark.parametrize("home_ip, lookup, asked", [(None, True, True), ("192.0.2.1", True, False),
                                                    (None, False, False)])
def test_the_public_address_is_asked_for_only_when_needed(monkeypatch, home_ip, lookup, asked):
    calls = []

    class Client:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def get(self, url):
            calls.append(url)
            raise OSError("offline")

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    monkeypatch.setattr(app_core.conf, "HOME_LOOKUP", lookup)
    monkeypatch.setattr(app_core, "HOME_IP", home_ip)
    monkeypatch.setattr(app_core, "HOME_COUNTRY", None)
    monkeypatch.setattr(app_core, "HOME_ISP", None)
    monkeypatch.setattr(app_core.geoip, "lookup", lambda ip: (0.0, 0.0, "CZ", "isp"))
    asyncio.run(app_core._detect_home())
    assert bool(calls) == asked
    assert app_core.HOME_COUNTRY == ("CZ" if home_ip else None)   # the local GeoIP lookup stays
