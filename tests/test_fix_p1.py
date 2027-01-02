"""Permanent blocks, device alerts, rule switches, threat-intel blocks, `who` over SSH, settings, pushes and the scan."""
import asyncio
import configparser
import json
import re
import sqlite3
import threading
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import alerts
import app
import app_core
import collector
import conf
import db_init
import mikrotik
import scanner
import tasks


@pytest.fixture
def client(monkeypatch, tmp_path):
    for m in (app, db_init, app_core):
        monkeypatch.setattr(m, "DB_PATH", str(tmp_path / "alerts.db"))
    db_init.init()
    monkeypatch.setattr(app_core, "_revoked_cache", {})
    c = TestClient(app.app)
    c.cookies.set("sa_token", app_core._make_token("a"))
    return c


# ── a block without an end ──────────────────────────────────────────────────

@pytest.mark.parametrize("sent,used", [({"timeout": ""}, ""), ({}, "1w"), ({"timeout": None}, "1w"), ({"timeout": "4w"}, "4w")])
def test_an_empty_timeout_is_permanent_a_missing_one_a_week(client, monkeypatch, sent, used):
    asked = []
    monkeypatch.setattr(mikrotik, "block_ip", lambda ip, comment, timeout: (asked.append(timeout), (False, "no"))[1])
    client.post("/api/mikrotik/block", json={"ip": "203.0.113.9", **sent})
    assert asked == [used]


# ── device switches ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("muted", [True, False])
def test_new_and_lost_devices_respect_their_switches(monkeypatch, tmp_path, muted):
    path = tmp_path / "net_settings.json"
    off = {"notify_new": False, "notify_disconnect": False} if muted else {}
    path.write_text(json.dumps({"devices": {"aa:aa": off, "bb:bb": off}}))
    monkeypatch.setattr(tasks, "_NET_SETTINGS_PATH", str(path))
    pushed = []
    monkeypatch.setattr(alerts, "notify", lambda title, body, **k: pushed.append(body))
    rows = [{"mac": "AA:AA", "ip": "192.0.2.1", "hostname": "new", "is_online": 1},
            {"mac": "BB:BB", "ip": "192.0.2.2", "hostname": "gone", "is_online": 0}]
    queue = asyncio.Queue()
    tasks.device_changes(rows, {"BB:BB"}, {"BB:BB": True}, queue)
    assert len(pushed) == (0 if muted else 2)
    assert queue.qsize() == 2                       # the live log says it either way


# ── firewall rules ──────────────────────────────────────────────────────────

class Router:
    """A table of filter rules answering print / enable / disable like RouterOS."""

    def __init__(self, *comments, refuses=False, ignores=False):
        self.rules = [{"comment": c, "disabled": False} for c in comments]
        self.refuses, self.ignores, self.sent = refuses, ignores, []

    def __call__(self, cmd, timeout=10):
        self.sent.append(cmd)
        if "print" in cmd:
            return True, "".join(
                f"{i:2} {'X' if r['disabled'] else ' '}  " + (f";;; {r['comment']}\n     " if r["comment"] else "")
                + f"chain=input action=drop src-port={i}\n\n" for i, r in enumerate(self.rules))
        if self.refuses:
            return True, "failure: not allowed\n"
        if not self.ignores:
            verb = cmd.split()[3]
            arg = cmd.split(None, 4)[4]
            hit = [r for r in self.rules if f'[find comment="{r["comment"]}"]' == arg] if "find" in arg else [self.rules[int(arg)]]
            for r in hit:
                r["disabled"] = verb == "disable"
        return True, ""


def _router(monkeypatch, router):
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    monkeypatch.setattr(mikrotik, "_run", router)
    return router


def _rule(router, index):
    return mikrotik._parse_rules(router("print")[1])[index]


def test_a_rule_is_picked_by_its_comment(monkeypatch):
    router = _router(monkeypatch, Router("web", "ssh"))
    assert mikrotik.toggle_rule("filter", 1, False, _rule(router, 1)) == (True, "")
    assert [r["disabled"] for r in router.rules] == [False, True]
    assert '/ip firewall filter disable [find comment="ssh"]' in router.sent


@pytest.mark.parametrize("comments", [("", ""), ("same", "same"), ('a"b', "x")])
def test_without_a_usable_comment_the_number_is_used(monkeypatch, comments):
    router = _router(monkeypatch, Router(*comments))
    assert mikrotik.toggle_rule("filter", 0, False, _rule(router, 0))[0]
    assert "/ip firewall filter disable 0" in router.sent


def test_a_moved_rule_is_not_switched(monkeypatch):
    router = _router(monkeypatch, Router("web", "ssh"))
    seen = _rule(router, 1)
    router.rules.insert(0, {"comment": "new", "disabled": False})
    ok, why = mikrotik.toggle_rule("filter", 1, False, seen)
    assert not ok and "changed" in why
    assert not any(r["disabled"] for r in router.rules)


@pytest.mark.parametrize("kind", ["refuses", "ignores"])
def test_a_switch_the_router_did_not_do_is_an_error(monkeypatch, kind):
    _router(monkeypatch, Router("web", **{kind: True}))
    ok, why = mikrotik.toggle_rule("filter", 0, False)
    assert not ok and why


def test_a_switch_is_audited(client, monkeypatch):
    _router(monkeypatch, Router("web"))
    assert client.post("/api/mikrotik/rule/toggle", json={"type": "filter", "index": 0, "enable": False}).json()["ok"]
    rows = app_core._query("SELECT detail FROM audit_log WHERE action = 'mikrotik_rule_toggle'")
    assert len(rows) == 1 and "disable" in rows[0]["detail"] and "web" in rows[0]["detail"]


# ── threat intel ────────────────────────────────────────────────────────────

@pytest.mark.parametrize("auto", [True, False])
def test_threat_intel_blocks_only_with_auto_block(monkeypatch, auto):
    from test_audit_services import FROM_A_PAGE, _blocked
    got = _blocked(monkeypatch, FROM_A_PAGE[0], auto=auto, playbook=False)
    assert bool(got) is auto


# ── who over SSH ────────────────────────────────────────────────────────────

def test_who_verifies_the_host_key(monkeypatch):
    sent = []
    monkeypatch.setattr(collector.subprocess, "check_output", lambda cmd, **k: (sent.extend(cmd), "")[1])
    collector.poll_active_sessions("host.example.org")
    assert "StrictHostKeyChecking=accept-new" in sent
    assert "UserKnownHostsFile=" + mikrotik._known_hosts() + " ~/.ssh/known_hosts" in sent    # new keys go to the first


# ── settings ────────────────────────────────────────────────────────────────

CONF = """# the head stays
[server]
port = 5056
; about the host
host = 127.0.0.1

[alerts]
# mail
smtp_pass = mail~secret
telegram_token=tg~secret
enabled = false

[mikrotik]
auto_block_ignore = 192.0.2.0/24,
\t198.51.100.0/24
# the end
"""


@pytest.fixture
def settings(client, monkeypatch, tmp_path):
    path = tmp_path / "alert.conf"
    path.write_text(CONF)
    monkeypatch.setattr(conf, "CONF_PATH", str(path))
    return client, path


def test_saving_changes_only_the_changed_lines(settings):
    client, path = settings
    r = client.post("/api/config/update", json={"server": {"host": "192.0.2.1", "port": "5056"}, "mqtt": {"host": "", "port": "1884"},
                                                "alerts": {"smtp_host": "", "enabled": "true"}})
    assert r.json()["ok"]
    assert path.read_text() == CONF.replace("127.0.0.1", "192.0.2.1").replace("enabled = false", "enabled = true") + "\n[mqtt]\nport = 1884\n"


def test_a_value_over_more_lines_is_replaced_whole(settings):
    client, path = settings
    assert client.post("/api/config/update", json={"mikrotik": {"auto_block_ignore": "203.0.113.0/24"}}).json()["ok"]
    assert path.read_text() == CONF.replace("192.0.2.0/24,\n\t198.51.100.0/24", "203.0.113.0/24")


def test_a_new_key_goes_to_the_end_of_its_section(settings):
    client, path = settings
    assert client.post("/api/config/update", json={"server": {"ssl_cert": "/x.pem"}}).json()["ok"]
    assert path.read_text() == CONF.replace("host = 127.0.0.1\n", "host = 127.0.0.1\nssl_cert = /x.pem\n")


@pytest.mark.parametrize("change", [
    {"server": {"port": "abc"}}, {"server": {"port": "70000"}}, {"server": {"port": ""}}, {"alerts": {"enabled": "ture"}},
    {"mikrotik": {"push": "ture"}}, {"mikrotik": {"auto_block_threshold": "-1"}}, {"home": {"lat": "north"}},
    {"home": {"lat": "nan"}}, {"server": {"host": "192.0.2.9"}, "mqtt": {"port": "x"}}])
def test_a_value_the_service_cannot_start_with_is_refused(settings, change):
    client, path = settings
    r = client.post("/api/config/update", json=change)
    assert r.status_code == 400 and not r.json()["ok"]
    assert path.read_text() == CONF


def test_secrets_stay_on_the_server(settings):
    client, path = settings
    r = client.get("/api/config/full")
    assert "secret" not in r.text.replace("__set__", "")
    full = r.json()
    assert full["alerts"]["smtp_pass"] == "__set__" and full["alerts"]["telegram_token"] == "__set__"
    assert full["alerts"]["slack_webhook"] == ""
    assert client.post("/api/config/update", json=full).json()["ok"]
    assert "smtp_pass = mail~secret\ntelegram_token=tg~secret" in path.read_text()
    assert client.post("/api/config/update", json={"alerts": {"smtp_pass": "", "telegram_token": "new~one"}}).json()["ok"]
    c = configparser.ConfigParser(interpolation=None)
    c.read(path)
    assert c["alerts"]["smtp_pass"] == "" and c["alerts"]["telegram_token"] == "new~one"


# ── pushes ──────────────────────────────────────────────────────────────────

@pytest.fixture
def pushes(monkeypatch):
    sent, done = [], threading.Semaphore(0)
    monkeypatch.setitem(alerts._cfg, "enabled", True)
    monkeypatch.setattr(alerts, "_groups", {})
    monkeypatch.setattr(alerts, "_notify_sync", lambda t, m, *a: (sent.append((m, threading.current_thread())), done.release()))
    return sent, done


def test_one_address_is_one_push_in_half_an_hour(pushes, monkeypatch):
    sent, done = pushes
    now = [1000.0]
    monkeypatch.setattr(alerts.time, "monotonic", lambda: now[0])
    for _ in range(500):
        alerts.notify("T", "203.0.113.9 hit", group="203.0.113.9")
    alerts.notify("T", "203.0.113.10 hit", group="203.0.113.10")
    now[0] += alerts.GROUP_SECONDS
    alerts.notify("T", "203.0.113.9 hit", group="203.0.113.9")
    for _ in range(3):
        assert done.acquire(timeout=5)
    assert not done.acquire(timeout=0.2)
    assert [m.split(" ")[0] for m, _ in sent] == ["203.0.113.9", "203.0.113.10", "203.0.113.9"]
    assert "499" in sent[2][0]
    assert len({t for _, t in sent}) == 1          # one sender


# ── the scan ────────────────────────────────────────────────────────────────

def test_names_are_resolved_outside_the_loop_and_ports_hourly(monkeypatch, tmp_path):
    monkeypatch.setattr(db_init, "DB_PATH", str(tmp_path / "alerts.db"))
    monkeypatch.setattr(scanner, "DB_PATH", str(tmp_path / "alerts.db"))
    db_init.init()
    seen = [("192.0.2.5", "aa:bb", "v")]
    monkeypatch.setattr(scanner, "_arp_sweep", lambda: list(seen))
    looked, scanned = [], []
    monkeypatch.setattr(scanner, "resolve_hostname", lambda ip: looked.append(threading.current_thread()) or "name")

    async def ports(ips):
        scanned.append(list(ips))
        return {ip: [22] for ip in ips}

    monkeypatch.setattr(scanner, "_scan_all_ports", ports)

    asyncio.run(scanner.scan_async())
    asyncio.run(scanner.scan_async())
    assert scanned == [["192.0.2.5"], []] and _ports(scanner.DB_PATH) == "22"
    assert threading.main_thread() not in looked
    seen.append(("192.0.2.6", "cc:dd", "v"))
    asyncio.run(scanner.scan_async())
    assert scanned[-1] == ["192.0.2.6"]


def _ports(path):
    with sqlite3.connect(path) as conn:
        return conn.execute("SELECT ports FROM devices WHERE mac = 'aa:bb'").fetchone()[0]


# The settings window turns the English reason of the server into the language of the user
def test_the_settings_window_translates_why_a_value_was_refused():
    root = Path(conf.__file__).parent / "static" / "js"
    pattern = re.search(r"const m = /(.+)/\.exec\(msg\);", (root / "03-core.js").read_text(encoding="utf-8"))[1]
    for section, key, value in (("server", "port", "abc"), ("home", "lat", "91"), ("mikrotik", "push", "tru")):
        assert re.match(pattern, f"[{section}] {key}: {conf.value_problem(section, key, value)}")
    words = (root / "i18n" / "core.js").read_text(encoding="utf-8")
    assert words.count("core_cfg_want_number:") == words.count("core_cfg_want_switch:") == 2


def test_the_reasons_a_rule_was_not_switched_are_translated():
    root = Path(conf.__file__).parent
    server = (root / "mikrotik.py").read_text(encoding="utf-8")
    page = (root / "static" / "js" / "09-mikrotik.js").read_text(encoding="utf-8")
    words = (root / "static" / "js" / "i18n" / "services.js").read_text(encoding="utf-8")
    for reason, key in (("the rules on the router changed, look at the list again", "svc_mt_toggle_moved"),
                        ("the router did not change the rule", "svc_mt_toggle_unchanged")):
        assert reason in server and f"'{reason}': '{key}'" in page and words.count(f"{key}:") == 2
