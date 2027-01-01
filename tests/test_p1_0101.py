"""DNS and ping checks, events from the proxy thread, ssh host keys, playbooks, editing and pausing a service."""
import asyncio
import threading

import pytest
from fastapi.testclient import TestClient

import app as app_module
import app_core
import collector
import playbooks
import service_checks


def _tool(tmp_path, monkeypatch, name, script):
    """A stand-in for dig or ping, found first on PATH."""
    p = tmp_path / name
    p.write_text("#!/bin/sh\n" + script + "\n")
    p.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")


DNS = {"id": "d", "type": "dns", "dns_query": "example.org", "dns_server": "192.0.2.1"}


@pytest.mark.asyncio
@pytest.mark.parametrize("script", [
    "echo ';; communications error to 192.0.2.1#53: connection refused'; exit 9",
    "echo ';; no servers could be reached'; exit 0",
])
async def test_a_dns_server_that_does_not_answer_is_down(tmp_path, monkeypatch, script):
    _tool(tmp_path, monkeypatch, "dig", script)
    res = await service_checks._check_dns(DNS)
    assert res["up"] is False and "dig" not in res["message"]


@pytest.mark.asyncio
async def test_a_dns_answer_after_a_warning_is_up(tmp_path, monkeypatch):
    _tool(tmp_path, monkeypatch, "dig", "echo ';; communications error: timed out'; echo 198.51.100.7")
    res = await service_checks._check_dns(DNS)
    assert res["up"] is True and res["message"] == "198.51.100.7"


@pytest.mark.asyncio
@pytest.mark.parametrize("name,svc", [("ping", {"id": "p", "type": "ping", "host": "192.0.2.1"}), ("dig", DNS)])
async def test_a_check_that_ran_out_of_time_leaves_no_process(tmp_path, monkeypatch, name, svc):
    _tool(tmp_path, monkeypatch, name, "exec sleep 30")
    real_wait_for, started = asyncio.wait_for, []
    real_exec = asyncio.create_subprocess_exec

    async def spy(*a, **k):
        started.append(await real_exec(*a, **k))
        return started[-1]

    monkeypatch.setattr(asyncio, "create_subprocess_exec", spy)
    monkeypatch.setattr(asyncio, "wait_for", lambda aw, timeout: real_wait_for(aw, 0.2))
    res = await service_checks._run_check(svc)
    assert res["up"] is False and res["message"] == "timeout"
    assert started[0].returncode is not None


@pytest.mark.asyncio
async def test_events_of_the_proxy_thread_reach_a_waiting_reader(monkeypatch):
    queue = asyncio.Queue(maxsize=1)
    monkeypatch.setattr(app_module, "_broadcast_queue", queue)
    monkeypatch.setattr(app_core, "_loop", asyncio.get_running_loop())
    put_in = []
    real_put = queue.put_nowait
    monkeypatch.setattr(queue, "put_nowait", lambda ev: (put_in.append(threading.current_thread()), real_put(ev)))
    t = threading.Thread(target=app_module._queue_from_thread, args=({"n": 1}, {"n": 2}))   # the second does not fit
    t.start()
    assert await asyncio.wait_for(queue.get(), 2) == {"n": 1}
    t.join()
    assert set(put_in) == {threading.main_thread()}


def test_every_ssh_call_of_the_collector_keeps_the_host_key(monkeypatch):
    sent = []
    monkeypatch.setattr(collector.subprocess, "check_output", lambda cmd, **k: sent.append(cmd) or "")
    collector.poll_host("host.example.org")
    collector._ssh("host.example.org", "fail2ban-client status")
    collector.poll_active_sessions("host.example.org")
    # the first file takes new keys; keys pinned before the data directory was used still count
    known = "UserKnownHostsFile=" + collector.os.path.join(collector.conf.DATA_DIR, "known_hosts") + " ~/.ssh/known_hosts"
    assert len(sent) == 3 and all(known in cmd for cmd in sent)


GOOD = {"name": "good", "match": {}, "actions": ["tag"]}


@pytest.mark.parametrize("bad", [
    "just a text", {"name": "bad", "match": "all", "actions": ["block"]},
    {"name": "bad", "match": {"min_hits": "abc"}, "actions": ["block"]},
    {"name": "bad", "match": {}, "actions": None},
])
def test_one_broken_rule_does_not_switch_the_others_off(monkeypatch, bad):
    tagged = []
    monkeypatch.setattr(playbooks, "load_rules", lambda: [bad, GOOD])
    monkeypatch.setitem(playbooks._cb, "tag", lambda ip, tag: tagged.append(tag))
    monkeypatch.setitem(playbooks._cb, "block", lambda *a, **k: pytest.fail("a broken rule blocked"))
    assert playbooks.evaluate({"src_ip": "203.0.113.5", "source": "honeypot"}) == ["tag"]
    assert tagged == ["good"]


@pytest.fixture
def admin(tmp_path, monkeypatch):
    monkeypatch.setattr(playbooks, "PLAYBOOKS_PATH", str(tmp_path / "playbooks.json"))
    monkeypatch.setattr(service_checks, "_SVC_PATH", str(tmp_path / "services.json"))
    import routes.intel
    import routes.services
    for mod in (routes.intel, routes.services):
        monkeypatch.setattr(mod, "_is_authed", lambda *a, **k: True)
    monkeypatch.setattr(routes.services, "_request_role", lambda r: "a")
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(db_init, "DB_PATH", db, raising=False)
    monkeypatch.setattr(service_checks, "DB_PATH", db)
    db_init.init()
    with TestClient(app_module.app) as c:
        yield c


@pytest.mark.parametrize("rules,code", [
    (["x"], "rule"), ([{"actions": ["tag"], "enable": True}], "key"), ([{"name": 5, "actions": ["tag"]}], "name"),
    ([{"enabled": "no", "actions": ["tag"]}], "enabled"), ([{"match": [], "actions": ["tag"]}], "match"),
    ([{"match": {"min_hit": 3}, "actions": ["block"]}], "match_key"),
    ([{"match": {"min_hits": "abc"}, "actions": ["block"]}], "min_hits"),
    ([{"match": {"known_bad": "false"}, "actions": ["block"]}], "bool"),
    ([{"match": {"country": []}, "actions": ["block"]}], "list"),
    ([{"match": {"protocol": [1]}, "actions": ["block"]}], "list"),
    ([{"match": {}, "actions": []}], "actions"), ([{"match": {}, "actions": "block"}], "actions"),
    ([{"match": {}, "actions": ["reboot"]}], "actions"), ([GOOD] * 101, "too_many"),
])
def test_rules_are_checked_before_they_are_saved(admin, rules, code):
    assert admin.post("/api/playbooks", json=[GOOD]).status_code == 200
    r = admin.post("/api/playbooks", json=rules)
    assert r.status_code == 400 and r.json()["code"] == code
    assert playbooks.load_rules() == [GOOD]         # what was there stays


def test_valid_rules_are_saved(admin):
    rules = [{"name": "a", "enabled": False, "actions": ["block", "notify", "tag"],
              "match": {"known_bad": True, "watchlist": False, "protocol": "ssh", "country": ["CZ"], "min_hits": 3}}]
    assert admin.post("/api/playbooks", json=rules).json() == {"ok": True, "count": 1}


def _add(c, **kw):
    return c.post("/api/services", json={"type": "tcp", "name": "one", "host": "192.0.2.1", "port": 22, **kw}).json()["id"]


def _history(sid):
    return len(service_checks._svc_db_history(sid, 10))


def test_a_service_is_edited_and_keeps_its_history(admin):
    sid = _add(admin, notify=False)
    service_checks._svc_db_store(sid, "up", 5, "ok")
    services = service_checks._load_services()
    services[0]["last_result"] = {"up": True}
    service_checks._save_services(services)
    r = admin.put(f"/api/services/{sid}", json={"type": "http", "name": "two", "target": "example.org",
                                                "expected_text": "hello", "notify": False})
    assert r.status_code == 200
    [svc] = service_checks._load_services()
    assert (svc["id"], svc["name"], svc["type"], svc["target"], svc["expected_text"], svc["notify"], svc["enabled"]) == \
        (sid, "two", "http", "http://example.org", "hello", False, True)
    assert "last_result" not in svc and _history(sid) == 1
    assert admin.put(f"/api/services/{sid}", json={"type": "tcp", "host": ""}).status_code == 400
    assert admin.put(f"/api/services/{sid}", json={"type": "tcp", "host": "h", "expected_status": "x"}).status_code == 400
    assert admin.put("/api/services/none", json={"type": "tcp", "host": "h"}).status_code == 404
    assert service_checks._load_services()[0]["name"] == "two"


def test_a_heartbeat_keeps_its_token_and_a_renamed_service_its_last_result(admin):
    sid = admin.post("/api/services", json={"type": "heartbeat", "name": "hb"}).json()["id"]
    services = service_checks._load_services()
    token = services[0]["token"]
    services[0]["last_result"] = {"up": True}
    service_checks._save_services(services)
    assert admin.put(f"/api/services/{sid}", json={"type": "heartbeat", "name": "hb2",
                                                   "heartbeat_interval": 300}).status_code == 200
    [svc] = service_checks._load_services()
    assert svc["token"] == token and svc["last_result"] == {"up": True}


def test_a_check_is_paused_and_started_again(admin):
    sid = _add(admin)
    service_checks._svc_db_store(sid, "up", 5, "ok")
    assert admin.post(f"/api/services/{sid}/enabled", json={"enabled": False}).json() == {"ok": True, "enabled": False}
    assert admin.get("/api/services").json()[0]["enabled"] is False
    assert admin.post(f"/api/services/{sid}/check").status_code == 409
    assert admin.post(f"/api/services/{sid}/enabled", json={"enabled": True}).json()["enabled"] is True
    assert _history(sid) == 1
    assert admin.post(f"/api/services/{sid}/enabled", json={}).status_code == 400
    assert admin.post("/api/services/none/enabled", json={"enabled": True}).status_code == 404


@pytest.mark.asyncio
async def test_a_resumed_heartbeat_gets_its_usual_time(admin):
    sid = admin.post("/api/services", json={"type": "heartbeat", "name": "hb", "heartbeat_interval": 60}).json()["id"]
    service_checks._heartbeat_last[sid] = service_checks.time.time() - 3600
    admin.post(f"/api/services/{sid}/enabled", json={"enabled": False})
    admin.post(f"/api/services/{sid}/enabled", json={"enabled": True})
    assert (await service_checks._check_heartbeat(service_checks._load_services()[0]))["up"] is True
