"""Maintenance windows, per service interval and failures, dependencies, quiet hours and what each channel takes."""
import asyncio
from datetime import datetime

import pytest

import alerts
import service_checks
import windows
from routes.services import _definition


@pytest.mark.parametrize("text,when,inside", [
    ("22:00-07:00", datetime(2027, 1, 5, 23, 0), True), ("22:00-07:00", datetime(2027, 1, 5, 6, 59), True),
    ("22:00-07:00", datetime(2027, 1, 5, 12, 0), False),
    ("sat 23:00-02:00", datetime(2027, 1, 3, 1, 0), True),          # Sunday, the window began on Saturday
    ("sat 23:00-02:00", datetime(2027, 1, 2, 1, 0), False),
    ("ne 03:00-04:00", datetime(2027, 1, 3, 3, 30), True),
    ("2027-01-05 02:00-03:00; 10:00-11:00", datetime(2027, 1, 6, 2, 30), False),
    ("rubbish", datetime(2027, 1, 5), False)])
def test_windows(text, when, inside):
    assert windows.active(text, when) is inside


@pytest.mark.parametrize("text", ["25:00-26:00", "xyz 01:00-02:00", "01:00-01:00", "now"])
def test_a_bad_window_is_refused(text):
    with pytest.raises(ValueError):
        windows.parse(text)
    with pytest.raises(ValueError):
        _definition({"type": "tcp", "host": "192.0.2.1", "maintenance": text})


@pytest.fixture
def services(tmp_path, monkeypatch):
    import db_init
    monkeypatch.setattr(service_checks, "DB_PATH", str(tmp_path / "a.db"))
    monkeypatch.setattr(db_init, "DB_PATH", str(tmp_path / "a.db"))
    db_init.init()
    monkeypatch.setattr(service_checks, "_SVC_PATH", str(tmp_path / "s.json"))
    monkeypatch.setattr(service_checks, "_svc_prev_state", {})
    monkeypatch.setattr(service_checks, "_last_run", {})
    pushed, forwarded, up = [], [], {}
    monkeypatch.setattr(alerts, "notify", lambda title, message, **k: pushed.append(message))

    async def forward(ev):
        forwarded.append(ev["service_id"])

    async def run(svc):
        return {"id": svc["id"], "up": up.get(svc["id"], False), "message": "x"}

    monkeypatch.setattr(service_checks.bridge, "forward", forward)
    monkeypatch.setattr(service_checks, "_run_check", run)

    def round_(*defs):
        service_checks._save_services(list(defs))
        service_checks._last_run.clear()
        asyncio.run(service_checks._check_due(list(defs)))

    return round_, pushed, forwarded, up


def _svc(sid, **kw):
    return {"id": sid, "name": sid, "type": "tcp", "host": "192.0.2.1", **kw}


def test_own_number_of_failures(services):
    round_, pushed, _, _ = services
    round_(_svc("a", alert_after=1))
    assert len(pushed) == 1
    round_(_svc("b"))
    assert len(pushed) == 1


def test_maintenance_is_not_reported_and_failures_count_afterwards(services):
    round_, pushed, _, _ = services
    for _ in range(4):
        round_(_svc("a", alert_after=2, maintenance="00:00-12:00; 12:00-24:00"))
    assert not pushed and service_checks._svc_last("a") is None
    assert service_checks._load_services()[0]["last_result"]["quiet"] == "maintenance"
    round_(_svc("a", alert_after=2))
    round_(_svc("a", alert_after=2))
    assert len(pushed) == 1


def test_one_message_when_the_parent_is_down(services):
    round_, pushed, _, up = services
    child, parent = _svc("child", depends_on="router", alert_after=1), _svc("router", alert_after=1)
    round_(child, parent)
    assert len(pushed) == 1 and "router" in pushed[0]
    up["router"] = True
    round_(child, parent)
    assert any("child" in m for m in pushed)


def test_a_service_is_checked_when_its_interval_passed(services, monkeypatch):
    ran = []

    async def store(svc, res):
        ran.append(svc["id"])

    monkeypatch.setattr(service_checks, "_store_check_result", store)
    monkeypatch.setattr(service_checks, "_svc_interval", 300)
    defs = [_svc("often", interval_min=1), _svc("common")]
    asyncio.run(service_checks._check_due(defs))
    for sid in service_checks._last_run:
        service_checks._last_run[sid] -= 60
    asyncio.run(service_checks._check_due(defs))
    assert ran == ["often", "common", "often"]


def test_quiet_hours_hold_back_all_but_critical(monkeypatch):
    sent = []
    monkeypatch.setitem(alerts._cfg, "enabled", True)
    monkeypatch.setitem(alerts._cfg, "quiet_hours", "00:00-12:00; 12:00-24:00")
    monkeypatch.setattr(alerts, "_enqueue", lambda *a: sent.append(a))
    monkeypatch.setattr(alerts, "_held", [])
    alerts.notify("A", "a", kind="attack")
    alerts.notify("B", "b", kind="service", critical=True)
    alerts.flush_quiet()
    assert [s[0] for s in sent] == ["B"]
    monkeypatch.setitem(alerts._cfg, "quiet_hours", "")
    alerts.flush_quiet()
    assert len(sent) == 2 and "A: a" in sent[1][1] and sent[1][2] == "attack" and not alerts._held


def test_a_channel_takes_what_it_was_asked_for(monkeypatch):
    got = []
    monkeypatch.setattr(alerts, "_channels", lambda: [("ntfy", lambda t, m: got.append(("ntfy", t))),
                                                      ("email", lambda t, m: got.append(("email", t)))])
    monkeypatch.setitem(alerts._cfg, "email_only", "critical")
    alerts._notify_sync("warn", "m", "attack", False)
    alerts._notify_sync("crit", "m", "system", True)
    alerts._notify_sync("test", "m")
    assert got == [("ntfy", "warn"), ("ntfy", "crit"), ("email", "crit"), ("ntfy", "test"), ("email", "test")]
