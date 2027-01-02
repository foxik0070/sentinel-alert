"""A router that used to fetch its list and stopped asking is reported once, and again when it is back."""
import sqlite3

import pytest

import conf
import feed
import router_watch


@pytest.fixture
def env(tmp_path, monkeypatch):
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(router_watch, "ALERTS_DB", db)
    monkeypatch.setattr(router_watch, "PULL_STATE_PATH", str(tmp_path / "pull.json"))
    monkeypatch.setattr(router_watch, "_pull_seen", {})
    monkeypatch.setattr(conf, "FEED_ROUTER", True)
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", False)
    sent = []
    monkeypatch.setattr(router_watch.alerts, "notify", lambda *a, **k: sent.append(a))
    c = sqlite3.connect(db)
    tid, _ = feed.new_token(c, "gw", "", "router")
    feed.new_token(c, "never used", "", "router")
    feed.new_token(c, "Bob", "")

    def fetch(minute):
        c.execute("UPDATE feed_tokens SET last_used=? WHERE id=?", (f"2026-01-01T{10 + minute // 60:02d}:{minute % 60:02d}:00", tid))
        c.commit()

    def run(start, end, fetching=()):
        for m in range(start, end):
            if m in fetching:
                fetch(m)
            router_watch.pull_tick(None, m * 60.0)

    yield run, fetch, sent, c, tid
    c.close()


def test_never_used_key_and_a_fetching_router_say_nothing(env):
    run, fetch, sent, *_ = env
    run(0, 30)
    run(30, 90, fetching=range(30, 90))
    assert not sent and router_watch.pull_finding() is None


def test_silent_once_then_recovered_once(env):
    run, fetch, sent, *_ = env
    run(0, 5, fetching=range(0, 5))
    run(5, 14)
    assert not sent
    run(14, 60)
    assert len(sent) == 1 and "gw" in sent[0][1]
    f = router_watch.pull_finding()
    assert (f["status"], f["severity"], f["check_name"]) == ("active", "high", "router_pull") and "gw" in f["message"]
    run(60, 69, fetching=range(60, 69))
    assert len(sent) == 1
    run(69, 80, fetching=range(69, 80))
    assert len(sent) == 2 and router_watch.pull_finding()["status"] == "ok"


def test_an_occasional_request_does_not_flap(env):
    run, fetch, sent, *_ = env
    fetch(0)
    run(0, 20)
    for minute in range(20, 200, 15):
        run(minute, minute + 15, fetching=(minute,))
    assert len(sent) == 1 and router_watch.pull_finding()["status"] == "active"


def test_restart_of_alert_gives_the_router_time(env, monkeypatch):
    run, fetch, sent, *_ = env
    fetch(0)                                            # long ago: Alert was down meanwhile
    run(500, 505)
    run(505, 530, fetching=range(505, 530))
    assert not sent
    run(530, 545)
    assert len(sent) == 1
    monkeypatch.setattr(router_watch, "_pull_seen", {})     # restart while reported: still one report
    run(545, 600)
    assert len(sent) == 1 and router_watch.pull_finding()["status"] == "active"


def test_push_still_on_is_less_severe(env, monkeypatch):
    run, fetch, sent, *_ = env
    monkeypatch.setattr(conf, "MIKROTIK_PUSH", True)
    fetch(0)
    run(0, 15)
    assert router_watch.pull_finding()["severity"] == "medium"


@pytest.mark.parametrize("how", ["revoke", "disable"])
def test_revoked_key_or_switched_off_ends_the_alarm(env, monkeypatch, how):
    run, fetch, sent, c, tid = env
    fetch(0)
    run(0, 15)
    if how == "revoke":
        feed.revoke(c, tid)
    else:
        monkeypatch.setattr(conf, "FEED_ROUTER", False)
    run(15, 40)
    assert len(sent) == 2 and router_watch.pull_finding()["status"] == "ok"


def test_texts_in_both_languages():
    import texts
    for key in ("rp_silent", "rp_ok", "rp_off", "rt_push_off"):
        for part in ("_title", "_body"):
            assert set(texts.TEXTS[key + part]) == {"cs", "en"}
