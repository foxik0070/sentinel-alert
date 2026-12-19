"""Time windows in statistics must match the real time.

The columns `attacks.ts`, `ban_history.timestamp` and others are stored as ISO
with `T` in LOCAL time (`2026-12-02T18:26:15.039917`). The queries, however,
compared them with `datetime('now', ...)`, which returns UTC with a SPACE
(`2026-12-02 17:16:15`). That has two defects at once:

- format: in string comparison `T` wins over a space, so every
  row from the same date satisfied `ts >= ...` — windows were inflated by up to a day,
- zone: `now` is UTC, the data is local — an offset of one hour (two in summer).

The boundary is therefore computed in the same format the column is stored in.
"""
import os
import re
import sqlite3
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# The application code is split across app.py, the shared modules and routes/*.py.
_FILES = [os.path.join(_ROOT, f) for f in (
    "app.py", "app_core.py", "runtime.py", "service_checks.py")] + sorted(
    os.path.join(_ROOT, "routes", f) for f in os.listdir(os.path.join(_ROOT, "routes"))
    if f.endswith(".py"))


def _all_source() -> str:
    return "\n".join(open(f, encoding="utf-8").read() for f in _FILES)


@pytest.fixture
def db(monkeypatch, tmp_path):
    import app as _app
    import db_init
    data = tmp_path / "data"
    data.mkdir()
    path = str(data / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", path)
    monkeypatch.setattr(db_init, "DB_PATH", path)
    db_init.init()
    return path


def _insert(path, times):
    """Attacks in exactly the format the application stores them in."""
    c = sqlite3.connect(path)
    for t in times:
        c.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, country, lat, lon, isp) "
                  "VALUES (?, '203.0.113.9', 22, 'ssh', 'US', 1, 1, '')", (t.isoformat(),))
    c.commit()
    c.close()


def _summary(path):
    import app as _app
    with TestClient(_app.app) as k:
        k.cookies.set("sa_token", _app._make_token("a"))
        return k.get("/api/stats/summary").json()


def test_last_hour_excludes_older(db):
    now = datetime.now()
    times = [now - timedelta(minutes=20), now - timedelta(minutes=50),
            now - timedelta(minutes=90), now - timedelta(hours=5)]
    _insert(db, times)
    expected = sum(1 for t in times if t >= now - timedelta(hours=1))
    assert _summary(db)["attacks_last_hour"] == expected


def test_today_and_yesterday_by_local_midnight(db):
    now = datetime.now()
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    times = [now - timedelta(minutes=1), midnight + timedelta(seconds=1),
            midnight - timedelta(seconds=1), midnight - timedelta(hours=23),
            midnight - timedelta(hours=25)]
    times = [t for t in times if t <= now]
    _insert(db, times)
    s = _summary(db)
    assert s["attacks_today"] == sum(1 for t in times if t >= midnight)
    yesterday_start = midnight - timedelta(days=1)
    assert s["attacks_yesterday"] == sum(1 for t in times if yesterday_start <= t < midnight)


def test_boundary_has_shape_of_stored_data():
    """The index on `ts` stays usable: the column is compared with a value,
    not the result of a function over the column."""
    c = sqlite3.connect(":memory:")
    boundary = c.execute(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 hour')").fetchone()[0]
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$", boundary)


def test_app_has_no_comparison_with_datetime_now():
    """Going back to `datetime('now', ...)` would bring the bug back."""
    src = _all_source()
    assert not re.search(r"datetime\(\s*['\"]now", src), \
        "app.py still contains a comparison with datetime('now', ...)"


def test_app_has_no_date_now_in_utc():
    """date('now') is UTC — between midnight and 1:00 (2:00 in summer) "today" showed 0."""
    src = _all_source()
    assert not re.search(r"date\(\s*'now'\s*(\)|,\s*\?|,\s*'-)", src)


def test_summary_counts_bans_and_compares_same_time(db):
    """Bans count as attacks (work mode has nothing else); today is compared with
    yesterday up to the same time of day, not with the whole of yesterday."""
    now = datetime.now()
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    _insert(db, [now - timedelta(minutes=10)])
    c = sqlite3.connect(db)
    c.execute("INSERT INTO ban_history (ip, country, lat, lon, isp, timestamp, protocol) VALUES "
              "('203.0.113.8','DE',1,1,'',?, 'fail2ban')", ((now - timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M:%S"),))
    late_yesterday = now - timedelta(days=1) + timedelta(minutes=5)   # after "now" yesterday
    early_yesterday = now - timedelta(days=1) - timedelta(minutes=5)
    for t in (late_yesterday, early_yesterday):
        if t >= midnight - timedelta(days=1):
            c.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, country, lat, lon, isp) "
                      "VALUES (?, '203.0.113.9', 22, 'ssh', 'US', 1, 1, '')", (t.isoformat(),))
    c.commit(); c.close()
    s = _summary(db)
    assert s["attacks_last_hour"] == 2
    assert s["attacks_today"] == sum(1 for t in (now - timedelta(minutes=10), now - timedelta(minutes=30)) if t >= midnight)
    if early_yesterday >= midnight - timedelta(days=1) and late_yesterday < midnight:
        assert s["attacks_yesterday_same_time"] == 1
    assert len(s["spark_24h"]) == 24 and s["spark_24h"][-1] == 2
    assert s["top_vector"] in ("ssh", "fail2ban")
