"""Findings of the review before 2027.01.002."""
import os
import re
import sqlite3
from datetime import datetime, timedelta

import pytest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


@pytest.fixture
def db(tmp_path, monkeypatch):
    import app
    import app_core
    import db_init
    path = str(tmp_path / "alerts.db")
    for module in (db_init, app_core, app):
        monkeypatch.setattr(module, "DB_PATH", path)
    db_init.init()
    return path


def _sql(path, sql, args=()):
    conn = sqlite3.connect(path)
    try:
        with conn:
            return conn.execute(sql, args).fetchall()
    finally:
        conn.close()


def test_maintenance_keeps_the_state_of_a_device_that_did_not_change(db):
    import app
    long_ago, longer = datetime.now() - timedelta(days=40), datetime.now() - timedelta(days=50)
    for ts, online in ((longer, 0), (long_ago, 1)):
        _sql(db, "INSERT INTO device_presence VALUES (?, ?, ?)", ("aa:bb", str(ts), online))
    app._db_maintenance()
    assert _sql(db, "SELECT ts, online FROM device_presence") == [(str(long_ago), 1)]


def test_devices_online_at_the_upgrade_have_a_presence(db):
    import db_init
    _sql(db, "INSERT INTO devices (mac, ip, is_online) VALUES ('aa:bb', '192.0.2.1', 1)")
    _sql(db, "INSERT INTO devices (mac, ip, is_online) VALUES ('cc:dd', '192.0.2.2', 0)")
    db_init.init()
    db_init.init()
    assert _sql(db, "SELECT mac, online FROM device_presence") == [("aa:bb", 1)]


def test_presence_times_can_be_read_by_every_browser(db, monkeypatch):
    from routes import devices
    monkeypatch.setattr(devices, "_is_authed", lambda *a, **k: True)
    _sql(db, "INSERT INTO device_presence VALUES (?, ?, 1)", ("aa:bb", str(datetime.now() - timedelta(hours=1))))
    spans = devices.device_presence(None, "aa:bb")["spans"]
    assert len(spans) == 1 and "T" in spans[0][0]


def test_the_offline_shell_keeps_every_file_of_the_page():
    with open(os.path.join(BASE, "static", "sw.js"), encoding="utf-8") as f:
        sw = f.read()
    # whatever the page loads from /static/ is kept, listed or not
    assert "url.pathname.startsWith('/static/')" in sw
    assert not re.search(r"'/api", sw)
