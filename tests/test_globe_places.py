"""/api/globe/places — attacks aggregated per 1° place for globe windows over 24 h."""
import sqlite3
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(autouse=True)
def tmp_data_dir(monkeypatch, tmp_path):
    import app as _app
    import db_init
    data = tmp_path / "data"
    data.mkdir()
    db_path = str(data / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", db_path)
    monkeypatch.setattr(db_init, "DB_PATH", db_path)
    db_init.init()
    return db_path


def _client():
    import app as _app
    c = TestClient(_app.app)
    c.cookies.set("sa_token", _app._make_token("a"))
    return c


def _seed(db, rows):
    conn = sqlite3.connect(db)
    for ts, ip, proto, lat, lon in rows:
        conn.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, country, lat, lon, isp) "
                     "VALUES (?,?,?,?,?,?,?,?)", (ts, ip, 22, proto, "XX", lat, lon, "ISP"))
    conn.commit()
    conn.close()


def test_requires_login():
    import app as _app
    assert TestClient(_app.app).get("/api/globe/places").status_code == 401


def test_aggregates_by_place_and_window(tmp_data_dir):
    now = datetime.now()
    iso = lambda d: (now - d).isoformat()
    _seed(tmp_data_dir, [
        (iso(timedelta(minutes=5)), "198.51.100.1", "ssh", 50.1, 14.2),
        (iso(timedelta(days=2)), "198.51.100.2", "http", 49.9, 14.4),   # same 1° place
        ((now - timedelta(days=3)).strftime("%Y-%m-%d %H:%M:%S"), "198.51.100.3", "rdp", 10.0, 10.0),
        (iso(timedelta(days=9)), "198.51.100.4", "ssh", 50.0, 14.0),    # outside 7 days
    ])
    conn = sqlite3.connect(tmp_data_dir)
    conn.execute("INSERT INTO ban_history (ip, country, lat, lon, isp, timestamp) VALUES (?,?,?,?,?,?)",
                 ("198.51.100.5", "XX", 10.2, 9.8, "ISP", iso(timedelta(hours=3))))
    conn.commit(); conn.close()

    d = _client().get("/api/globe/places?hours=168").json()
    assert d["hours"] == 168
    by = {(round(p["lat"]), round(p["lon"])): p for p in d["places"]}
    a = by[(50, 14)]
    assert a["n"] == 2 and a["n1h"] == 1
    assert a["protos"] == {"ssh": 1, "http": 1}
    assert a["protocol"] == "ssh"          # latest record wins
    b = by[(10, 10)]
    assert b["n"] == 2 and b["protos"] == {"rdp": 1, "fail2ban": 1}
    assert sorted(b["ips"]) == ["198.51.100.3", "198.51.100.5"]

    d = _client().get("/api/globe/places?hours=24").json()
    assert {(round(p["lat"]), round(p["lon"])) for p in d["places"]} == {(50, 14), (10, 10)}
    assert sum(p["n"] for p in d["places"]) == 2
