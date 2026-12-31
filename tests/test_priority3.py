"""Priority 3 fixes: feeds and exports, analytics, outgoing connectors, offline shell."""
import queue
import io
import sqlite3
import urllib.error
from datetime import datetime, timedelta
from email.utils import parsedate_to_datetime

import pytest
from fastapi.testclient import TestClient


@pytest.fixture
def db(monkeypatch, tmp_path):
    import app as _app
    import db_init
    path = str(tmp_path / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", path)
    monkeypatch.setattr(db_init, "DB_PATH", path)
    db_init.init()
    return path


@pytest.fixture
def client(db):
    import app as _app
    with TestClient(_app.app) as c:
        c.cookies.set("sa_token", _app._make_token("a"))
        yield c


def _add(path, ts, isp="x"):
    with sqlite3.connect(path) as c:
        c.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, country, lat, lon, isp) "
                  "VALUES (?,?,22,'ssh','US',0,0,?)", (ts.isoformat(), "203.0.113.7", isp))


def test_rss_date_and_cef_escaping(client, db):
    _add(db, datetime.now(), isp="a=b\\c")
    xml = client.get("/feed.xml").text
    assert parsedate_to_datetime(xml.split("<pubDate>")[1].split("<")[0]).tzinfo
    assert "cs2=a\\=b\\\\c " in client.get("/api/export/attacks?fmt=cef").text


def test_quiet_days_and_windows_are_zero(client, db):
    _add(db, datetime.now() - timedelta(days=4))
    _add(db, datetime.now() - timedelta(days=1))
    _add(db, datetime.now())
    assert client.get("/api/analytics/prediction").json()["history"] == [1, 0, 0, 1]
    assert client.get("/api/analytics/anomaly").json()["baseline_mean"] < 0.1


def test_pihole_rule_needs_an_instance(client):
    assert "sentinel_pihole_instances > 0" in client.get("/alertmanager-rules.yml").text
    assert "sentinel_pihole_instances 0" in client.get("/metrics").text


def test_offline_shell_lists_what_the_page_loads(client):
    import conf
    js, page = client.get("/sw.js").text, client.get("/").text
    for name in ("/static/js/00-actions.js", "/static/js/i18n/core.js", "/static/style.css"):
        assert f"{name}?v={conf.VERSION}" in js and f"{name}?v={conf.VERSION}" in page


def test_mqtt_refusal_is_said(monkeypatch, capsys):
    import mqtt_pub

    class Sock:
        sent = []
        def sendall(self, data): self.sent.append(data)
        def recv(self, n): return b"\x20\x02\x00\x05"
        def close(self): pass
    monkeypatch.setattr(mqtt_pub.socket, "create_connection", lambda *a, **k: Sock())
    mqtt_pub._publish_sync({"a": 1})
    assert "code 5" in capsys.readouterr().out
    assert not any(d[0] == 0x30 for d in Sock.sent)


def test_siem_batch_is_kept_until_taken(monkeypatch):
    import siem_export

    def fail(code):
        def flush(batch):
            raise urllib.error.HTTPError("https://siem.example.org", code, "no", {}, io.BytesIO())
        return flush
    monkeypatch.setattr(siem_export, "_q", queue.Queue())      # records of other tests stay out
    siem_export._q.put_nowait({"a": 1})
    monkeypatch.setattr(siem_export, "_flush", fail(503))
    batch = siem_export._send_next([])
    assert batch == [{"a": 1}]
    monkeypatch.setattr(siem_export, "_flush", fail(400))
    assert siem_export._send_next(batch) == []
