"""Casova okna ve statistikach musi sedet na skutecny cas.

Sloupce `attacks.ts`, `ban_history.timestamp` a dalsi se ukladaji jako ISO
s `T` v MISTNIM case (`2026-12-02T18:26:15.039917`). Dotazy je ale
porovnavaly s `datetime('now', ...)`, ktere vraci UTC s MEZEROU
(`2026-12-02 17:16:15`). To ma dve vady najednou:

- format: pri retezcovem porovnani vyhraje `T` nad mezerou, takze kazdy
  radek z tehoz data splnil `ts >= ...` — okna byla nafouknuta az o den,
- zona: `now` je UTC, data jsou mistni — posun o hodinu (v lete o dve).

Hranice se proto pocita ve stejnem tvaru, v jakem je sloupec ulozeny.
"""
import os
import re
import sqlite3
from datetime import datetime, timedelta

import pytest
from fastapi.testclient import TestClient

_APP = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app.py")


@pytest.fixture
def db(monkeypatch, tmp_path):
    import app as _app
    import db_init
    data = tmp_path / "data"
    data.mkdir()
    cesta = str(data / "alerts.db")
    monkeypatch.setattr(_app, "DB_PATH", cesta)
    monkeypatch.setattr(db_init, "DB_PATH", cesta)
    db_init.init()
    return cesta


def _vloz(cesta, casy):
    """Utoky v presne tom tvaru, v jakem je uklada aplikace."""
    c = sqlite3.connect(cesta)
    for t in casy:
        c.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, country, lat, lon, isp) "
                  "VALUES (?, '203.0.113.9', 22, 'ssh', 'US', 1, 1, '')", (t.isoformat(),))
    c.commit()
    c.close()


def _souhrn(cesta):
    import app as _app
    with TestClient(_app.app) as k:
        k.cookies.set("sa_token", _app._make_token("a"))
        return k.get("/api/stats/summary").json()


def test_posledni_hodina_nepocita_starsi(db):
    ted = datetime.now()
    casy = [ted - timedelta(minutes=20), ted - timedelta(minutes=50),
            ted - timedelta(minutes=90), ted - timedelta(hours=5)]
    _vloz(db, casy)
    ocekavano = sum(1 for t in casy if t >= ted - timedelta(hours=1))
    assert _souhrn(db)["attacks_last_hour"] == ocekavano


def test_dnes_a_vcera_podle_mistni_pulnoci(db):
    ted = datetime.now()
    pulnoc = ted.replace(hour=0, minute=0, second=0, microsecond=0)
    casy = [ted - timedelta(minutes=1), pulnoc + timedelta(seconds=1),
            pulnoc - timedelta(seconds=1), pulnoc - timedelta(hours=23),
            pulnoc - timedelta(hours=25)]
    casy = [t for t in casy if t <= ted]
    _vloz(db, casy)
    s = _souhrn(db)
    assert s["attacks_today"] == sum(1 for t in casy if t >= pulnoc)
    vcera_od = pulnoc - timedelta(days=1)
    assert s["attacks_yesterday"] == sum(1 for t in casy if vcera_od <= t < pulnoc)


def test_hranice_ma_tvar_ulozenych_dat():
    """Index na `ts` zustava pouzitelny: porovnava se sloupec s hodnotou,
    ne vysledek funkce nad sloupcem."""
    c = sqlite3.connect(":memory:")
    hranice = c.execute(
        "SELECT strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 hour')").fetchone()[0]
    assert re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$", hranice)


def test_v_app_neni_porovnani_s_datetime_now():
    """Navrat k `datetime('now', ...)` by chybu vratil."""
    with open(_APP, encoding="utf-8") as f:
        src = f.read()
    assert not re.search(r"datetime\(\s*['\"]now", src), \
        "v app.py zustalo porovnani s datetime('now', ...)"


def test_v_app_neni_date_now_v_utc():
    """date('now') je UTC — mezi pulnoci a 1:00 (v lete 2:00) ukazoval "dnes" 0."""
    with open(_APP, encoding="utf-8") as f:
        src = f.read()
    assert not re.search(r"date\(\s*'now'\s*(\)|,\s*\?|,\s*'-)", src)
