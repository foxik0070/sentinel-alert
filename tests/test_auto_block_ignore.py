"""Site z [mikrotik] auto_block_ignore se nikdy neblokuji automaticky
(adresy z prace chodily pres proxy a dostavaly tydenni blokaci)."""
import os

import app
import conf

_CORE = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static", "js", "03-core.js")


def test_adresa_v_siti_se_neblokuje(monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_AUTO_BLOCK_IGNORE", ["198.51.100.0/24", "203.0.113.7"])
    assert app._auto_block_ignored("198.51.100.160")
    assert app._auto_block_ignored("203.0.113.7")
    assert not app._auto_block_ignored("203.0.113.8")
    assert not app._auto_block_ignored("neni-ip")


def test_spatny_zaznam_nevadi(monkeypatch):
    monkeypatch.setattr(conf, "MIKROTIK_AUTO_BLOCK_IGNORE", ["nesmysl", "198.51.100.0/24"])
    assert app._auto_block_ignored("198.51.100.1")


def test_verejny_globus_dostane_websocket():
    """Neprihlasenemu loadStatic() padala na 401 a websocket se nepripojil."""
    src = open(_CORE, encoding="utf-8").read()
    assert ".finally(connectWS)" in src
    assert "if (!_isAuthenticated) { loadCountryPolygons(); return; }" in src


def test_verejna_konfigurace_jen_poloha(monkeypatch):
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "HOME_LAT", 49.83512)
    monkeypatch.setattr(app, "HOME_LON", 18.16391)
    with TestClient(app.app) as k:
        assert k.get("/api/public/config").status_code == 401, "bez prihlaseni nic"
        k.cookies.set("sa_token", app._make_token("a"))
        d = k.get("/api/public/config").json()
    assert d["home_lat"] == 49.8 and d["home_lon"] == 18.2
    assert set(d) == {"home_lat", "home_lon", "home_country", "work_mode"}, "nic navic (IP, nastaveni)"


def test_whitelist_plati_i_pro_rucni_a_hromadnou(monkeypatch):
    """Vsechny cesty k blokaci vedou pres mikrotik.block_ip/block_ips_batch."""
    import mikrotik
    monkeypatch.setattr(mikrotik, "IGNORE", ["198.51.100.0/24"])
    volano = []
    monkeypatch.setattr(mikrotik, "_run", lambda c, timeout=10: (volano.append(c), (True, ""))[1])
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    ok, err = mikrotik.block_ip("198.51.100.5", "rucne", "1w")
    assert ok is False and "whitelist" in err and not volano
    n, _ = mikrotik.block_ips_batch(["198.51.100.5", "203.0.113.9"], "bulk", "1w")
    assert n == 1 and "198.51.100.5" not in volano[0] and "203.0.113.9" in volano[0]


def test_hromadna_blokace_jen_pro_admina():
    src = open(os.path.join(os.path.dirname(_CORE), "..", "..", "app.py"), encoding="utf-8").read()
    i = src.index("async def mikrotik_block_batch")
    assert "require_admin=True" in src[i:i + 400]
