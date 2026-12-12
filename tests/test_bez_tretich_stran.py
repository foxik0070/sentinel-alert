"""Alert neposila IP adresy tretí strane a do Home Assistantu jde bez tokenu."""
import inspect
import json
from unittest.mock import patch

import bridge
import fsc
import geoip


def test_geoip_bez_externich_dotazu():
    src = inspect.getsource(geoip)
    assert "ip-api.com/json" not in src
    with patch("urllib.request.urlopen") as uo, \
         patch.object(geoip, "_get_reader", return_value=None), \
         patch.object(geoip, "lookup_asn", return_value=None):
        lat, lon, country, isp = geoip.lookup("1.1.1.1")
    uo.assert_not_called()
    assert (lat, lon, country, isp) == (0.0, 0.0, "Unknown", "Unknown")


class _Resp:
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def getcode(self):
        return 200


def test_ha_webhook_bez_tokenu():
    zachyceno = {}

    def _open(req, timeout=5):
        zachyceno["url"] = req.full_url
        zachyceno["hlavicky"] = dict(req.header_items())
        zachyceno["telo"] = json.loads(req.data)
        return _Resp()

    with patch.object(fsc, "HA_URL", "https://ha.example.com/"), \
         patch.object(fsc, "HA_WEBHOOK_ID", "abc123"), \
         patch("urllib.request.urlopen", _open):
        assert fsc.send_ha_alert("test") is True
    assert zachyceno["url"] == "https://ha.example.com/api/webhook/abc123"
    assert not any(k.lower() == "authorization" for k in zachyceno["hlavicky"])
    assert zachyceno["telo"]["message"] == "test"


def test_ha_bez_webhooku_nic_neposle():
    with patch.object(fsc, "HA_URL", "https://ha.example.com"), \
         patch.object(fsc, "HA_WEBHOOK_ID", ""), \
         patch("urllib.request.urlopen") as uo:
        fsc.send_ha_alert("x")
    uo.assert_not_called()


def test_most_hlasi_dilci_stav():
    src = inspect.getsource(bridge)
    assert src.count('"partial": True') >= 2
