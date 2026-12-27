"""Alert does not send IP addresses to third parties."""
import inspect
from unittest.mock import patch

import bridge
import geoip


def test_geoip_without_external_queries():
    src = inspect.getsource(geoip)
    assert "ip-api.com/json" not in src
    with patch("urllib.request.urlopen") as uo, \
         patch.object(geoip, "_get_reader", return_value=None), \
         patch.object(geoip, "lookup_asn", return_value=None):
        lat, lon, country, isp = geoip.lookup("1.1.1.1")
    uo.assert_not_called()
    assert (lat, lon, country, isp) == (0.0, 0.0, "Unknown", "Unknown")


def test_bridge_reports_partial_state():
    src = inspect.getsource(bridge)
    assert src.count('"partial": True') >= 2
