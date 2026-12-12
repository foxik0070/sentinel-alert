"""Security Center upozorni jen pri zmene stavu stroje, ne pri kazdem skenu."""
import fsc


def test_jen_pri_zmene(tmp_path, monkeypatch):
    monkeypatch.setattr(fsc, "_NOTIFIED_FILE", str(tmp_path / "n.json"))
    assert fsc._ma_upozornit("192.0.2.1", "supported|1|0", tichy=True) is False   # vychozi stav
    assert fsc._ma_upozornit("192.0.2.1", "supported|1|0") is False               # beze zmeny
    assert fsc._ma_upozornit("192.0.2.1", "supported|2|0") is True                # pribylo CVE
    assert fsc._ma_upozornit("192.0.2.2", "eol|0|0") is True                      # novy stroj
    fsc._zapomen_upozorneni("192.0.2.1")
    assert fsc._ma_upozornit("192.0.2.1", "supported|2|0") is True                # znovu zranitelny
