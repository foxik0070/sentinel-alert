"""Values reach a RouterOS command line: a quote or ';' must not run another command."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _capture(monkeypatch):
    import mikrotik
    sent = []
    monkeypatch.setattr(mikrotik, "_run", lambda cmd, timeout=10: (sent.append(cmd) or (True, "")))
    monkeypatch.setattr(mikrotik, "_refresh_once", lambda: None)
    monkeypatch.setattr(mikrotik, "IGNORE", [])
    return mikrotik, sent


def test_comment_cannot_break_out(monkeypatch):
    mikrotik, sent = _capture(monkeypatch)
    ok, _ = mikrotik.block_ip("203.0.113.5", 'x"; /user add name=evil group=full; #', "1w")
    assert ok
    assert sent[-1].count('"') == 4 and ";" not in sent[-1] and "/user" in sent[-1].split('comment="')[1]
    assert sent[-1].endswith("timeout=1w")


def test_timeout_and_ip_validated(monkeypatch):
    mikrotik, sent = _capture(monkeypatch)
    assert mikrotik.block_ip("203.0.113.5", "c", "1w; /system reboot")[0] is False
    assert mikrotik.block_ip('1.2.3.4"; /system reboot; "', "c", "1w")[0] is False
    assert mikrotik.unblock_ip('1.2.3.4"]; /system reboot; [find "')[0] is False
    assert mikrotik.block_ips_batch(["203.0.113.5"], "c", "4w; /system reboot") == (0, "invalid timeout")
    assert sent == []


def test_real_formats_unchanged(monkeypatch):
    mikrotik, sent = _capture(monkeypatch)
    assert mikrotik.block_ip("203.0.113.5", "sentinel-aegis-auto", "30d")[0]
    assert 'comment="sentinel-aegis-auto" timeout=30d' in sent[-1]
    assert mikrotik.block_ips_batch(["203.0.113.6", "203.0.113.7"], "geo:CN+RU", "4w")[0] == 2
    assert 'comment="geo:CN+RU" timeout=4w' in sent[-1]
    assert mikrotik.block_ip("2001:db8::1", "sentinel", "")[0]
