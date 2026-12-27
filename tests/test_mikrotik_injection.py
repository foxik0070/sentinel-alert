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
    add = sent[-1].split("; ", 1)[1]                 # after the removal of a short block of the same address
    assert add.count('"') == 4 and ";" not in add and "/user" in add.split('comment="')[1]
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


ZONE = '2001:db8::1%x"\n/system identity print\n#'


def test_zone_id_is_refused_everywhere(monkeypatch):
    mikrotik, sent = _capture(monkeypatch)
    for ip in (ZONE, "2001:db8::1%eth0"):
        assert mikrotik.block_ip(ip, "c", "1w")[0] is False
        assert mikrotik.unblock_ip(ip)[0] is False
        assert mikrotik.block_ips_batch([ip], "c", "1w")[0] == 0
    assert sent == []


def test_only_the_canonical_address_reaches_the_router(monkeypatch):
    mikrotik, sent = _capture(monkeypatch)
    assert mikrotik.block_ip("2001:0DB8:0:0:0:0:0:1", "c", "1w")[0]
    assert mikrotik.unblock_ip("2001:0DB8:0:0:0:0:0:1")[0]
    assert mikrotik.block_ips_batch([" 2001:0DB8::2 "], "c", "1w")[0] == 1
    assert [s.split('address="')[1].split('"')[0] for s in sent] == ["2001:db8::1", "2001:db8::1", "2001:db8::2"]


def test_queued_entries_from_disk_are_checked_too(monkeypatch, tmp_path):
    import json
    mikrotik, _ = _capture(monkeypatch)
    f = tmp_path / "q.json"
    f.write_text(json.dumps({ZONE: {"comment": "c", "timeout": "1w"}, "203.0.113.9": {"comment": "c", "timeout": "1w\n"}}))
    monkeypatch.setattr(mikrotik, "_queue_file", lambda: str(f))
    monkeypatch.setattr(mikrotik, "_pending", {})
    mikrotik._load_queue()
    assert list(mikrotik._pending) == ["203.0.113.9"]


def test_timeout_with_a_newline_is_refused(monkeypatch):
    mikrotik, sent = _capture(monkeypatch)
    assert mikrotik.block_ip("203.0.113.5", "c", "1w\n")[0] is False
    assert mikrotik.block_ips_batch(["203.0.113.5"], "c", "1w\n")[0] == 0
    assert sent == []
