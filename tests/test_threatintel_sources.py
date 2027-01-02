"""Threat-intel feeds: every source shows when it last worked, and a failing source keeps its last good entries."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import threatintel


class _Resp:
    def __init__(self, text):
        self._t = text

    def read(self, n=-1):
        return self._t.encode()

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _setup(monkeypatch, feeds):
    monkeypatch.setattr(threatintel, "FEEDS", {k: "http://example.org/" + k for k in feeds})
    monkeypatch.setattr(threatintel, "_ips", set())
    monkeypatch.setattr(threatintel, "_nets", [])
    monkeypatch.setattr(threatintel, "_cache", {})
    monkeypatch.setattr(threatintel, "_meta", {"enabled": True, "count": 0, "sources": {}, "updated": None})


def _serve(monkeypatch, bodies):
    def opener(req, timeout=0):
        b = bodies[req.full_url.rsplit("/", 1)[1]]
        if isinstance(b, Exception):
            raise b
        return _Resp(b)
    monkeypatch.setattr(threatintel.urllib.request, "urlopen", opener)


def test_each_source_reports_count_and_time(monkeypatch):
    _setup(monkeypatch, ["a", "b"])
    _serve(monkeypatch, {"a": "203.0.113.1\n203.0.113.0/24\n", "b": "198.51.100.7\n"})
    threatintel._fetch()
    d = threatintel.stats()["sources_detail"]
    assert d["a"]["count"] == 2 and d["b"]["count"] == 1
    assert d["a"]["ok"] and d["a"]["updated"] and not d["a"]["error"]


def test_a_failing_source_is_marked_and_keeps_its_old_entries(monkeypatch):
    _setup(monkeypatch, ["a", "b"])
    _serve(monkeypatch, {"a": "203.0.113.1\n", "b": "198.51.100.7\n"})
    threatintel._fetch()
    first = threatintel.stats()["sources_detail"]["a"]["updated"]
    _serve(monkeypatch, {"a": OSError("timed out"), "b": "198.51.100.8\n"})
    threatintel._fetch()
    d = threatintel.stats()["sources_detail"]
    assert not d["a"]["ok"] and "timed out" in d["a"]["error"]
    assert d["a"]["updated"] == first                      # the time of the last GOOD download
    assert d["a"]["count"] == 1                            # entries kept
    assert threatintel.is_known_bad("203.0.113.1")         # still blocked on the old data
    assert threatintel.is_known_bad("198.51.100.8") and not threatintel.is_known_bad("198.51.100.7")


def test_a_source_that_never_worked_has_no_time(monkeypatch):
    _setup(monkeypatch, ["a"])
    _serve(monkeypatch, {"a": OSError("refused")})
    threatintel._fetch()
    d = threatintel.stats()["sources_detail"]["a"]
    assert (d["ok"], d["count"], d["updated"]) == (False, 0, None)


def test_the_old_sources_summary_is_kept(monkeypatch):
    _setup(monkeypatch, ["a"])
    _serve(monkeypatch, {"a": "203.0.113.1\n"})
    threatintel._fetch()
    assert threatintel.stats()["sources"]["a"] == 1
