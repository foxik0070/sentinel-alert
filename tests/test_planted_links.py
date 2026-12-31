"""Nothing is written through a link found in the data directory (audit of 28 December): the files of the settings, lists and
states are replaced, so a planted link disappears and the file it points to stays as it is."""
import json
import os
import stat
from pathlib import Path

import pytest

import alerts
import asn_refresh
import bridge
import conf
import honeypot_watch
import mikrotik
import playbooks
import proxy_monitor
import router_watch
import service_checks
import settings
import topology
from routes import devices

WRITERS = {
    "watchlist": (alerts, "WATCHLIST_PATH", lambda: alerts.save_watchlist(["198.51.100.7"])),
    "playbooks": (playbooks, "PLAYBOOKS_PATH", lambda: playbooks.save_rules([{"name": "x"}])),
    "service settings": (service_checks, "_SVC_SETTINGS_PATH", lambda: service_checks._save_svc_settings({"interval_min": 5})),
    "trap state": (honeypot_watch, "STATE_PATH", lambda: honeypot_watch._save({"a": 1})),
    "router state": (router_watch, "STATE_PATH", lambda: router_watch._save({"a": 1})),
    "proxy counters": (proxy_monitor, "_STATS_FILE", lambda: proxy_monitor.save_state()),
    "network settings": (devices, "_NET_SETTINGS_FILE", lambda: devices._save_net_settings({"notifications": {}})),
    "topology": (topology, "PATH", lambda: topology.save({"nodes": [], "links": []})),
    "settings": (settings, "PATH", lambda: settings.save({})),
    "bridge": (bridge, "CFG_PATH", lambda: bridge.configure("https://sentinel.example.org", "t" * 40)),
}


@pytest.fixture
def victim(tmp_path):
    f = tmp_path / "agent_config.yaml"
    f.write_text("somebody else's\n")
    return f


@pytest.mark.parametrize("name", WRITERS)
def test_a_planted_link_is_replaced_not_followed(tmp_path, monkeypatch, victim, name):
    module, attribute, write = WRITERS[name]
    data = tmp_path / "data"
    data.mkdir()
    target = data / "file.json"
    target.symlink_to(victim)
    monkeypatch.setattr(module, attribute, target if isinstance(getattr(module, attribute), Path) else str(target))
    for kept in ("SENTINEL_URL", "SENTINEL_TOKEN", "SENTINEL_HOSTNAME"):
        monkeypatch.setattr(bridge, kept, getattr(bridge, kept))
    write()
    assert victim.read_text() == "somebody else's\n"
    assert not target.is_symlink() and json.loads(target.read_text()) is not None
    assert stat.S_IMODE(target.stat().st_mode) == 0o600 and os.listdir(data) == ["file.json"]


@pytest.mark.parametrize("link", ["block_queue.json", "block_queue.json.tmp"])
def test_the_queue_of_the_router(tmp_path, monkeypatch, victim, link):
    monkeypatch.setattr(conf, "DATA_DIR", str(tmp_path / "data"))
    (tmp_path / "data").mkdir()
    (tmp_path / "data" / link).symlink_to(victim)
    mikrotik._save_queue()
    assert victim.read_text() == "somebody else's\n" and not (tmp_path / "data/block_queue.json").is_symlink()


def test_the_downloaded_database(tmp_path, monkeypatch, victim):
    import gzip
    import io
    part = tmp_path / "x.mmdb.part"
    part.symlink_to(victim)
    monkeypatch.setattr(asn_refresh, "_open_url", lambda url: io.BytesIO(gzip.compress(b"new")))
    assert asn_refresh._download(asn_refresh.ASN, "2026-12", str(part)) is not False
    assert victim.read_text() == "somebody else's\n" and part.read_bytes() == b"new"


def test_a_failed_write_keeps_the_old_file(tmp_path, monkeypatch):
    target = tmp_path / "x.json"
    target.write_text("old")
    monkeypatch.setattr(conf.os, "replace", lambda a, b: (_ for _ in ()).throw(OSError(28, "No space left on device")))
    with pytest.raises(OSError):
        conf.write_data(target, "new")
    assert target.read_text() == "old" and os.listdir(tmp_path) == ["x.json"]
