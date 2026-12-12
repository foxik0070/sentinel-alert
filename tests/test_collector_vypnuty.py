"""[collector] enabled = false: alert nevola pres SSH zadny vzdaleny host."""
import collector
import conf


def test_vypnuty_collector_nema_hosty(monkeypatch, tmp_path):
    hosts = tmp_path / "hosts"
    hosts.write_text("10.0.0.5 login1.example\n")
    monkeypatch.setattr(collector, "HOSTS_FILE", str(hosts))
    monkeypatch.setattr(conf, "COLLECTOR_MONITOR_HOSTS", [])
    monkeypatch.setattr(conf, "COLLECTOR_ENABLED", True)
    assert collector.discover_hosts() == ["login1.example"]
    monkeypatch.setattr(conf, "COLLECTOR_ENABLED", False)
    assert collector.discover_hosts() == []
    monkeypatch.setattr(conf, "COLLECTOR_MONITOR_HOSTS", ["a.example"])
    assert collector.discover_hosts() == []
