"""Demo attacks stay out of the feed; the offsite copy uses the configured key and reports a failure."""
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent


def test_demo_attacks_are_not_in_the_feed(tmp_path, monkeypatch):
    import sqlite3

    import app as _app
    import app_core
    import conf
    import feed
    from fastapi.testclient import TestClient
    from routes import feed as rfeed
    from routes.webhook import DEMO_IPS
    db = str(tmp_path / "alerts.db")
    c = sqlite3.connect(db)
    c.execute("CREATE TABLE attacks (id INTEGER PRIMARY KEY AUTOINCREMENT, ts, src_ip, dst_port, protocol, payload, country, isp)")
    rows = [(DEMO_IPS[0], "demo"), ("203.0.113.5", "x"), ("203.0.113.6", "demo")]     # .6: a real attacker typing "demo"
    for ip, payload in rows:
        for _ in range(3):
            c.execute("INSERT INTO attacks (ts, src_ip, dst_port, protocol, payload, country, isp) VALUES ('2026-12-20T10:00:00', ?, 22, 'ssh', ?, '', '')", (ip, payload))
    c.commit()
    _, token = feed.new_token(c, "Bob")
    c.close()
    monkeypatch.setattr(app_core, "DB_PATH", db)
    for name, value in (("FEED_ENABLED", True), ("FEED_TTL_DAYS", 36500), ("FEED_CACHE_SECONDS", 0),
                        ("FEED_MIN_HITS", 3), ("FEED_RATE_PER_MIN", 100)):
        monkeypatch.setattr(conf, name, value)
    monkeypatch.setattr(rfeed, "_is_public_ip", lambda ip: True)
    monkeypatch.setattr(rfeed, "_auto_block_ignored", lambda ip: False)
    monkeypatch.setattr(rfeed, "_audit", lambda *a, **k: None)
    feed.reset_state()
    text = TestClient(_app.app).get("/feed/blocklist.txt", headers={"Authorization": "Bearer " + token}).text
    assert sorted(text.split()) == ["203.0.113.5", "203.0.113.6"]


def test_offsite_copy_uses_the_given_key_and_reports_failure(monkeypatch):
    from routes import data
    seen = []

    def run(cmd, **kw):
        seen.append(cmd)
        return subprocess.CompletedProcess(cmd, 23, "", "rsync: permission denied\n")

    monkeypatch.setattr(data.subprocess, "run", run)
    why = data.rsync_offsite(["/a.db"], "backup@example.org:/srv", "/etc/x/my key")
    assert "23" in why and "permission denied" in why
    assert "-i '/etc/x/my key'" in seen[0][seen[0].index("-e") + 1] and "BatchMode=yes" in seen[0][seen[0].index("-e") + 1]
    monkeypatch.setattr(data.subprocess, "run", lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, "", ""))
    assert data.rsync_offsite(["/a.db"], "backup@example.org:/srv", "/k") == ""

    def boom(cmd, **kw):
        raise FileNotFoundError("rsync")

    monkeypatch.setattr(data.subprocess, "run", boom)
    assert "rsync" in data.rsync_offsite(["/a.db"], "h:/x", "/k")
    src = (ROOT / "app.py").read_text()
    assert "rsync_offsite" in src and "conf.SSH_KEY" in src.split("rsync_offsite, [")[1][:200] and "id_ed25519" not in src
