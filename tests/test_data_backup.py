"""Backup of the small data files next to the database: settings, playbooks, service lists."""
import os
import stat
import tarfile

from routes import data


def _setup(tmp_path, monkeypatch):
    d = tmp_path / "data"
    d.mkdir()
    for name, body in (("settings.json", "{}"), ("playbooks.json", "[]"), ("services.json", "[]"), ("svc_settings.json", "{}"),
                       ("fsc_hosts.json", "{}"), ("ssh_host_key", "PRIVATE"), ("alerts.db", "x"), ("audit.log", "line")):
        (d / name).write_text(body)
    monkeypatch.setattr(data.conf, "DATA_DIR", str(d))
    monkeypatch.setattr(data, "BACKUP_DIR", str(tmp_path / "backups"))
    return d


def test_archive_has_the_data_files_and_not_the_key_or_database(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    path = data._make_data_backup()
    with tarfile.open(path) as t:
        names = set(t.getnames())
    assert {"settings.json", "playbooks.json", "services.json", "svc_settings.json", "fsc_hosts.json"} <= names
    assert not names & {"ssh_host_key", "alerts.db", "audit.log"}
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600


def test_missing_files_are_skipped(tmp_path, monkeypatch):
    d = _setup(tmp_path, monkeypatch)
    (d / "playbooks.json").unlink()
    with tarfile.open(data._make_data_backup()) as t:
        assert "playbooks.json" not in t.getnames()


def test_retention_keeps_the_newest(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    b = tmp_path / "backups"
    b.mkdir()
    for i in range(10):
        (b / f"alerts-data-2026010{i}-000000.tar.gz").write_text("x")
        (b / f"alerts-2026010{i}-000000.db").write_text("x")
    data._prune_backups(keep=7)
    left = sorted(os.listdir(b))
    assert len([f for f in left if f.endswith(".tar.gz")]) == 7 and len([f for f in left if f.endswith(".db")]) == 7
    assert "alerts-data-20260109-000000.tar.gz" in left and "alerts-data-20260100-000000.tar.gz" not in left


def test_a_good_backup_verifies(tmp_path, monkeypatch):
    d = _setup(tmp_path, monkeypatch)
    import sqlite3
    c = sqlite3.connect(str(d / "alerts.db"))
    c.execute("CREATE TABLE attacks (id INTEGER)")
    c.commit()
    c.close()
    monkeypatch.setattr(data, "DB_PATH", str(d / "alerts.db"))
    db, arc = data._make_db_backup(), data._make_data_backup()
    assert data.verify_and_record(db, arc) == []
    assert data.LAST_VERIFY["ok"] is True


def test_a_damaged_database_is_reported(tmp_path, monkeypatch):
    _setup(tmp_path, monkeypatch)
    bad = tmp_path / "alerts-20260101-000000.db"
    bad.write_bytes(b"not a database" * 100)
    problems = data.verify_and_record(str(bad))
    assert problems and "alerts-20260101-000000.db" in problems[0]
    assert data.LAST_VERIFY["ok"] is False


def test_an_archive_with_a_foreign_entry_or_broken_json_is_reported(tmp_path, monkeypatch):
    d = _setup(tmp_path, monkeypatch)
    (d / "settings.json").write_text("{broken")
    assert "settings.json" in " ".join(data.verify_and_record(data._make_data_backup()))
    import io
    foreign = tmp_path / "alerts-data-20260101-000000.tar.gz"
    with tarfile.open(foreign, "w:gz") as t:
        info = tarfile.TarInfo("../evil")
        info.size = 2
        t.addfile(info, io.BytesIO(b"{}"))
    assert "unexpected entry" in " ".join(data.verify_and_record(str(foreign)))


def test_the_finding_event_follows_the_result(tmp_path, monkeypatch):
    import bridge
    data.LAST_VERIFY.clear()
    assert bridge.backup_event() is None
    data.LAST_VERIFY.update({"ts": "t", "ok": False, "problems": ["x.db: broken"]})
    ev = bridge.backup_event()
    assert ev["status"] == "active" and ev["plugin"] == "sentinel_alert_backup" and "x.db: broken" in ev["message"]
    data.LAST_VERIFY.update({"ts": "t", "ok": True, "problems": []})
    assert bridge.backup_event()["status"] == "ok"
    data.LAST_VERIFY.clear()


def test_verifying_a_database_backup_leaves_no_sidecar_files(tmp_path):
    import sqlite3
    path = str(tmp_path / "alerts-20261221-040000.db")
    c = sqlite3.connect(path)
    c.execute("PRAGMA journal_mode=WAL")           # a backup of a WAL database keeps the WAL mode flag
    c.execute("CREATE TABLE t (a INTEGER)")
    c.commit()
    c.close()
    for ext in ("-wal", "-shm"):
        if os.path.exists(path + ext):
            os.remove(path + ext)
    assert data.verify_backup(path) is None
    assert not os.path.exists(path + "-wal") and not os.path.exists(path + "-shm")
