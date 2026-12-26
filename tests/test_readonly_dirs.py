"""A configured directory the service cannot write (ProtectSystem=strict in the packaged unit) is reported clearly."""
import errno

import pytest

import bridge
import conf
import db_init
from routes import data


def _read_only(monkeypatch):
    def refuse(*a, **kw):
        raise OSError(errno.EROFS, "Read-only file system")
    monkeypatch.setattr(conf.tempfile, "TemporaryFile", refuse)


def test_a_writable_or_missing_directory_is_no_problem_and_is_not_created(tmp_path):
    assert conf.dir_problem(str(tmp_path)) is None
    assert conf.dir_problem(str(tmp_path / "a" / "b")) is None
    assert not (tmp_path / "a").exists()


def test_a_read_only_directory_names_the_drop_in(tmp_path, monkeypatch):
    _read_only(monkeypatch)
    why = conf.dir_problem(str(tmp_path / "backups"))
    assert "systemctl edit sentinel-alert" in why and f"ReadWritePaths={tmp_path / 'backups'}" in why


def test_read_only_data_directory_stops_the_start_with_the_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(db_init, "DB_PATH", str(tmp_path / "alerts.db"))
    _read_only(monkeypatch)
    with pytest.raises(SystemExit, match="read-only"):
        db_init.init()


def test_a_backup_that_could_not_be_written_is_a_finding(monkeypatch):
    monkeypatch.setattr(data, "LAST_VERIFY", {})
    data.backup_failed("/mnt/backup is read-only for this service")
    ev = bridge.backup_event()
    assert ev["status"] == "active" and ev["message"].startswith("Alert backup was not written: /mnt/backup")
