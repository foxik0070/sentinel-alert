"""Encrypted backups of Alert: what is in them, damage, no plain copy by mistake, retention, the whole restore."""
import errno
import os
import sqlite3
import subprocess
import time

import pytest
from fastapi.testclient import TestClient

import age_file
import backup
import backup_archive
import backup_cli
import conf
from routes import data


@pytest.fixture
def site(tmp_path, monkeypatch):
    private, public = age_file.new_identity()

    def use(name):
        root = tmp_path / name
        monkeypatch.setattr(conf, "DATA_DIR", str(root / "data"))
        monkeypatch.setattr(conf, "CONF_PATH", str(root / "etc" / "sentinel-alert.conf"))
        monkeypatch.setattr(data, "DB_PATH", str(root / "data" / "alerts.db"))
        return root / "data", root / "etc"

    d, etc = use("old")
    for x in (d / "reports", etc / "sentinel-alert"):
        x.mkdir(parents=True)
    for path, text, mode in ((etc / "sentinel-alert.conf", "[db]\nretention_days = 9\n", 0o640), (etc / "web.key", "tls~key", 0o640),
                             (etc / "sentinel-alert" / "id_ed25519", "ssh~key", 0o600), (d / "settings.json", "{}", 0o600),
                             (d / "net_settings.json", '{"devices": {}}', 0o600), (d / "ssh_host_key", "trap~key", 0o600),
                             (d / "GeoLite2-City.mmdb", "big", 0o644), (tmp_path / "ca.pem", "ca", 0o644)):
        path.write_text(text)
        path.chmod(mode)
    c = sqlite3.connect(str(d / "alerts.db"))
    c.execute("CREATE TABLE attacks (id INTEGER, ip TEXT)")
    c.executemany("INSERT INTO attacks VALUES (?, ?)", [(i, "198.51.100.%d" % (i % 250)) for i in range(3000)])
    c.commit()
    c.close()
    for name, value in (("SSL_KEY", str(etc / "web.key")), ("SSL_CERT", str(etc / "gone.crt")), ("LDAP_CA_CERT", str(tmp_path / "ca.pem")),
                        ("SENTINEL_CA", None), ("SIEM_CA_BUNDLE", ""), ("MIKROTIK_SSH_KEY", ""), ("SSH_KEY", str(etc / "sentinel-alert" / "id_ed25519")),
                        ("BACKUP_PUBLIC_KEY", public)):
        monkeypatch.setattr(conf, name, value)
    monkeypatch.setattr(backup, "DROP_INS", ())
    monkeypatch.setattr(backup, "HONEYPOT_KEY", str(tmp_path / "none"))
    monkeypatch.setattr(data, "BACKUP_DIR", str(tmp_path / "backups"))

    class Site:
        pass
    s = Site()
    s.private, s.public, s.keys, s.use, s.tmp, s.data, s.etc = private, public, age_file.identities(private), use, tmp_path, d, etc
    return s


def attacks():
    c = sqlite3.connect(data.DB_PATH)
    try:
        return c.execute("SELECT * FROM attacks ORDER BY id").fetchall()
    finally:
        c.close()


def test_one_archive_with_everything_and_nothing_readable(site):
    paths = data.make_backups()
    assert len(paths) == 1 and age_file.fingerprint(site.public) in paths[0] and os.stat(paths[0]).st_mode & 0o777 == 0o600
    m = backup_archive.manifest_of(paths[0], site.keys)
    assert set(m["files"]) == {"alerts.db", "etc/sentinel-alert.conf", "etc/web.key", "etc/sentinel-alert/id_ed25519", "data/settings.json",
                               "data/net_settings.json", "data/ssh_host_key", "outside" + str(site.tmp / "ca.pem")}
    new = backup.newest(data.BACKUP_DIR)
    assert new["missing"] == [{"path": str(site.etc / "gone.crt"), "why": "absent"}] and new["left_out"][0]["why"] == "download"
    assert b"198.51.100" not in open(paths[0], "rb").read()
    assert not [n for n in os.listdir(site.data) if n.startswith("tmp")]
    assert data.verify_and_record(*paths) == []


def test_damage_and_a_wrong_key_are_reported(site):
    path = data.make_backups()[0]
    assert "another key" in backup.problem(path, age_file.identities(age_file.new_identity()[0]))
    blob = bytearray(open(path, "rb").read())
    blob[-50] ^= 1
    open(path, "wb").write(bytes(blob))
    assert "changed" in data.verify_and_record(path)[0]
    assert "damaged" in backup.problem(path, site.keys)


@pytest.mark.parametrize("wrong", ["age1nonsense", "PRIVATE"])
def test_a_wrong_key_makes_no_backup_at_all(site, monkeypatch, wrong):
    monkeypatch.setattr(conf, "BACKUP_PUBLIC_KEY", site.private if wrong == "PRIVATE" else wrong)
    with pytest.raises(ValueError) as e:
        data.make_backups()
    assert not os.path.isdir(data.BACKUP_DIR) or os.listdir(data.BACKUP_DIR) == []
    assert site.private not in str(e.value) and backup.encryption()["error"]


def test_a_full_disk_leaves_nothing(site, monkeypatch):
    def full(*a):
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(backup_archive._Counted, "write", full)
    with pytest.raises(OSError):
        data.make_backups()
    assert os.listdir(data.BACKUP_DIR) == [] and not [n for n in os.listdir(site.data) if n.startswith("tmp")]


def test_plain_copies_from_before_the_key_go_by_the_retention(site):
    b = site.tmp / "backups"
    b.mkdir()
    for i in range(1, 8):
        (b / f"alerts-2026010{i}-040000.db").write_text("x")
        (b / f"alerts-data-2026010{i}-040000.tar.gz").write_text("x")
    data.make_backups()
    data._prune_backups(7)
    left = os.listdir(b)
    assert len([n for n in left if n.endswith(".db")]) == 6 and len([n for n in left if n.startswith("alerts-data-")]) == 6
    assert "alerts-20260101-040000.db" not in left and len([n for n in left if n.endswith(".age")]) == 1


def test_leftovers_of_a_killed_backup_go_and_nothing_else(site):
    old = time.time() - 7 * 3600
    for name, inside in (("tmpabcd1234", "0.db"), ("tmpabcd1235", "photo.jpg")):
        (site.data / name).mkdir()
        (site.data / name / inside).write_text("x")
        os.utime(site.data / name, (old, old))
    data.make_backups()
    assert not (site.data / "tmpabcd1234").exists() and (site.data / "tmpabcd1235").exists()


def test_the_whole_restore_on_an_empty_machine(site):
    want, path = attacks(), data.make_backups()[0]
    d, etc = site.use("new")
    r = backup.restore(path, site.keys)
    assert attacks() == want and (d / "net_settings.json").read_text() == '{"devices": {}}'
    assert (etc / "sentinel-alert.conf").read_text().startswith("[db]") and (etc / "sentinel-alert.conf").stat().st_mode & 0o777 == 0o640
    assert (etc / "sentinel-alert" / "id_ed25519").read_text() == "ssh~key" and (etc / "web.key").read_text() == "tls~key"
    assert len(r["aside"]) == 1 and [x["why"] for x in r["missing"]] == ["absent"]
    with pytest.raises(backup_archive.BackupError) as e:
        backup.restore(path, site.keys)
    assert e.value.code == "exists"
    assert backup.restore(path, site.keys, replace=True)["kept"] == ".pre-restore"


def test_nothing_is_restored_from_a_bad_archive_or_under_a_running_service(site):
    path = data.make_backups()[0]
    p = subprocess.Popen(["sleep", "60"], stdin=open(data.DB_PATH, "rb"))
    try:
        with pytest.raises(backup_archive.BackupError) as e:
            backup.restore(path, site.keys, replace=True)
        assert e.value.code == "running"
    finally:
        p.kill()
        p.wait()
    blob = open(path, "rb").read()
    open(path, "wb").write(blob[:-30])
    d, etc = site.use("new")
    with pytest.raises((backup_archive.BackupError, age_file.AgeError)):
        backup.restore(path, site.keys)
    assert not etc.exists() and (not d.exists() or os.listdir(d) == [])


def test_the_commands(site, capsys):
    out = site.tmp / "vault.txt"
    assert backup_cli.main(["--new-key"]) == 1                                            # not a terminal: it would end in a log
    assert backup_cli.main(["--new-key", "--key-file", str(out)]) == 0
    text = (site.etc / "sentinel-alert.conf").read_text()
    assert text.startswith("[db]\nbackup_public_key = age1") and text.endswith("\nretention_days = 9\n")
    assert "SECRET" not in capsys.readouterr().out + text and out.stat().st_mode & 0o777 == 0o600
    path = data.make_backups()[0]
    out.write_text(site.private + "\n")
    assert backup_cli.main(["--check", path, "--identity", str(out)]) == 0
    assert "The backup is good." in capsys.readouterr().out


@pytest.mark.parametrize("before, after", [("[a]\nx = 1\n", "[a]\nx = 1\n\n[db]\nbackup_public_key = K\n"),
                                           ("[db]\nbackup_public_key =\nk = 1\n[z]\n", "[db]\nbackup_public_key = K\nk = 1\n[z]\n")])
def test_the_key_is_put_into_the_configuration(before, after):
    assert backup_cli.with_key(before, "K") == after


def test_the_state_is_for_administrators_only():
    import app
    assert TestClient(app.app).get("/api/backup/state").status_code == 401
