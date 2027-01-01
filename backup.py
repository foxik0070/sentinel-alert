"""Backups of Alert. Without `[db] backup_public_key` two plain files are made every night as before: a copy of the database and
an archive of the settings files. With it one archive encrypted for that key (age_file.py, backup_archive.py) that holds
everything the service can read and a new machine needs: the database, its data directory, the configuration, TLS and SSH
keys. The private key stays with the owner; a backup that cannot be encrypted is not made at all.

Restoring is a command, with the service stopped: backup_cli.py.
"""
import configparser
import os
import pwd
import re
import shutil
import tempfile
import threading
import time
from datetime import datetime

import age_file
import backup_archive
import conf

COMPONENT = "sentinel-alert"
NAME = r"alerts-\d{8}-\d{6}\.[0-9a-f]{16}\.tar\.gz\.age"
BESIDE = "restored-outside"
PACKAGED = "/var/lib/sentinel-alert"
HONEYPOT_KEY = "/var/lib/sentinel-alert-honeypot/ssh_host_key"
DROP_INS = ("/etc/systemd/system/sentinel-alert.service.d", "/etc/systemd/system/sentinel-alert-honeypot.service.d")
_lock = threading.Lock()


def public_key():
    """The key backups are encrypted for, None when none is set. Raises AgeError for something that is not one."""
    return age_file.recipient(conf.BACKUP_PUBLIC_KEY) if conf.BACKUP_PUBLIC_KEY else None


def encryption():
    """For the settings window: {on, key, error}."""
    try:
        k = public_key()
        return {"on": bool(k), "key": age_file.fingerprint(k) if k else "", "error": ""}
    except age_file.AgeError as e:
        return {"on": True, "key": "", "error": e.code}


def _db():
    return os.path.join(conf.DATA_DIR, "alerts.db")


def _skip():
    """What the data directory holds and a backup does not: (pattern, why); None = stored another way or a passing file."""
    return [(re.compile(p), why) for p, why in (
        (r"\.mmdb$", "download"), (r"^%s/" % BESIDE, "old_copy"),
        (r"^(backups|tmp[a-z0-9_]{8}|\.restore-[a-z0-9_]{8})/|^alerts.*\.db(-wal|-shm|-journal)?$|^alerts-\d{8}-|^\.new-", None))]


def _named_in_config():
    named = [conf.SSL_CERT, conf.SSL_KEY, conf.LDAP_CA_CERT, conf.SENTINEL_CA, conf.SIEM_CA_BUNDLE, conf.MIKROTIK_SSH_KEY,
             conf.SSH_KEY if os.path.lexists(conf.SSH_KEY) else ""]
    for d in (os.path.join(os.path.dirname(conf.CONF_PATH), COMPONENT), *DROP_INS):
        for here, _, names in os.walk(d):
            named += [os.path.join(here, n) for n in sorted(names)]
    try:
        os.lstat(HONEYPOT_KEY)
        named.append(HONEYPOT_KEY)
    except FileNotFoundError:
        pass
    except OSError:                             # it belongs to the account of the trap: named as missing
        named.append(HONEYPOT_KEY)
    return [os.path.abspath(p) for p in named if p]


def _clean_leftovers():
    """Work directories of a backup that was killed: readable copies nobody else deletes. Only what is surely ours and has not
    been touched for hours."""
    for n in os.listdir(conf.DATA_DIR):
        p = os.path.join(conf.DATA_DIR, n)
        if re.fullmatch(r"tmp[a-z0-9_]{8}", n) and os.path.isdir(p) and not os.path.islink(p) and time.time() - os.lstat(p).st_mtime > 6 * 3600:
            inside = os.listdir(p)
            if inside and all(re.fullmatch(r"\d+\.(db(-journal|-wal|-shm)?|file)", i) for i in inside):
                shutil.rmtree(p, ignore_errors=True)


def make(directory):
    """Writes the encrypted archive. -> its path"""
    public = public_key()
    with _lock:
        os.makedirs(directory, exist_ok=True)
        _clean_leftovers()
        dest = os.path.join(directory, "alerts-%s.%s.tar.gz.age" % (datetime.now().strftime("%Y%m%d-%H%M%S"), age_file.fingerprint(public)))
        # the readable copies are made next to the database, never in `directory`, which may be a disk of another machine
        with tempfile.TemporaryDirectory(dir=conf.DATA_DIR) as work:
            got = backup_archive.Collection(work)
            got.database("alerts.db", _db(), "data", "alerts.db")
            if os.path.lexists(conf.CONF_PATH):
                got.file("etc/" + os.path.basename(conf.CONF_PATH), conf.CONF_PATH, "etc", os.path.basename(conf.CONF_PATH), follow=True)
            got.tree("data", conf.DATA_DIR, _skip(), {os.path.realpath(directory)})
            etc = os.path.dirname(os.path.abspath(conf.CONF_PATH)) + os.sep
            for path in _named_in_config():
                if path.startswith(etc):
                    got.file("etc/" + path[len(etc):], path, "etc", path[len(etc):], follow=True)
                else:
                    got.outside(path)
            backup_archive.write(dest, got, COMPONENT, conf.VERSION, public)
    return dest


def newest(directory):
    """What the newest encrypted archive holds and what it does not, None when there is none."""
    try:
        names = sorted(n for n in os.listdir(directory) if re.fullmatch(NAME, n))
    except OSError:
        return None
    noted = backup_archive.side(os.path.join(directory, names[-1])) if names else {}
    return {"name": names[-1], "files": noted.get("files"), "missing": noted.get("missing", []), "left_out": noted.get("left_out", [])} if names else None


def problem(path, keys=()):
    """None when the archive is usable as far as it can be told, else a short reason."""
    r = backup_archive.verify(path, keys)
    if r["ok"]:
        return None
    return r.get("error") or ", ".join("%s: %s" % (f["name"], f["detail"]) for f in r["files"] if not f["ok"]) or "it is empty"


def _data_dir(plan, where):
    """The data directory is named by the restored configuration. Root writes there only when it is the usual one, the one
    used here now, or a directory that already belongs to the service."""
    c = configparser.ConfigParser(interpolation=None)
    try:
        c.read(where["etc/" + os.path.basename(conf.CONF_PATH)])
        wanted = c.get("paths", "data_dir", fallback="").strip()
    except (KeyError, configparser.Error, UnicodeDecodeError):
        return
    if not wanted.startswith("/") or os.path.normpath(wanted) == os.path.normpath(plan.places["data"]):
        return
    try:
        ours = os.stat(wanted).st_uid == pwd.getpwnam(COMPONENT).pw_uid and not os.path.islink(wanted)
    except (OSError, KeyError):
        ours = False
    if not (ours or os.geteuid() or os.path.normpath(wanted) == PACKAGED):
        raise backup_archive.BackupError("data_dir", "the restored configuration keeps its data in %s: make that directory first and give it "
                                         "to the user %s, nothing was restored" % (wanted, COMPONENT))
    plan.places["data"] = wanted


def restore(path, keys=(), replace=False, databases_only=False):
    """Restores everything (or the database alone) with the service stopped. -> see backup_archive.restore"""
    pid = backup_archive.in_use(_db())
    if pid:
        raise backup_archive.BackupError("running", "the process %d has the database open: stop the service first, nothing was restored" % pid)
    there = [p for p in (_db(), *(() if databases_only else (conf.CONF_PATH,))) if os.path.exists(p)]
    if there and not replace:
        raise backup_archive.BackupError("exists", "Alert is already set up here (%s): add --replace to overwrite it, the replaced files stay "
                                         "as *.pre-restore. Nothing was restored" % ", ".join(there))
    plan = backup_archive.Plan(COMPONENT, {"data": conf.DATA_DIR, "etc": os.path.dirname(os.path.abspath(conf.CONF_PATH))},
                               os.path.join(conf.DATA_DIR, BESIDE), (COMPONENT, "sentinel-alert-honeypot", "sentinel-commander"))
    return backup_archive.restore(path, plan, keys, (lambda arc: arc.endswith(".db")) if databases_only else None,
                                  None if databases_only else lambda manifest, where: _data_dir(plan, where))
