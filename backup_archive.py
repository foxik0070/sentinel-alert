"""The archive of a backup: which files go in, how it is written, checked and put back. No configuration is read here.

A .tar.gz whose first member is manifest.json (checksum, place, owner and mode of every file, and what is NOT in the
archive and why), encrypted as a whole for a public key when there is one (age_file.py). Next to the archive lies
`<archive>.json` with what the window shows and what can be checked without the private key.

The archive says for every file only a place ("etc", "data", ...) and a path inside it. Where a place is on this machine
is decided by the restoring side: an archive can be made by anybody who knows the public key, so it must not choose where
root writes. What lay elsewhere is put into a directory of its own, for a person.

The same file is in Sentinel Commander and in Sentinel Alert.
"""
import errno
import grp
import gzip
import hashlib
import io
import json
import logging
import os
import pwd
import re
import shutil
import sqlite3
import stat
import tarfile
import tempfile
import threading
import time
from datetime import datetime, timezone

try:
    from . import age_file
except ImportError:                             # Alert keeps its modules side by side
    import age_file

logger = logging.getLogger("sentinel.backup")
FORMAT = 2
MANIFEST = "manifest.json"
MAX_FILE = 64 << 20                             # a larger file beside the databases is named, not stored
MAX_MANIFEST = 16 << 20
MARGIN = 64 << 20
LEVEL = 3                                       # the default 9 takes three times the processor time and saves a few per cent
NICE = 15
# Copies that somebody or a package left beside the real file, and what a restore itself put aside.
OLD_COPY = re.compile(r"(\.pre-restore(-[\d_]+)?|\.restoring|\.bak\S*|\.old|\.orig|\.save|\.sw[op]|~|\.rpm(save|new|orig)|\.dpkg-\w+|\.ucf-\w+)$")


class BackupError(Exception):
    """`code` is for the interface, the text for the log and the command line."""
    def __init__(self, code, text):
        super().__init__(text)
        self.code = code


def quietly(work, *args, **kwargs):
    """Runs the work in a thread of its own with the lowest priority for the processor. The nice value of a thread cannot be
    raised back without rights, so the thread of the caller is not touched."""
    box = {}

    def run():
        try:
            os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), NICE)
        except OSError:
            pass
        try:
            box["result"] = work(*args, **kwargs)
        except BaseException as e:              # noqa: BLE001 - handed over to the caller
            box["error"] = e

    t = threading.Thread(target=run, name="Backup", daemon=True)
    t.start()
    t.join()
    if "error" in box:
        raise box["error"]
    return box["result"]


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# ── what goes in ────────────────────────────────────────────────────────
def _name(lookup, number):
    try:
        return lookup(number)[0]
    except (KeyError, OverflowError):
        return str(number)


def _rights(st):
    return {"mode": "%04o" % stat.S_IMODE(st.st_mode), "owner": _name(pwd.getpwuid, st.st_uid), "group": _name(grp.getgrgid, st.st_gid)}


def _has_acl(fd):
    try:
        return "system.posix_acl_access" in os.listxattr(fd)
    except OSError:
        return False


class Collection:
    """Private copies of the files in `work`, with what is known about them, and the list of what is not there.
    `plain`: names allowed into an archive that is not encrypted; any other file is only listed, None = everything may go in."""
    def __init__(self, work, plain=None):
        self.plain, self.work, self.files, self.info, self.dirs, self.missing, self.left_out = plain, work, [], {}, {}, [], []
        self._seen = set()

    def without(self, path, why, detail=""):
        if not any(m["path"] == str(path) for m in self.missing):
            self.missing.append({"path": str(path), "why": why, **({"detail": detail} if detail else {})})

    def database(self, arc, src, place, path):
        """A consistent copy of a database that is in use."""
        copy = os.path.join(self.work, "%d.db" % len(self.files))
        os.close(os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
        s, d = sqlite3.connect(src, timeout=60), sqlite3.connect(copy)
        try:
            s.backup(d)
        finally:
            d.close()
            s.close()
        self._add(arc, copy, src, os.stat(src), place, path)

    def _add(self, arc, copy, src, st, place, path, acl=False):
        self._seen.add(os.path.realpath(src))
        self.files.append((arc, copy))
        self.info[arc] = {"place": place, "path": path, "size": os.path.getsize(copy), **_rights(st), **({"acl": True} if acl else {})}

    def file(self, arc, src, place, path, follow=False):
        """One file. `follow`: the configuration names it, so a link on the way is meant (certificates)."""
        src = str(src)
        if os.path.realpath(src) in self._seen or arc in self.info:
            return
        try:
            fd = os.open(src, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC | (0 if follow else os.O_NOFOLLOW))
        except OSError as e:
            self.without(src, "link" if e.errno == errno.ELOOP else "absent" if e.errno == errno.ENOENT else "denied",
                         "" if e.errno in (errno.EACCES, errno.EPERM, errno.ELOOP, errno.ENOENT) else e.strerror or "")
            return
        with os.fdopen(fd, "rb") as f:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                return                                       # a socket or a pipe: made again by whoever uses it
            if self.plain is not None and arc not in self.plain:
                self.without(src, "plain")
                return
            if st.st_size > MAX_FILE:
                self.without(src, "large", "%d MB" % (st.st_size >> 20))
                return
            copy = os.path.join(self.work, "%d.file" % len(self.files))
            secret, tail = False, b""
            with open(os.open(copy, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
                for data in iter(lambda: f.read(1 << 20), b""):
                    secret = secret or age_file.holds_private_key(tail + data)
                    tail = data[-100:]
                    out.write(data)
            if secret:                                       # never into the backup it opens, and not on this machine at all
                os.unlink(copy)
                self.without(src, "private_key")
                return
            self._add(arc, copy, src, st, place, path, _has_acl(fd))

    def tree(self, place, root, skip=(), never=()):
        """Every file under a directory, without the directories `never` (that of the backups themselves). `skip`: [(pattern of the path inside, why)]; why None = not worth a word."""
        root = str(root)
        if not os.path.isdir(root):
            return

        def refused(e):
            self.without(e.filename, "denied" if e.errno in (errno.EACCES, errno.EPERM) else "absent")

        def skipped(rel, full):
            for pattern, why in ((OLD_COPY, "old_copy"), *skip):
                if pattern.search(rel):
                    if why and not any(x["path"] == full for x in self.left_out):
                        self.left_out.append({"path": full, "why": why})
                    return True
            return False

        self.dirs[place + "/"] = _rights(os.stat(root))
        for here, dirs, names in os.walk(root, onerror=refused):
            inside = os.path.relpath(here, root)
            inside = "" if inside == "." else inside + "/"
            for d in sorted(dirs):
                full = os.path.join(here, d)
                if os.path.realpath(full) in never:
                    pass
                elif os.path.islink(full):
                    self.without(full, "link")
                elif not skipped(inside + d + "/", full):
                    self.dirs["%s/%s" % (place, inside + d)] = _rights(os.lstat(full))
                    continue
                dirs.remove(d)
            dirs.sort()
            for n in sorted(names):
                if not skipped(inside + n, os.path.join(here, n)):
                    self.file("%s/%s%s" % (place, inside, n), os.path.join(here, n), place, inside + n)

    def outside(self, path):
        """A file that the configuration names and that lies elsewhere: stored, but put back only beside."""
        path = os.path.abspath(str(path))
        self.file("outside" + path, path, "outside", path[1:], follow=True)


def check_databases(files):
    """{name: what is wrong} of the copies, before they are closed into an archive that cannot be read here any more."""
    bad = {}
    for arc, path in files:
        if arc.endswith(".db"):
            try:
                c = sqlite3.connect("file:%s?mode=ro&immutable=1" % path, uri=True)
                try:
                    r = c.execute("PRAGMA quick_check").fetchone()[0]
                finally:
                    c.close()
            except sqlite3.Error as e:
                r = str(e)
            if r != "ok":
                bad[arc] = str(r)[:200]
    return bad


# ── writing ─────────────────────────────────────────────────────────────
def _sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class _Counted:
    def __init__(self, raw):
        self.raw, self.sha, self.size = raw, hashlib.sha256(), 0

    def write(self, data):
        self.raw.write(data)
        self.sha.update(data)
        self.size += len(data)
        return len(data)

    def flush(self):
        self.raw.flush()


def write(dest, got, component, version, public=None):
    """Writes the archive under its final name only when it is whole and on the disk. -> what the file beside it says."""
    notes = {"missing": got.missing, "left_out": got.left_out}
    manifest = {"format": FORMAT, "component": component, "version": version, "created": now(),
                "files": {arc: _sha(p) for arc, p in got.files}, "info": got.info, "dirs": got.dirs, **notes}
    bad = check_databases(got.files) if public else {}
    part = dest + ".part"
    try:
        with open(os.open(part, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "wb") as raw:
            out = _Counted(raw)
            box = age_file.Writer(out, public) if public else out
            with gzip.GzipFile(filename="", fileobj=box, mode="wb", compresslevel=LEVEL) as gz, \
                    tarfile.open(fileobj=gz, mode="w|") as tar:
                blob = json.dumps(manifest, indent=1).encode()
                _member(tar, MANIFEST, len(blob), io.BytesIO(blob))
                for arc, p in got.files:
                    with open(p, "rb") as f:
                        _member(tar, arc, os.path.getsize(p), f)
            if public:
                box.close()
            raw.flush()
            os.fsync(raw.fileno())
        side = {"format": FORMAT, "component": component, "version": version, "created": manifest["created"],
                "sha256": out.sha.hexdigest(), "size": out.size, "key": age_file.fingerprint(public) if public else "",
                "files": len(got.files), "bad": bad, **notes}
        _write_side(dest, side)
        os.replace(part, dest)
    except BaseException:
        for p in (part, side_file(dest)):
            try:
                os.unlink(p)
            except OSError:
                pass
        raise
    return side


def _member(tar, name, size, f):
    ti = tarfile.TarInfo(name)
    ti.size, ti.mtime, ti.mode = size, int(time.time()), 0o600      # private when unpacked by hand too
    tar.addfile(ti, f)


def side_file(path):
    return path + ".json"


def _write_side(path, data):
    with open(os.open(side_file(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600), "w") as f:
        json.dump(data, f)


def side(path):
    """What was noted when the archive was made; {} for an older or a foreign one."""
    try:
        with open(side_file(path)) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


# ── reading ─────────────────────────────────────────────────────────────
def is_encrypted(path):
    with open(path, "rb") as f:
        return f.read(len(age_file.INTRO)) == age_file.INTRO


def _safe(name):
    return bool(name) and not name.startswith("/") and "\0" not in name and all(p not in ("", ".", "..") for p in name.split("/"))


class _Open:
    """The archive as one pass of members; on leaving it everything up to its very end was read and verified."""
    def __init__(self, path, keys):
        self.raw = open(path, "rb")
        try:
            if is_encrypted(path):
                if not keys:
                    raise BackupError("needs_key", "the backup is encrypted: its private key is needed (--identity FILE)")
                self.body = age_file.Reader(self.raw, keys)
            else:
                self.body = self.raw
            self.gz = gzip.GzipFile(fileobj=self.body, mode="rb")
            self.tar = tarfile.open(fileobj=self.gz, mode="r|")
        except BaseException:
            self.raw.close()
            raise

    def __enter__(self):
        return self.tar

    def __exit__(self, kind, *_):
        try:
            if kind is None:                    # tarfile stops at its own end mark; the CRC and the last chunk come later
                while self.gz.read(1 << 20):
                    pass
                while self.body.read(1 << 20):
                    pass
        finally:
            self.tar.close()
            self.raw.close()


def _read_manifest(tar):
    m = tar.next()
    if m is None or m.name != MANIFEST or not m.isreg() or m.size > MAX_MANIFEST:
        raise BackupError("foreign", "not a Sentinel backup")
    try:
        data = json.loads(tar.extractfile(m).read())
        files = data["files"]
        info = data.setdefault("info", {})
        if not isinstance(files, dict) or not all(_safe(n) and isinstance(v, str) for n, v in files.items()) or not isinstance(info, dict) \
                or not all(isinstance(i, dict) and isinstance(i.get("size"), int) and _safe(i.get("path")) for i in info.values()):
            raise ValueError
    except (ValueError, KeyError, TypeError, AttributeError):
        raise BackupError("foreign", "not a Sentinel backup") from None
    return data


def manifest_of(path, keys=()):
    """The manifest alone (the first member), without checking the rest."""
    a = _Open(path, keys)
    try:
        return _read_manifest(a.tar)
    finally:
        a.tar.close()
        a.raw.close()


def size_of(path, keys=()):
    """How much the archive takes when it is unpacked. Older archives do not say: they are read through once."""
    m = manifest_of(path, keys)
    if m["info"]:
        return sum(i["size"] for i in m["info"].values())
    with _Open(path, keys) as tar:
        return sum(x.size for x in tar)


def unpack(path, into, keys=()):
    """Unpacks into an own empty directory and checks everything: the encryption, the CRC, the checksum of every file and the
    databases. -> (manifest, [{name, ok, detail}], {name: file}). Raises when the archive cannot be read to its end."""
    results, where = [], {}
    with _Open(path, keys) as tar:
        manifest = _read_manifest(tar)
        for m in iter(tar.next, None):          # `for m in tar` would start again with the manifest
            if m.name not in manifest["files"] or m.name in where or not m.isreg():
                raise BackupError("foreign", "not a Sentinel backup")
            out = where[m.name] = os.path.join(into, "%d%s" % (len(where), ".db" if m.name.endswith(".db") else ""))
            h = hashlib.sha256()
            src = tar.extractfile(m)
            with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    h.update(chunk)
                    f.write(chunk)
            ok = h.hexdigest() == manifest["files"][m.name]
            results.append({"name": m.name, "ok": ok, "detail": "ok" if ok else "checksum differs"})
    for r in results:
        if r["ok"] and r["name"].endswith(".db"):
            c = sqlite3.connect(where[r["name"]])
            try:
                said = c.execute("PRAGMA integrity_check").fetchone()[0]
            except sqlite3.DatabaseError as e:
                said = str(e)
            finally:
                c.close()
            r.update(ok=said == "ok", detail=said)
    results += [{"name": n, "ok": False, "detail": "missing"} for n in manifest["files"] if n not in where]
    return manifest, results, where


def work_dir(path, need):
    """Where the archive can be unpacked for the check: /tmp when it is large enough, else next to the archive."""
    here = os.path.dirname(os.path.abspath(path))
    for d in (tempfile.gettempdir(), here):
        if os.access(d, os.W_OK) and shutil.disk_usage(d).free > need + MARGIN:
            return d
    raise OSError("not checked: %d MB of free space are needed to unpack it, in %s or %s" % (need >> 20, tempfile.gettempdir(), here))


def verify(path, keys=(), room=work_dir):
    """Checks the archive without touching the live data. -> {ok, version, created, files, encrypted, key, not_verified}
    `not_verified` lists what could not be told without the private key (the interface has words for it)."""
    res = {"ok": False, "version": "", "created": "", "files": [], "encrypted": False, "key": "", "not_verified": []}
    try:
        res["encrypted"] = is_encrypted(path)
        noted = side(path)
        res["key"] = str(noted.get("key") or "")
        if res["encrypted"] and not keys:
            age_file.look(path)
            res["not_verified"] = ["contents"]
            if not noted.get("sha256"):
                res["not_verified"].append("changes")
            else:
                res["version"], res["created"] = noted.get("version", ""), noted.get("created", "")
                res["count"] = noted.get("files", 0)
                if _sha(path) != noted["sha256"]:
                    raise BackupError("changed", "the file has changed since it was made")
                if noted.get("bad"):
                    res["files"] = [{"name": n, "ok": False, "detail": d} for n, d in noted["bad"].items()]
                    return res
            res["ok"] = True
            return res
        with tempfile.TemporaryDirectory(dir=room(path, size_of(path, keys))) as tmp:
            manifest, res["files"], _ = unpack(path, tmp, keys)
        res["version"], res["created"] = manifest.get("version", ""), manifest.get("created", "")
        res["count"] = len(res["files"])
        res["missing"], res["left_out"] = manifest.get("missing", []), manifest.get("left_out", [])
        res["ok"] = bool(res["files"]) and all(f["ok"] for f in res["files"])
    except Exception as e:                      # noqa: BLE001 - whatever it is, the archive cannot be used
        res["error"] = str(e) or type(e).__name__
    return res


# ── putting back ────────────────────────────────────────────────────────
def in_use(path):
    """Does another process hold this file open? Root sees all processes, anybody else their own."""
    try:
        want = os.stat(path)
    except OSError:
        return None
    for pid in os.listdir("/proc"):
        if pid.isdigit() and int(pid) != os.getpid():
            try:
                for fd in os.scandir("/proc/%s/fd" % pid):
                    try:
                        st = os.stat(fd.path)
                    except OSError:
                        continue
                    if (st.st_dev, st.st_ino) == (want.st_dev, want.st_ino):
                        return int(pid)
            except OSError:
                continue
    return None


def _ids(info, allowed):
    """(uid, gid) named in the archive when this machine knows them and they belong to Sentinel, else None for each."""
    out = []
    for name, lookup in ((info.get("owner"), pwd.getpwnam), (info.get("group"), grp.getgrnam)):
        try:
            out.append(lookup(name)[2] if name in allowed else None)
        except (KeyError, TypeError):
            out.append(None)
    return out


def _mode(info, default):
    try:
        return int(info["mode"], 8) & 0o775         # never writable by everybody, never setuid
    except (KeyError, TypeError, ValueError):
        return default


def _no_links(root, rel):
    """No directory between the place and the file may be a link: root would write wherever its owner points it."""
    here = root
    for part in rel.split("/")[:-1]:
        here = os.path.join(here, part)
        if os.path.islink(here) or (os.path.lexists(here) and not os.path.isdir(here)):
            raise BackupError("link", "%s is not a plain directory, nothing was restored" % here)


class Plan:
    """What the component knows about this machine.
    places: {place: directory}; beside: where the files from elsewhere are put; accounts: names that may own a file."""
    def __init__(self, component, places, beside, accounts):
        self.component, self.places, self.beside, self.accounts = component, places, beside, set(accounts) | {"root"}


def restore(path, plan, keys=(), only=None, prepare=None):
    """Unpacks, checks everything, writes every file beside its target and only then renames them all; an error on the way
    takes the renamed ones back. Replaced files stay as *.pre-restore. `only(arc)`: which files; `prepare(manifest, where)`:
    the component's word before anything is written. -> {restored, aside, missing, left_out, notes}"""
    size = size_of(path, keys)
    stage_in = next((d for d in plan.places.values() if os.path.isdir(d)), None) or os.path.dirname(plan.beside)
    os.makedirs(stage_in, exist_ok=True)
    if shutil.disk_usage(stage_in).free < size + MARGIN:
        raise BackupError("space", "%d MB of free space are needed in %s, nothing was restored" % ((size + MARGIN) >> 20, stage_in))
    with tempfile.TemporaryDirectory(prefix=".restore-", dir=stage_in) as stage:
        manifest, results, where = unpack(path, stage, keys)
        bad = ["%s: %s" % (r["name"], r["detail"]) for r in results if not r["ok"]]
        if bad or not results:
            raise BackupError("bad", "the backup does not verify, nothing was restored: %s" % (", ".join(bad) or "it is empty"))
        if manifest.get("component", plan.component) != plan.component:
            raise BackupError("component", "this is a backup of %s, not of %s" % (manifest["component"], plan.component))
        if prepare:
            prepare(manifest, where)
        return _put(plan, manifest, where, only)


def _put(plan, manifest, where, only):
    root = os.geteuid() == 0
    jobs, notes, aside, done, made = [], [], [], [], []
    for arc, info in manifest["info"].items():
        if arc not in where or (only and not only(arc)):
            continue
        base = plan.places.get(info.get("place"))
        if base is None:
            base = plan.beside
            aside.append("%s -> /%s" % (os.path.join(base, info["path"]), info["path"]))
        _no_links(base, info["path"])
        jobs.append((arc, info, base, os.path.join(base, info["path"])))
    if len({j[3] for j in jobs}) != len(jobs):
        raise BackupError("foreign", "two files of the backup have the same place, nothing was restored")
    kept = ".pre-restore"
    if any(os.path.lexists(j[3] + kept) for j in jobs):     # the first restore keeps the original; a second one must not replace it
        kept += "-" + datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    def give(f, info, fallback, default):
        """Owner and mode of a file or a directory that was just made and is not in its place yet."""
        if root:
            uid, gid = _ids(info, plan.accounts)
            os.chown(f, fallback.st_uid if uid is None else uid, fallback.st_gid if gid is None else gid, follow_symlinks=False)
        os.chmod(f, _mode(info, default))

    try:
        for arc, info, base, dest in jobs:
            _make_dirs(plan, manifest, base, info, give, made)
            temp = dest + ".restoring"
            if os.path.lexists(temp):
                os.unlink(temp)
            done.append(["temp", temp])
            try:
                os.rename(where[arc], temp)
            except OSError as e:
                if e.errno != errno.EXDEV:
                    raise
                with open(where[arc], "rb") as src, open(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb") as f:
                    shutil.copyfileobj(src, f, 1 << 20)
            old = os.lstat(dest) if os.path.isfile(dest) and not os.path.islink(dest) else None
            if arc.endswith(".db"):                             # the owner it has here, else that of the directory
                info = {}
            give(temp, info, old or os.stat(os.path.dirname(dest)), 0o600)
            fd = os.open(temp, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            if info.get("acl"):
                notes.append({"path": dest, "why": "acl"})
        for arc, info, base, dest in jobs:
            for ext in ("", "-wal", "-shm") if arc.endswith(".db") else ("",):
                if os.path.lexists(dest + ext):
                    os.rename(dest + ext, dest + ext + kept)
                    done.append(["kept", dest + ext + kept, dest + ext])
            os.rename(dest + ".restoring", dest)
            done.append(["new", dest])
    except BaseException:
        for what, a, *b in reversed(done):
            try:
                os.rename(a, b[0]) if what == "kept" else os.unlink(a)
            except OSError:
                pass
        for d in reversed(made):
            try:
                os.rmdir(d)
            except OSError:
                pass
        raise
    for d in {os.path.dirname(j[3]) for j in jobs}:
        fd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    return {"restored": [j[3] for j in jobs], "aside": aside, "missing": manifest.get("missing", []), "left_out": manifest.get("left_out", []),
            "notes": notes, "kept": kept if any(d[0] == "kept" for d in done) else ""}


def _make_dirs(plan, manifest, base, info, give, made):
    rights = manifest.get("dirs") if isinstance(manifest.get("dirs"), dict) else {}
    if not os.path.isdir(base):
        os.makedirs(base, 0o700)
        made.append(base)
        if base != plan.beside:
            give(base, rights.get("%s/" % info.get("place")) or {}, os.stat(os.path.dirname(base)), 0o750)
    here, inside = base, ""
    for part in info["path"].split("/")[:-1]:
        here, inside = os.path.join(here, part), (inside + "/" + part).lstrip("/")
        if not os.path.isdir(here):
            os.mkdir(here, 0o700)
            made.append(here)
            if base != plan.beside:
                give(here, rights.get("%s/%s" % (info.get("place"), inside)) or {}, os.stat(os.path.dirname(here)), 0o750)
