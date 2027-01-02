"""Database viewer, table export and backup routes."""

import backup
import backup_archive
import conf
import json as _json_mod
import os
import re
import shlex
import sqlite3
import subprocess
from fastapi import Body, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from datetime import datetime
from fastapi import APIRouter

from app_core import DB_PATH, _audit, _client_ip, _is_authed, _query


router = APIRouter()

EXPORT_LIMIT = 50000
_NEWEST_FIRST = {"devices": "last_seen", "active_users": "timestamp"}     # the others by their number
# the audit log says who did what (and which unblocks stay): it is read here, never changed
_READ_ONLY = {"audit_log"}

_DB_TABLES = {
    "attacks":      ("id",       ["id","ts","src_ip","dst_port","protocol","country","isp","lat","lon"]),
    "ban_history":  ("rowid",    ["rowid","ip","country","isp","timestamp","lat","lon","protocol"]),
    "devices":      ("mac",      ["mac","ip","hostname","vendor","first_seen","last_seen","is_online"]),
    "active_users": ("rowid",    ["rowid","username","ip","node","cluster","country","isp","timestamp"]),
    "audit_log":    ("id",       ["id","ts","ip","action","detail"]),
}


@router.get("/api/db/{table}")
def db_table(table: str, request: Request, limit: int = 500, offset: int = 0,
             q: str = "", sort_col: str = "", sort_dir: str = "desc", since: str = "", until: str = "",
             ip: str = "", country: str = "", port: str = "", protocol: str = ""):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    # typed user names end up here, and people type passwords into that field
    if table == "audit_log" and not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "admin required"}, 403)
    limit, offset = max(0, min(limit, EXPORT_LIMIT)), max(0, offset)      # SQLite reads -1 as no limit
    pk, cols = _DB_TABLES[table]
    col_list = ", ".join(cols)
    where = ""
    params: list = []
    if q:
        text_cols = [c for c in cols if c not in ("lat","lon","is_online","dst_port","id","rowid")]
        where = "WHERE " + " OR ".join(f"{c} LIKE ?" for c in text_cols)
        params = [f"%{q}%" for _ in text_cols]
    if table == "attacks":
        # narrowed by fields, each of them optional; `ip` is the beginning of the address
        more = [(c, v) for c, v in (("ts >= ?", since.replace(" ", "T")),
                                    ("ts <= ?", until.replace(" ", "T") + ("T23:59:59.999999" if len(until) == 10 else "")),
                                    ("src_ip LIKE ?", ip and ip + "%"), ("LOWER(country) = LOWER(?)", country),
                                    ("dst_port = ?", int(port) if port.isdigit() else ""), ("protocol = LOWER(?)", protocol))
                if (since if c == "ts >= ?" else until if c == "ts <= ?" else v) != ""]
        if more:
            where = "WHERE " + " AND ".join([c for c, _ in more] + ([f"({where[6:]})"] if where else []))
            params = [v for _, v in more] + params
    if sort_col and sort_col in cols:
        direction = "ASC" if sort_dir.lower() == "asc" else "DESC"
        order = f"ORDER BY {sort_col} {direction}"
    else:
        order = f"ORDER BY {pk} DESC"
    rows = _query(
        f"SELECT {col_list} FROM {table} {where} {order} LIMIT ? OFFSET ?",
        (*params, limit, offset)
    )
    total = _query(f"SELECT COUNT(*) AS n FROM {table} {where}", params)[0]["n"]
    return {"columns": cols, "rows": rows, "total": total, "pk": pk}


@router.delete("/api/db/{table}")
async def db_delete(table: str, request: Request, ids: list = Body(...)):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    if table in _READ_ONLY:
        return JSONResponse({"error": "this table is read-only"}, 403)
    pk, _ = _DB_TABLES[table]
    if not ids:
        return {"deleted": 0}
    placeholders = ",".join("?" * len(ids))
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # whole rows for the undo, also the columns the viewer does not show
    gone = [dict(r) for r in conn.execute(f"SELECT * FROM {table} WHERE {pk} IN ({placeholders})", ids)]
    cur = conn.execute(f"DELETE FROM {table} WHERE {pk} IN ({placeholders})", ids)
    conn.commit()
    deleted = cur.rowcount
    conn.close()
    _audit(_client_ip(request), "db_delete", f"{table} × {deleted}")
    return {"deleted": deleted, "rows": gone}


@router.post("/api/db/{table}/restore")
async def db_restore(table: str, request: Request, rows: list = Body(...)):
    """Undo deletion — reinserts previously deleted rows (allowed columns only)."""
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    if table in _READ_ONLY:
        return JSONResponse({"error": "this table is read-only"}, 403)
    if not rows:
        return {"restored": 0}
    conn = sqlite3.connect(DB_PATH)
    restored = 0
    try:
        insert_cols = [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]
        ph = ",".join("?" * len(insert_cols))
        for row in rows:
            if not isinstance(row, dict):
                continue
            vals = [row.get(c) for c in insert_cols]
            conn.execute(
                f"INSERT OR IGNORE INTO {table} ({','.join(insert_cols)}) VALUES ({ph})", vals)
            restored += 1
        conn.commit()
    except Exception as e:
        return JSONResponse({"restored": 0, "error": str(e)[:120]}, status_code=500)
    finally:
        conn.close()
    _audit(_client_ip(request), "db_restore", f"{table} × {restored}")
    return {"restored": restored}


@router.get("/api/export/{table}")
def export_table(table: str, request: Request, fmt: str = "csv", ip: str = ""):
    """Export attacks/ban_history/devices to CSV/JSON. `ip` filters attacks of the given IP."""
    if not _is_authed(request, allow_token=False):
        return JSONResponse({"error": "unauthorized"}, 401)
    if table not in _DB_TABLES:
        return JSONResponse({"error": "unknown table"}, 400)
    if table == "audit_log" and not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "forbidden"}, 403)      # who did what: administrators only, as in /api/db
    _, cols = _DB_TABLES[table]
    ip_col = {"attacks": "src_ip", "ban_history": "ip"}.get(table)
    where, params = "", []
    if ip and ip_col:
        where = f" WHERE {ip_col} = ?"
        params = [ip]
    order = _NEWEST_FIRST.get(table) or _DB_TABLES[table][0]
    rows = _query(f"SELECT {', '.join(cols)} FROM {table}{where} ORDER BY {order} DESC LIMIT ?",
                  (*params, EXPORT_LIMIT + 1))
    cut = len(rows) > EXPORT_LIMIT
    rows = rows[:EXPORT_LIMIT]
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"{table}{'-' + ip if ip else ''}-{stamp}{f'-truncated-newest-{EXPORT_LIMIT}' if cut else ''}"
    note = {"X-Truncated": str(EXPORT_LIMIT)} if cut else {}
    if fmt == "json":
        return Response(
            _json_mod.dumps(rows, indent=1, default=str),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{base}.json"', **note})
    if fmt == "cef" and table in ("attacks", "ban_history"):
        # ArcSight CEF for SIEM (Splunk/QRadar/ArcSight)
        lines = []
        def _head(v):                  # CEF: a header field escapes \ and |, a value \ and =
            return str(v).replace("\\", "\\\\").replace("|", "\\|").replace("\r", " ").replace("\n", " ")

        def _val(v):
            return str(v).replace("\\", "\\\\").replace("=", "\\=").replace("\r", " ").replace("\n", " ")
        for r in rows:
            sip = r.get("src_ip") or r.get("ip", "")
            proto = (r.get("protocol") or "attack").upper()
            lines.append(
                f"CEF:0|Sentinel|Alert|1.0|{_head(proto)}|Honeypot {_head(proto)} attack|5|"
                f"src={_val(sip)} dpt={_val(r.get('dst_port', 0))} "
                f"cs1Label=Country cs1={_val(r.get('country', ''))} "
                f"cs2Label=ISP cs2={_val(r.get('isp', ''))} rt={_val(r.get('ts') or r.get('timestamp', ''))}")
        return Response(
            "\n".join(lines) + "\n", media_type="text/plain",
            headers={"Content-Disposition": f'attachment; filename="{base}.cef"', **note})
    # CSV
    import csv, io
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader()
    w.writerows({k: "'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
                 for k, v in dict(r).items()} for r in rows)
    return Response(
        buf.getvalue(), media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{base}.csv"', **note})


BACKUP_DIR = conf.BACKUP_DIR or os.path.join(conf.DATA_DIR, "backups")


def _make_db_backup() -> str:
    """Consistent SQLite .backup into BACKUP_DIR. Returns the file path."""
    os.makedirs(BACKUP_DIR, mode=0o700, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = os.path.join(BACKUP_DIR, f"alerts-{stamp}.db")
    # the database holds tried passwords and sessions: readable by the service only
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT, 0o600)
    os.fchmod(fd, 0o600)
    os.close(fd)
    src = sqlite3.connect(DB_PATH)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return dest


def backup_failed(why: str) -> None:
    """Remembers that no backup could be written; Sentinel shows it as the backup finding."""
    LAST_VERIFY.clear()
    LAST_VERIFY.update({"ts": datetime.now().isoformat(timespec="seconds"), "ok": False, "not_written": True,
                        "problems": [why]})
    print(f"[!] backup not written: {why}", flush=True)


def rsync_offsite(paths: list, target: str, key: str) -> str:
    """Copies the backups to `target` over SSH with `key`. Returns "" on success, else why it failed (never raises)."""
    ssh = f"ssh -i {shlex.quote(key)} -o BatchMode=yes -o StrictHostKeyChecking=accept-new"
    try:
        r = subprocess.run(["rsync", "-a", "-e", ssh, *paths, target], capture_output=True, text=True, timeout=120)
    except (OSError, subprocess.SubprocessError) as e:
        return f"{type(e).__name__}: {str(e)[:120]}"
    return "" if r.returncode == 0 else f"exit {r.returncode}: {r.stderr.strip()[-160:]}"


# Small files next to the database that hold the settings made in the interface; the SSH host key, the log and the
# database itself are not part of this archive (the database has its own backup, the key is a secret).
_DATA_FILES = ("settings.json", "playbooks.json", "services.json", "svc_settings.json", "fsc_hosts.json", "fsc_notified.json",
               "net_settings.json", "topology.json", "topo.json", "watchlist.json",
               "never_block.json")


def _make_data_backup() -> str:
    """tar.gz of the settings files next to the database (mode 600). Returns the file path."""
    import tarfile
    os.makedirs(BACKUP_DIR, exist_ok=True)
    dest = os.path.join(BACKUP_DIR, f"alerts-data-{datetime.now():%Y%m%d-%H%M%S}.tar.gz")
    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as raw, tarfile.open(fileobj=raw, mode="w:gz") as t:
        for name in _DATA_FILES:
            p = os.path.join(conf.DATA_DIR, name)
            if os.path.isfile(p):
                t.add(p, arcname=name)
    return dest


def make_backups() -> list:
    """The nightly backup: one encrypted archive when a key is set, else the two plain files. Returns the paths."""
    if conf.BACKUP_PUBLIC_KEY:
        return [backup_archive.quietly(backup.make, BACKUP_DIR)]
    return [_make_db_backup(), _make_data_backup()]


# Result of the last check of the nightly backup (kept in memory; empty until the first backup after the start).
LAST_VERIFY: dict = {}


def verify_backup(path: str):
    """Opens a backup the way a restore would. Returns None when it is usable, else a short reason (never raises)."""
    try:
        if path.endswith(".age"):
            return backup.problem(path)
        if path.endswith(".db"):
            c = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)   # immutable: no -shm/-wal files left next to the backup
            try:
                res = c.execute("PRAGMA integrity_check").fetchone()[0]
                if res != "ok":
                    return f"database integrity check says: {str(res)[:80]}"
                if not c.execute("SELECT COUNT(*) FROM sqlite_master WHERE type='table'").fetchone()[0]:
                    return "database has no tables"
            finally:
                c.close()
            return None
        import tarfile
        with tarfile.open(path) as t:
            members = t.getmembers()
            if not members:
                return "archive is empty"
            for m in members:
                if m.name not in _DATA_FILES or not m.isfile():
                    return f"unexpected entry {m.name[:40]}"
                try:
                    _json_mod.loads(t.extractfile(m).read())
                except ValueError:
                    return f"{m.name} is not valid JSON"
        return None
    except Exception as e:                              # noqa: BLE001 - any failure means the backup cannot be used
        return f"{type(e).__name__}: {str(e)[:80]}"


def verify_and_record(*paths: str):
    """Checks the given backups, remembers the result for the status and the finding. Returns the problems found."""
    problems = []
    for p in paths:
        why = verify_backup(p)
        if why:
            problems.append(f"{os.path.basename(p)}: {why}")
    LAST_VERIFY.clear()
    LAST_VERIFY.update({"ts": datetime.now().isoformat(timespec="seconds"), "ok": not problems, "problems": problems})
    return problems


def _prune_backups(keep: int = 7) -> None:
    """Keeps the newest `keep` database backups and the newest `keep` data archives. An encrypted archive counts as both, so
    the plain ones from before the key go one by one, as they always did."""
    for name in (r"alerts-\d{8}-\d{6}\.db", r"alerts-data-\d{8}-\d{6}\.tar\.gz"):
        # only the names written here: the directory may be shared with other programs
        files = sorted((f for f in os.listdir(BACKUP_DIR) if re.fullmatch(name + "|" + backup.NAME, f)),
                       key=lambda f: re.search(r"\d{8}-\d{6}", f)[0])
        for old in files[:-keep]:
            os.remove(os.path.join(BACKUP_DIR, old))
            if old.endswith(".age") and os.path.exists(backup_archive.side_file(os.path.join(BACKUP_DIR, old))):
                os.remove(backup_archive.side_file(os.path.join(BACKUP_DIR, old)))


@router.post("/api/backup")
def backup_download(request: Request):
    """Creates and downloads a consistent DB backup (SQLite .backup), or the whole encrypted archive when a key is set."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        path = make_backups()[0] if conf.BACKUP_PUBLIC_KEY else _make_db_backup()
    except (OSError, sqlite3.Error, ValueError) as e:
        return JSONResponse({"error": conf.dir_problem(BACKUP_DIR) or str(e)[:200]}, 500)
    _audit(_client_ip(request), "db_backup", os.path.basename(path))
    return FileResponse(path, media_type="application/octet-stream",
                        filename=os.path.basename(path))


@router.get("/api/backup/state")
def backup_state(request: Request):
    """Are the backups encrypted, for which key, and what is missing in the newest one."""
    if not _is_authed(request, allow_token=False, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    return {"encryption": backup.encryption(), "newest": backup.newest(BACKUP_DIR) if conf.BACKUP_PUBLIC_KEY else None}
