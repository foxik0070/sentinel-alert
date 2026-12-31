import os
import sqlite3
import conf as _conf

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(_conf.DATA_DIR, "alerts.db")


def _ensure_column(cur, table, col, ddl):
    cur.execute(f"PRAGMA table_info({table})")
    if col not in {r[1] for r in cur.fetchall()}:
        cur.execute(f"ALTER TABLE {table} ADD COLUMN {col} {ddl}")


def init():
    why = _conf.dir_problem(os.path.dirname(DB_PATH))
    if why:
        raise SystemExit(f"[!] data directory: {why}")
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.execute("PRAGMA journal_mode=WAL")
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            mac        TEXT PRIMARY KEY,
            ip         TEXT,
            hostname   TEXT,
            vendor     TEXT,
            first_seen DATETIME,
            last_seen  DATETIME,
            is_online  INTEGER DEFAULT 0
        )
    """)
    _ensure_column(cur, "devices", "ports", "TEXT")
    _ensure_column(cur, "devices", "ports_checked_at", "DATETIME")
    _ensure_column(cur, "devices", "ports_seen", "TEXT")      # every port ever found open: one that flaps is not new

    cur.execute("""
        CREATE TABLE IF NOT EXISTS ban_history (
            ip        TEXT,
            country   TEXT,
            lat       REAL,
            lon       REAL,
            isp       TEXT,
            timestamp DATETIME
        )
    """)
    _ensure_column(cur, "ban_history", "protocol", "TEXT")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS attacks (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            ts         DATETIME,
            src_ip     TEXT,
            dst_port   INTEGER,
            protocol   TEXT,
            payload    TEXT,
            country    TEXT,
            lat        REAL,
            lon        REAL,
            isp        TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS feed_tokens (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            name       TEXT,
            note       TEXT,
            token_hash TEXT UNIQUE,
            created    TEXT,
            revoked    TEXT,
            last_used  TEXT,
            downloads  INTEGER DEFAULT 0
        )
    """)
    _ensure_column(cur, "feed_tokens", "scope", "TEXT DEFAULT 'list'")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_attacks_ts ON attacks(ts)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_attacks_src ON attacks(src_ip)")
    # The decoy game: moves of one SSH session (see FakeShell.moves_entry), reports of a used decoy token
    cur.execute("CREATE TABLE IF NOT EXISTS maze_moves (ts TEXT, src_ip TEXT, moves TEXT)")
    cur.execute("CREATE INDEX IF NOT EXISTS idx_maze_moves ON maze_moves(src_ip, ts)")
    cur.execute("CREATE TABLE IF NOT EXISTS decoy_tokens (ts TEXT, src_ip TEXT)")
    # The web maze: one row per source, `ts` = last seen, `counter` = the honeypot's own count of its requests
    cur.execute("CREATE TABLE IF NOT EXISTS webmaze (ip TEXT PRIMARY KEY, ts TEXT, first TEXT, depth INTEGER, "
                "requests INTEGER, counter INTEGER, services TEXT, linked TEXT, attack_id INTEGER)")

    # Blocks that wait for the end of [honeypot] web_maze_hold: they survive a restart
    cur.execute("CREATE TABLE IF NOT EXISTS held_blocks (ip TEXT, comment TEXT, timeout TEXT, due REAL, "
                "PRIMARY KEY (ip, comment))")

    cur.execute("""
        CREATE TABLE IF NOT EXISTS active_users (
            username  TEXT,
            ip        TEXT,
            node      TEXT,
            cluster   TEXT,
            country   TEXT,
            lat       REAL,
            lon       REAL,
            isp       TEXT,
            timestamp TEXT
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS service_checks (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            service_id  TEXT NOT NULL,
            ts          INTEGER NOT NULL,
            status      TEXT NOT NULL,
            response_ms INTEGER,
            message     TEXT
        )
    """)
    cur.execute("CREATE INDEX IF NOT EXISTS idx_sc_sid_ts ON service_checks(service_id, ts)")

    conn.commit()
    conn.close()
    print(f"DB initialized at {DB_PATH}")


if __name__ == "__main__":
    init()
