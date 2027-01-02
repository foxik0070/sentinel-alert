"""A wave of attacks must stay cheap: recording it has a ceiling of CPU time and memory, and loses nothing."""
import asyncio
import sqlite3
import threading
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor

import pytest

import honeypot

EVENTS = 300
CPU_SECONDS = 10          # generous: several times what a small CI runner needs
MEMORY_MB = 30


@pytest.fixture
def db(tmp_path, monkeypatch):
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(db_init, "DB_PATH", db)
    monkeypatch.setattr(honeypot, "DB_PATH", db)
    db_init.init()

    async def forward(event):
        pass

    monkeypatch.setattr(honeypot.bridge, "forward", forward)
    monkeypatch.setattr(honeypot, "_forward", None)
    return db


def test_fifty_writes_at_once_behind_a_busy_database_lose_nothing(db, monkeypatch):
    monkeypatch.setattr(honeypot, "_broadcast_queue", None)
    other = sqlite3.connect(db, check_same_thread=False)
    other.execute("BEGIN IMMEDIATE")            # e.g. the nightly VACUUM or a slow card: longer than SQLite's 5 s
    release = threading.Timer(7, other.rollback)

    async def wave():
        with ThreadPoolExecutor(50) as pool:
            asyncio.get_running_loop().set_default_executor(pool)
            release.start()
            await asyncio.gather(*(honeypot._record("telnet", 23, "192.0.2.%d" % i, "x", "") for i in range(50)))

    try:
        asyncio.run(wave())
    finally:
        release.join()
        other.close()
    assert _stored_attacks(db) == 50


def _stored_attacks(db):
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT COUNT(*) FROM attacks").fetchone()[0]
    finally:
        conn.close()


def test_a_wave_of_attacks(db, monkeypatch):
    async def wave():
        queue = asyncio.Queue(maxsize=500)          # nobody reads: a full queue must not stop the recording
        monkeypatch.setattr(honeypot, "_broadcast_queue", queue)
        for start in range(0, EVENTS, 8):      # as many at once as the executor of a small machine runs
            await asyncio.gather(*(honeypot._record("telnet", 23, "192.0.2.%d" % (i % 250), "x" * 2000, "user:pw~x")
                                   for i in range(start, min(start + 8, EVENTS))))

    tracemalloc.start()
    began = time.process_time()
    try:
        asyncio.run(wave())
        used, peak = time.process_time() - began, tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert _stored_attacks(db) == EVENTS
    assert used < CPU_SECONDS, f"{used:.1f} s of CPU for {EVENTS} events"
    assert peak < MEMORY_MB * 1024 * 1024, f"{peak / 1e6:.1f} MB"
