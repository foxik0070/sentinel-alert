"""Alert watching its own honeypot: events that cannot be delivered, and unusual silence.

- The web service's event socket is checked and reopened (split honeypot only).
- The honeypot's service says in a small file how long events have been waiting (it cannot connect anywhere else).
- Silence is reported only where the history shows a steady flow of events: a quiet or LAN-only instance never
  has one. Once reported, only a new event ends it.

Reported like Alert's other news: push notification, live log, and a finding in Sentinel (with the heartbeat).
"""
import asyncio
import json
import os
import sqlite3
import stat
from datetime import datetime, timedelta

import alerts
import conf
import honeypot_ipc
import texts

DB_PATH = os.path.join(conf.DATA_DIR, "alerts.db")
STATE_PATH = os.path.join(conf.DATA_DIR, "honeypot_watch.json")
STATUS_PATH = os.environ.get("SENTINEL_HONEYPOT_STATE") or "/run/sentinel-alert-honeypot-state/delivery.json"

INTERVAL = 60
STARTUP_QUIET = 600                     # after a start the honeypot may still be delivering what waited
STUCK_AFTER = 300
STATUS_MAX_AGE = 180
HISTORY_DAYS = 14
# Demo attacks made by an administrator carry both the marker and one of these addresses; an attacker who only
# sends the word "demo" is counted like anybody else.
DEMO_IPS = [
    "1.1.1.1", "8.8.8.8", "77.88.8.8", "114.114.114.114",
    "200.160.2.3", "196.10.10.10", "210.7.32.5", "203.0.113.45",
    "185.220.101.1", "45.155.205.233",
]
NOT_DEMO = "NOT (payload IS 'demo' AND src_ip IN (%s))" % ",".join(f"'{ip}'" for ip in DEMO_IPS)
MIN_HISTORY = timedelta(days=7)
MIN_PER_DAY = 20
MIN_SILENCE = timedelta(hours=2)
MAX_SILENCE = timedelta(hours=24)       # a threshold above this means the flow is too irregular to judge
GAP_FACTOR = 3


def _load() -> dict:
    try:
        with open(STATE_PATH) as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(state: dict) -> None:
    try:
        conf.write_data(STATE_PATH, json.dumps(state))
    except OSError as e:
        print(f"honeypot watch: state not saved: {e}")


def _say(queue, key: str, good: bool = False, **kw) -> None:
    alerts.notify(texts.t(key + "_title"), texts.t(key + "_body", **kw), critical=not good)
    print(f"honeypot watch: {texts.t(key + '_body', 'en', **kw)}", flush=True)
    if queue is not None:
        try:
            queue.put_nowait({"type": "log", "level": "good" if good else "warn", "source": "honeypot",
                              "ts": datetime.now().isoformat(), **texts.log_event(key + "_body", **kw)})
        except asyncio.QueueFull:
            pass


def _honeypot_status(now: datetime):
    """What the honeypot's service says: True = stuck, False = delivering, None = unknown.
    The file belongs to the process facing the internet: a plain small file with numbers, or nothing."""
    try:
        fd = os.open(STATUS_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            data = json.loads(os.read(fd, 4096))
        finally:
            os.close(fd)
        if not abs(now.timestamp() - float(data["ts"])) <= STATUS_MAX_AGE:
            return None
        return float(data["stuck_s"]) >= STUCK_AFTER
    except (OSError, ValueError, KeyError, TypeError, RecursionError, OverflowError):
        return None


def _where():
    """Rows of the attacks table that came through the honeypot (not the proxy's, not demo ones)."""
    names = list(honeypot_ipc._ports())
    return f"protocol IN ({','.join('?' * len(names))}) AND {NOT_DEMO}", names


def last_event():
    where, names = _where()
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        row = conn.execute(f"SELECT ts FROM attacks WHERE {where} ORDER BY ts DESC LIMIT 1", names).fetchone()
    finally:
        conn.close()
    return row[0] if row else None


def silence_threshold(last: str):
    """How long a silence after `last` is unusual here; None = the history does not allow to say."""
    where, names = _where()
    since = (datetime.fromisoformat(last) - timedelta(days=HISTORY_DAYS)).isoformat()
    conn = sqlite3.connect(DB_PATH, timeout=10)
    try:
        times = [datetime.fromisoformat(r[0]) for r in conn.execute(
            f"SELECT ts FROM attacks WHERE {where} AND ts >= ? AND ts <= ? ORDER BY ts", [*names, since, last])]
    finally:
        conn.close()
    if len(times) < 4:
        return None
    span = times[-1] - times[0]
    if span < MIN_HISTORY or len(times) < MIN_PER_DAY * span / timedelta(days=1):
        return None
    # The third longest pause: two earlier outages must not teach that outages are normal.
    pause = sorted((b - a for a, b in zip(times, times[1:])), reverse=True)[2]
    threshold = max(MIN_SILENCE, GAP_FACTOR * pause)
    return threshold if threshold <= MAX_SILENCE else None


async def tick(queue, now: datetime = None, silence: bool = True) -> None:
    now = now or datetime.now()
    state = _load()
    before = dict(state)

    if not conf.HONEYPOT_ENABLED:       # switched off: nothing to watch, an alarm from before ends
        if state.get("delivery") or state.get("silent_since"):
            state.update(delivery=False, silent_since=None, recovered="off")
            _save(state)
        return

    closed = False
    path = conf.HONEYPOT_SOCKET
    if path and not honeypot_ipc.listening(path):
        try:
            await honeypot_ipc.serve(honeypot_ipc.honeypot._broadcast_queue, path)
            _say(queue, "hp_reopened", good=True)
        except OSError as e:
            print(f"honeypot watch: the event socket cannot be opened: {e}", flush=True)
            closed = True

    # Without the split there is nothing to deliver: an alarm left from the split mode ends.
    stuck = False if not path else True if closed else _honeypot_status(now)
    if stuck and not state.get("delivery"):
        state["delivery"] = True
        _say(queue, "hp_delivery")
    elif stuck is False and state.get("delivery"):
        state["delivery"], state["recovered"] = False, "delivery"
        _say(queue, "hp_delivery_ok", good=True)

    if silence:
        try:
            last = await asyncio.to_thread(last_event)
            if last and state.get("silent_since"):
                if last > state["silent_since"]:
                    state["silent_since"], state["recovered"] = None, "silence"
                    _say(queue, "hp_silence_ok", good=True)
            elif last and not state.get("delivery") and now - datetime.fromisoformat(last) >= MIN_SILENCE:
                threshold = await asyncio.to_thread(silence_threshold, last)
                if threshold and now - datetime.fromisoformat(last) >= threshold:
                    state["silent_since"] = last
                    _say(queue, "hp_silence", since=last[:16].replace("T", " "))
        except (sqlite3.Error, ValueError) as e:
            print(f"honeypot watch: history not read: {e}", flush=True)

    if state != before:
        _save(state)


def finding():
    """Finding for Sentinel; None until something was reported at least once. The message stays the same while it lasts."""
    state = _load()
    if not state:
        return None
    base = {"plugin": "sentinel_alert_honeypot_watch", "check_name": "honeypot", "details": state}
    if state.get("delivery"):
        return {**base, "status": "active", "severity": "high", "message": texts.t("hp_delivery_body")}
    if state.get("silent_since"):
        since = state["silent_since"][:16].replace("T", " ")
        return {**base, "status": "active", "severity": "medium", "message": texts.t("hp_silence_body", since=since)}
    key = {"silence": "hp_silence_ok_body", "off": "hp_off_body"}.get(state.get("recovered"), "hp_delivery_ok_body")
    return {**base, "status": "ok", "message": texts.t(key)}


async def run(queue) -> None:
    started = asyncio.get_running_loop().time()
    while True:
        await asyncio.sleep(INTERVAL)
        try:
            await tick(queue, silence=asyncio.get_running_loop().time() - started >= STARTUP_QUIET)
        except Exception as e:                          # noqa: BLE001 - the watch must keep running
            print(f"honeypot watch: {e!r}", flush=True)
