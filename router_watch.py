"""Alert watching its own blocking on the router: a lost SSH key, a refused login or refused commands used to show
only in the journal while attackers were no longer blocked.

Watched while automatic blocking is on and Alert pushes over SSH. Reported after FAIL_AFTER of continuous failure and again on recovery, like
honeypot_watch.py: push notification, live log and a finding in Sentinel (with the heartbeat).

A router that fetches its list itself (/feed/router) is watched by the same loop: a key that has been used and
then stays unused for SILENT_AFTER of watching is reported; it is back after SILENT_AFTER of regular requests.
"""
import asyncio
import json
import os
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta

import alerts
import conf
import feed
import mikrotik
import texts

STATE_PATH = os.path.join(conf.DATA_DIR, "router_watch.json")
INTERVAL = 60
FAIL_AFTER = timedelta(minutes=10)
BLOCK_FAILURES = 3

_failing_since = None

# The list of /feed/router as last built: (blocks, how many the router can be given). Set by routes/feed.py.
list_size = None
FULL_STATE_PATH = os.path.join(conf.DATA_DIR, "router_full_watch.json")

PULL_STATE_PATH = os.path.join(conf.DATA_DIR, "router_pull_watch.json")
ALERTS_DB = os.path.join(conf.DATA_DIR, "alerts.db")
SILENT_AFTER = 600              # seconds; the router asks every minute
FRESH = 180
# token id -> what this process has seen of it. Changes of `last_used` are timed with the monotonic clock: a restart
# of Alert, a clock step or summer time never make a router look silent.
_pull_seen: dict = {}


def _load(path: str = None) -> dict:
    try:
        with open(path or STATE_PATH) as f:
            state = json.load(f)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(state: dict, path: str = None) -> None:
    try:
        conf.write_data(path or STATE_PATH, json.dumps(state))
    except OSError as e:
        print(f"router watch: state not saved: {e}")


def _say(queue, key: str, good: bool = False, **kw) -> None:
    alerts.notify(texts.t(key + "_title"), texts.t(key + "_body", **kw), critical="_ok" not in key)
    print(f"router watch: {texts.t(key + '_body', 'en', **kw)}", flush=True)
    if queue is not None:
        try:
            queue.put_nowait({"type": "log", "level": "good" if good else "warn", "source": "mikrotik",
                              "ts": datetime.now().isoformat(), **texts.log_event(key + "_body", **kw)})
        except asyncio.QueueFull:
            pass


def _check(state: dict):
    """(cause, error): cause "key" / "connect" / "block" = failing, "" = works, None = cannot tell yet."""
    data = mikrotik.data_store
    if not data["connected"] and data["last_error"]:
        # An unreadable key alone is no failure: ssh may still log in with a default identity or one from ssh_config.
        if not mikrotik.key_readable():
            return "key", "SSH key missing or not readable; " + data["last_error"]
        return "connect", data["last_error"]
    if (mikrotik.block_failures or 0) >= BLOCK_FAILURES:
        return "block", mikrotik.block_error
    # Refused commands are only disproved by a block that went through.
    if not data["connected"] or (state.get("cause") == "block" and mikrotik.block_failures != 0):
        return None, ""
    return "", ""


def tick(queue, now: datetime = None) -> None:
    global _failing_since
    now = now or datetime.now()
    state = _load()
    if not (conf.MIKROTIK_HOST and conf.MIKROTIK_PUSH and conf.MIKROTIK_AUTO_BLOCK and conf.MODE_TYPE == "home"):
        _failing_since = None
        if state.get("active"):
            off = "off" if conf.MIKROTIK_PUSH else "push_off"
            _save({"active": False, "off": off})
            _say(queue, "rt_" + off, good=True)
        return
    cause, error = _check(state)
    if cause:
        _failing_since = _failing_since or now
        if not state.get("active") and now - _failing_since >= FAIL_AFTER:
            _save({"active": True, "cause": cause, "error": error[:200]})
            _say(queue, "rt_" + cause)
    elif cause == "":
        _failing_since = None
        if state.get("active"):
            _save({"active": False})
            _say(queue, "rt_ok", good=True)


def finding():
    """Finding for Sentinel; None until something was reported at least once."""
    state = _load()
    if not state:
        return None
    base = {"plugin": "sentinel_alert_router_watch", "check_name": "router", "details": state}
    if state.get("active") and state.get("cause") in ("key", "connect", "block"):
        return {**base, "status": "active", "severity": "high", "message": texts.t(f"rt_{state['cause']}_body")}
    off = state.get("off")                          # True: written by 2026.12.077 and older
    key = "rt_push_off" if off == "push_off" else "rt_off" if off else "rt_ok"
    return {**base, "status": "ok", "message": texts.t(key + "_body")}


def _router_keys() -> dict:
    """Active router keys that have been used at least once."""
    with closing(sqlite3.connect(ALERTS_DB, timeout=10)) as conn:
        return {str(t["id"]): t for t in feed.list_tokens(conn)
                if t["scope"] == "router" and not t["revoked"] and t["last_used"]}


def pull_tick(queue, now: float = None) -> None:
    now = time.monotonic() if now is None else now
    state = _load(PULL_STATE_PATH)
    before = json.dumps(state, sort_keys=True)
    silent = state.get("silent") or {}
    keys = _router_keys() if conf.FEED_ROUTER else {}
    for k in [k for k in _pull_seen if k not in keys]:
        del _pull_seen[k]
    for k in [k for k in silent if k not in keys]:          # revoked, or /feed/router switched off
        state["ended"] = {"name": silent.pop(k)["name"], "key": "rp_off"}
        _say(queue, "rp_off", good=True, name=state["ended"]["name"])
    for k, t in keys.items():
        seen = _pull_seen.setdefault(k, {"used": t["last_used"], "at": now, "asked": False, "back": None})
        if t["last_used"] != seen["used"]:
            seen.update(used=t["last_used"], at=now, asked=True)
        quiet = now - seen["at"]
        if k not in silent:
            if quiet >= SILENT_AFTER:
                seen["back"] = None
                silent[k] = {"name": t["name"], "since": t["last_used"][:16].replace("T", " ")}
                _say(queue, "rp_silent", **silent[k])
        elif not (seen["asked"] and quiet <= FRESH):
            seen["back"] = None
        elif seen["back"] is None:
            seen["back"] = now
        elif now - seen["back"] >= SILENT_AFTER:
            state["ended"] = {"name": silent.pop(k)["name"], "key": "rp_ok"}
            _say(queue, "rp_ok", good=True, name=state["ended"]["name"])
    if silent or "silent" in state:
        state["silent"] = silent
    if json.dumps(state, sort_keys=True) != before:
        _save(state, PULL_STATE_PATH)


def pull_finding():
    """Finding for Sentinel; None until a router was reported at least once."""
    state = _load(PULL_STATE_PATH)
    if not state:
        return None
    base = {"plugin": "sentinel_alert_router_pull", "check_name": "router_pull", "details": state}
    silent = list((state.get("silent") or {}).values())
    if silent:
        return {**base, "status": "active", "severity": "medium" if conf.MIKROTIK_PUSH else "high",
                "message": texts.t("rp_silent_body", name=", ".join(s["name"] for s in silent),
                                   since=min(s["since"] for s in silent))}
    ended = state.get("ended") or {"key": "rp_ok", "name": ""}
    return {**base, "status": "ok", "message": texts.t(ended["key"] + "_body", name=ended["name"])}


def full_tick(queue) -> None:
    """More blocks than the router can fetch: the oldest ones are not blocked there although Alert lists them."""
    state = _load(FULL_STATE_PATH)
    n, limit = list_size or (0, 0)
    if conf.FEED_ROUTER and list_size is None:
        return                                  # nobody has asked for the list since the start
    if conf.FEED_ROUTER and n > limit:
        if not state.get("active"):
            _say(queue, "rf_full", n=n, limit=limit)
        if state != {"active": True, "n": n, "limit": limit}:
            _save({"active": True, "n": n, "limit": limit}, FULL_STATE_PATH)
    elif state.get("active"):
        _save({"active": False}, FULL_STATE_PATH)
        _say(queue, "rf_ok", good=True)


def full_finding():
    """Finding for Sentinel; None until the list was too long at least once."""
    state = _load(FULL_STATE_PATH)
    if not state:
        return None
    base = {"plugin": "sentinel_alert_router_full", "check_name": "router_full", "details": state}
    if state.get("active"):
        return {**base, "status": "active", "severity": "medium" if conf.MIKROTIK_PUSH else "high",
                "message": texts.t("rf_full_body", n=state["n"], limit=state["limit"])}
    return {**base, "status": "ok", "message": texts.t("rf_ok_body")}


async def run(queue) -> None:
    while True:
        await asyncio.sleep(INTERVAL)
        for watch in (tick, pull_tick, full_tick):
            try:
                watch(queue)
            except Exception as e:                      # noqa: BLE001 - the watch must keep running
                print(f"router watch: {e!r}", flush=True)
