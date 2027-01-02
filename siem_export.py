"""Streaming attacks to OpenSearch / Elasticsearch via the _bulk API.

No external dependencies (urllib). Events are buffered and flushed in batches
in the background. Active only when [siem] url is configured.
"""
import base64
import json
import os
import queue
import threading
import urllib.error
import urllib.request

_cfg = {"url": "", "index": "sentinel-attacks", "user": "", "password": "", "verify_tls": True, "ca_bundle": ""}
_q: queue.Queue = queue.Queue(maxsize=10000)
_enabled = False


def configure(url="", index="sentinel-attacks", user="", password="", verify_tls=True, ca_bundle=""):
    global _enabled
    _cfg.update(url=url.rstrip("/"), index=index or "sentinel-attacks",
                user=user, password=password, verify_tls=verify_tls, ca_bundle=ca_bundle)
    _enabled = bool(url)


def push(event: dict):
    """Queues an event for sending (fire-and-forget, never blocks)."""
    if not _enabled:
        return
    try:
        _q.put_nowait(event)
    except queue.Full:
        pass


_batch: list = []          # taken from the queue and not yet accepted


def _queue_path() -> str:
    import conf
    return os.path.join(conf.DATA_DIR, "siem_queue.json")


def save_queue():
    """Events not yet accepted survive a restart."""
    if not _enabled:
        return
    import conf
    waiting = (list(_batch) + list(_q.queue))[-_q.maxsize:]
    try:
        if waiting:
            conf.write_data(_queue_path(), json.dumps(waiting, default=str))
        elif os.path.exists(_queue_path()):
            os.unlink(_queue_path())
    except (OSError, TypeError, ValueError) as e:
        print(f"siem_export: waiting events not saved: {e}")


def load_queue():
    try:
        with open(_queue_path(), encoding="utf-8") as f:
            events = json.load(f)
        os.unlink(_queue_path())
    except (OSError, ValueError):
        return
    for ev in events if isinstance(events, list) else []:
        push(ev)


def _headers():
    h = {"Content-Type": "application/x-ndjson"}
    if _cfg["user"]:
        tok = base64.b64encode(f"{_cfg['user']}:{_cfg['password']}".encode()).decode()
        h["Authorization"] = "Basic " + tok
    return h


def _flush(batch):
    # _bulk NDJSON: alternates an action line and a document
    lines = []
    for ev in batch:
        lines.append(json.dumps({"index": {"_index": _cfg["index"]}}))
        lines.append(json.dumps(ev, default=str))
    body = ("\n".join(lines) + "\n").encode()
    import tlsctx
    ctx = tlsctx.make(_cfg["verify_tls"], _cfg["ca_bundle"])
    req = urllib.request.Request(_cfg["url"] + "/_bulk", data=body,
                                 headers=_headers(), method="POST")
    with urllib.request.urlopen(req, timeout=15, context=ctx) as r:
        answer = r.read()
    return _refused(batch, answer)


def _refused(batch, answer):
    """_bulk answers 200 also when it refused single documents. Logs them; returns those to be sent again (429)."""
    try:
        data = json.loads(answer)
        if not data.get("errors"):
            return []
        results = [next(iter(item.values())) for item in data["items"]]
        failed = [(ev, res) for ev, res in zip(batch, results) if res.get("error")]
        again = [ev for ev, res in failed if res.get("status") == 429]
        print(f"siem_export: {len(failed)} of {len(batch)} events refused ({len(again)} to be sent again), "
              f"first: {str(failed[0][1]['error'])[:200]}")
        return again
    except (ValueError, LookupError, AttributeError, TypeError, StopIteration):
        return []


def _send_next(batch):
    """Sends `batch`, or the next one from the queue when it is empty. Returns what is to be sent again."""
    if not batch:
        try:
            batch = [_q.get(timeout=5)]
            while len(batch) < 500:
                batch.append(_q.get_nowait())
        except queue.Empty:
            pass
    if not batch:
        return []
    try:
        return _flush(batch) or []
    except urllib.error.HTTPError as e:
        print(f"siem_export: bulk flush failed: {e}")
        if 400 <= e.code < 500 and e.code not in (401, 403, 429):
            return []                       # this batch would be refused for ever
        return batch
    except Exception as e:
        print(f"siem_export: bulk flush failed: {e}")
        return batch


def _worker():
    import time
    global _batch
    batch = []                              # kept until the server takes it; the queue holds what comes meanwhile
    while True:
        batch = _batch = _send_next(batch)
        if batch:
            time.sleep(10)


def start(url="", index="sentinel-attacks", user="", password="", verify_tls=True, ca_bundle=""):
    configure(url, index, user, password, verify_tls, ca_bundle)
    if not _enabled:
        return
    load_queue()
    threading.Thread(target=_worker, daemon=True).start()
    print(f"siem_export: streaming to {_cfg['url']} index={_cfg['index']}")
