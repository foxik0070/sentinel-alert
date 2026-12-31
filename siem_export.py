"""Streaming attacks to OpenSearch / Elasticsearch via the _bulk API.

No external dependencies (urllib). Events are buffered and flushed in batches
in the background. Active only when [siem] url is configured.
"""
import base64
import json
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
    urllib.request.urlopen(req, timeout=15, context=ctx).close()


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
        _flush(batch)
    except urllib.error.HTTPError as e:
        print(f"siem_export: bulk flush failed: {e}")
        if 400 <= e.code < 500 and e.code not in (401, 403, 429):
            return []                       # this batch would be refused for ever
        return batch
    except Exception as e:
        print(f"siem_export: bulk flush failed: {e}")
        return batch
    return []


def _worker():
    import time
    batch = []                              # kept until the server takes it; the queue holds what comes meanwhile
    while True:
        batch = _send_next(batch)
        if batch:
            time.sleep(10)


def start(url="", index="sentinel-attacks", user="", password="", verify_tls=True, ca_bundle=""):
    configure(url, index, user, password, verify_tls, ca_bundle)
    if not _enabled:
        return
    threading.Thread(target=_worker, daemon=True).start()
    print(f"siem_export: streaming to {_cfg['url']} index={_cfg['index']}")
