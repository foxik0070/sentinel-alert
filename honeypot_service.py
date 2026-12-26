"""The honeypot as a service of its own: only the internet-facing listeners.

It runs as the user `sentinel-alert-honeypot`, which has no SSH key, no token, no database and no configuration but the
[honeypot] section. Finished sessions are sent to the web service (honeypot_ipc.py) over a unix socket; while that one
is away they wait in memory.
"""
import asyncio
import json
import os
import signal
import time
from collections import deque

import conf
import honeypot
import honeypot_ipc

BUFFER = 2000
STATUS_EVERY = 30
STUCK_AFTER = 300
EXIT_DISABLED = 78      # the unit counts it as success and does not restart on it


class Sender:
    def __init__(self, path: str):
        self.path = path
        self.waiting = deque(maxlen=BUFFER)     # the oldest is forgotten first
        self.wake = asyncio.Event()
        self.since = None       # since when something has been waiting without any delivery
        self.lost = 0

    def status(self) -> dict:
        return {"ts": time.time(), "stuck_s": int(time.monotonic() - self.since) if self.since is not None else 0,
                "waiting": len(self.waiting), "lost": self.lost}

    def put(self, message: dict) -> None:
        if self.since is None:
            self.since = time.monotonic()
        if len(self.waiting) == self.waiting.maxlen:
            self.lost += 1
        self.waiting.append(json.dumps(message).encode() + b"\n")
        self.wake.set()

    async def run(self):
        writer = reader = None
        while True:
            if not self.waiting:
                self.wake.clear()
                await self.wake.wait()
                continue
            try:
                if writer is None or reader.at_eof() or writer.is_closing():
                    reader, writer = await asyncio.open_unix_connection(self.path)
                line = self.waiting[0]
                writer.write(line)
                await writer.drain()
                if self.waiting and self.waiting[0] is line:
                    self.waiting.popleft()
                self.since = time.monotonic() if self.waiting else None
            except OSError:
                if writer is not None:
                    writer.close()
                writer = None
                await asyncio.sleep(2)


def write_status(path: str, status: dict) -> None:
    """For the web service (honeypot_watch.py): the only way to tell it when the socket does not work."""
    tmp = path + ".new"
    with open(tmp, "w") as f:
        json.dump(status, f)
    os.chmod(tmp, 0o644)        # numbers only; the web service is another user
    os.replace(tmp, path)


async def report(sender: Sender, path: str):
    stuck = False
    while True:
        status = sender.status()
        if (status["stuck_s"] >= STUCK_AFTER) != stuck:
            stuck = not stuck
            print(f"honeypot: cannot deliver events to the web service, {status['waiting']} waiting" if stuck
                  else "honeypot: events are delivered again", flush=True)
        if path:
            try:
                write_status(path, status)
            except OSError as e:
                print(f"honeypot: status not written: {e}", flush=True)
        await asyncio.sleep(STATUS_EVERY)


async def main():
    if not conf.HONEYPOT_ENABLED:
        print("honeypot: switched off by [honeypot] enabled", flush=True)
        raise SystemExit(EXIT_DISABLED)
    path = os.environ.get("SENTINEL_HONEYPOT_SOCKET") or "/run/sentinel-alert-ipc/events.sock"
    sender = Sender(path)
    honeypot._forward = sender.put
    await honeypot_ipc.start_listeners(None)        # a port that cannot be opened ends the service (and it is retried)
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(sig, stop.set)
    tasks = [asyncio.create_task(sender.run()),
             asyncio.create_task(report(sender, os.environ.get("SENTINEL_HONEYPOT_STATE", "")))]
    await stop.wait()
    for task in tasks:
        task.cancel()


if __name__ == "__main__":
    asyncio.run(main())
