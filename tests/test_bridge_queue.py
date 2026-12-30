"""Events that Sentinel refuses or does not answer wait in a bounded queue and are sent again, in batches."""
import asyncio

import httpx
import pytest

import bridge


class Server:
    """Stands for Sentinel: answers from a script (status, (status, headers[, body]) or an exception), then 200."""

    def __init__(self, *script):
        self.script, self.batches, self.sleeps = list(script), [], []

    def answer(self):
        step = self.script.pop(0) if self.script else 200
        if isinstance(step, Exception):
            raise step
        status, headers, body = (*step, {}, {})[:3] if isinstance(step, tuple) else (step, {}, {})
        return httpx.Response(status, headers=headers, json=body)

    def ips(self, batch):
        return [e["details"]["src_ip"] for e in batch]


@pytest.fixture
def server(monkeypatch):
    srv = Server()

    class Client:
        def __init__(self, **kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *a):
            return False

        async def post(self, url, json, headers):
            srv.batches.append(json["events"])
            assert json["partial"] is True
            return srv.answer()

    real_sleep = asyncio.sleep

    async def sleep(seconds):
        srv.sleeps.append(seconds)
        await real_sleep(0)

    monkeypatch.setattr(httpx, "AsyncClient", Client)
    monkeypatch.setattr(bridge, "SENTINEL_URL", "https://sentinel.example.org/api/v1/agent/ingest")
    monkeypatch.setattr(bridge, "_sleep", sleep)
    bridge._reset_queue()
    yield srv
    bridge._reset_queue()


def _hit(n):
    return {"type": "attack", "protocol": "ssh", "dst_port": 2222, "src_ip": f"198.51.100.{n}"}


def _run(*events):
    async def main():
        for e in events:
            await bridge.forward(e)
        if bridge._sender:
            await asyncio.wait_for(bridge._sender, 5)

    asyncio.run(main())


def test_forward_only_queues_and_never_waits_for_sentinel(server):
    async def main():
        await bridge.forward(_hit(1))
        assert server.batches == [] and len(bridge._queue) == 1
        await bridge._sender

    asyncio.run(main())
    assert len(server.batches) == 1 and not bridge._queue


def test_events_waiting_together_go_in_batches_and_keep_order(server):
    _run(*[_hit(n) for n in range(bridge.BATCH_MAX + 5)])
    assert [len(b) for b in server.batches] == [bridge.BATCH_MAX, 5]
    assert server.ips(server.batches[0] + server.batches[1]) == [f"198.51.100.{n}" for n in range(bridge.BATCH_MAX + 5)]
    assert bridge.MIN_INTERVAL in server.sleeps and 60 / bridge.MIN_INTERVAL < 30     # under ingest_host


@pytest.mark.parametrize("failure", [429, 500, 503, 401, httpx.ReadTimeout("slow"), httpx.ConnectError("down"),
                                     (200, {}, {"status": "pending_approval"})])
def test_a_refused_or_unanswered_event_is_sent_again(server, failure):
    server.script = [failure, failure]
    _run(_hit(1))
    assert [server.ips(b) for b in server.batches] == [["198.51.100.1"]] * 3
    assert server.sleeps[:2] == [bridge.BACKOFF_FIRST, bridge.BACKOFF_FIRST * 2]
    assert not bridge._queue


def test_retry_after_is_honoured_and_capped(server):
    server.script = [(429, {"Retry-After": "42"}), (429, {"Retry-After": "999999"}), (429, {"Retry-After": "soon"})]
    _run(_hit(1))
    assert server.sleeps[:3] == [42, bridge.RETRY_AFTER_MAX, bridge.BACKOFF_FIRST * 4]


def test_backoff_stops_growing(server):
    server.script = [503] * 8
    _run(_hit(1))
    assert max(server.sleeps) == bridge.BACKOFF_MAX


def test_the_queue_is_bounded_drops_the_oldest_and_says_how_many(server, monkeypatch, capsys):
    monkeypatch.setattr(bridge, "QUEUE_MAX", 3)
    _run(*[_hit(n) for n in range(10)])
    assert server.ips(server.batches[0]) == ["198.51.100.7", "198.51.100.8", "198.51.100.9"]
    out = capsys.readouterr().out
    said = [int(line.split()[3]) for line in out.splitlines() if "queue full" in line]
    assert sum(said) == 7 and len(said) <= 2        # counted, not a line per event


def test_events_arriving_during_an_outage_stay_bounded(server, monkeypatch):
    monkeypatch.setattr(bridge, "QUEUE_MAX", 3)
    server.script = [httpx.ConnectError("down")]

    async def main():
        real = bridge._sleep

        async def sleep(seconds):
            if len(server.batches) == 1:
                for n in (4, 5):
                    await bridge.forward(_hit(n))
                assert len(bridge._queue) == 3
            await real(seconds)

        bridge._sleep = sleep
        for n in (1, 2, 3):
            await bridge.forward(_hit(n))
        await asyncio.wait_for(bridge._sender, 5)

    asyncio.run(main())
    assert server.ips(server.batches[1]) == ["198.51.100.3", "198.51.100.4", "198.51.100.5"]


@pytest.mark.parametrize("script", [[400], [413], [500] * 10])
def test_a_batch_sentinel_can_never_take_does_not_block_the_queue(server, script):
    server.script = list(script)
    _run(_hit(1))
    assert len(server.batches) == len(script) and not bridge._queue


def test_switching_the_bridge_off_empties_the_queue(server, monkeypatch):
    server.script = [503]

    async def sleep(seconds):
        monkeypatch.setattr(bridge, "SENTINEL_URL", None)

    monkeypatch.setattr(bridge, "_sleep", sleep)
    _run(_hit(1))
    assert len(server.batches) == 1 and not bridge._queue
