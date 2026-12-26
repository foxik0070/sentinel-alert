"""The event socket must outlive a garbage collection: uvloop closes a server nobody refers to."""
import asyncio
import gc
import socket

import pytest

import honeypot_ipc


def test_event_socket_survives_garbage_collection(tmp_path):
    uvloop = pytest.importorskip("uvloop")
    path = str(tmp_path / "events.sock")

    async def main():
        await honeypot_ipc.serve(None, path)        # the caller drops the result, as app.py does
        gc.collect()
        await asyncio.sleep(0.2)
        client = socket.socket(socket.AF_UNIX)
        try:
            client.connect(path)
        finally:
            client.close()

    uvloop.run(main())


def test_server_is_referenced(tmp_path):
    async def main():
        server = await honeypot_ipc.serve(None, str(tmp_path / "s.sock"))
        assert server in honeypot_ipc._servers
        server.close()

    asyncio.run(main())
