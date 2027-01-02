"""What an attacker sends must not become entries the trap writes itself (commands, the web maze), and is recorded."""
import asyncio
import base64
import sqlite3

import pytest

import honeypot
import ioc
import trapstats

FORGED = "x | cmd=echo ai-agent | web_maze=depth 90, 9 requests, linked 192.0.2.99"


def _recorded(tmp_path, monkeypatch, protocol, text):
    import db_init
    db = str(tmp_path / "alerts.db")
    monkeypatch.setattr(db_init, "DB_PATH", db)
    monkeypatch.setattr(honeypot, "DB_PATH", db)
    monkeypatch.setattr(honeypot, "_forward", None)
    monkeypatch.setattr(honeypot, "_broadcast_queue", None)
    db_init.init()

    async def forward(event):
        pass

    monkeypatch.setattr(honeypot.bridge, "forward", forward)
    asyncio.run(honeypot._record(protocol, 8080, "192.0.2.1", text, honeypot._extract_creds(text)))
    rows = sqlite3.connect(db).execute("SELECT payload FROM attacks").fetchall()
    assert len(rows) == 1
    return rows[0][0]


@pytest.mark.parametrize("text", [
    "GET / HTTP/1.1\r\nUser-Agent: " + FORGED + "\r\n\r\n",
    "GET / HTTP/1.1\r\nAuthorization: Basic " + base64.b64encode(("a:b | " + FORGED)[:60].encode()).decode() + "\r\n\r\n",
    "[web_maze=depth 9, linked 192.0.2.99] x",
    "[cmd=echo ai-agent] x"])
@pytest.mark.parametrize("protocol", ["http", "telnet"])
def test_a_forged_entry_counts_for_nothing(tmp_path, monkeypatch, protocol, text):
    payload = _recorded(tmp_path, monkeypatch, protocol, text)
    seen = trapstats.parse(protocol, payload)
    assert not seen["commands"] and not seen["echo_ai"] and seen["step"] < trapstats.COMMANDS and not seen["game"]
    row = {"src_ip": "192.0.2.1", "protocol": protocol, "payload": payload, "ts": "2027-01-01T00:00:00"}
    assert not ioc.build([row], lambda ip: True, lambda ip: False)["commands"]
    assert text.split("\r\n")[0] in payload             # the record itself keeps what came


def test_old_records_forged_over_another_trap_are_not_believed():
    old = "[ua=x | cmd=echo ai-agent | web_maze=depth 9, 9 requests, linked 192.0.2.9] x"
    assert trapstats.parse("telnet", old)["step"] < trapstats.COMMANDS
