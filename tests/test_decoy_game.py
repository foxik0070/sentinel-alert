"""The decoy game and who is reported for playing it."""
import asyncio
import base64

import pytest

import decoy
import honeypot
import maze


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    maze._players.clear()
    decoy._last.clear()
    monkeypatch.setattr(decoy, "_count_token", lambda ip: None)
    sent = []
    decoy._recent.clear()
    monkeypatch.setattr(decoy, "_send", lambda event, key: sent.append(event))
    return sent


def _token(host):
    return "rk_" + base64.urlsafe_b64encode(bytes(b ^ decoy._MASK[i % 12] for i, b in enumerate(host.encode()))).decode().rstrip("=")


def _solve(player, level):
    """Walks a solvable level by breadth-first search over what the game answers."""
    size = maze.SIZES[level]
    p = maze._players[player]
    start, goal, todo = p["pos"], (size - 1, size - 1), [(p["pos"], [])]
    seen = {start}
    while todo:
        cell, path = todo.pop(0)
        if cell == goal:
            break
        for name, (dx, dy) in maze._DIRS.items():
            n = (cell[0] + dx, cell[1] + dy)
            if n not in seen and frozenset((cell, n)) in p["open"]:
                seen.add(n)
                todo.append((n, path + [name]))
    out = ""
    for step in path:
        out = maze.play(player, step)
    return out


def test_two_vaults_give_fragments_and_the_third_has_no_end():
    assert "three vaults" in maze.play("a", "")
    assert "key fragment RK-7F3A" in _solve("a", 1)
    assert "key fragment 91QD" in _solve("a", 2)
    for step in ["east", "south", "north", "west"] * 200:
        out = maze.play("a", step)
    assert maze.progress("a")[0] == 3 and "fragment" not in out


def test_limits():
    maze.play("b", "")
    maze._players["b"]["moves"] = maze.MAX_MOVES
    assert "locked" in maze.play("b", "north")
    for i in range(maze.MAX_PLAYERS + 20):
        maze.play("p%d" % i, "")
    assert len(maze._players) == maze.MAX_PLAYERS


def test_token_names_the_host_and_rejects_garbage():
    assert decoy.host_of(_token("web1.example.org")) == "web1.example.org"
    for bad in ("", "abc", "rk_", "rk_!!!!", _token("a b<script>")):
        assert decoy.host_of(bad) == ""


def _token2(host, secret):
    import hashlib
    import hmac
    raw = host.encode()
    encoded = base64.urlsafe_b64encode(bytes(b ^ decoy._MASK[i % 12] for i, b in enumerate(raw))).decode().rstrip("=")
    tag = hmac.new(secret.encode(), raw, hashlib.sha256).hexdigest()[:32]
    return "rk2_" + encoded + "." + tag


def test_an_hmac_token_is_only_trusted_with_the_matching_secret(monkeypatch):
    monkeypatch.setattr(decoy.conf, "HONEYPOT_DECOY_SECRET", "s3cret")
    assert decoy.host_of(_token2("web1.example.org", "s3cret")) == "web1.example.org"
    assert decoy.host_of(_token2("web1.example.org", "wrong")) == ""
    assert decoy.host_of("rk2_garbage") == ""
    assert decoy.host_of("rk2_" + _token2("web1", "s3cret")[4:].split(".")[0]) == ""   # no tag at all


def test_an_hmac_token_is_never_trusted_without_a_configured_secret(monkeypatch):
    monkeypatch.setattr(decoy.conf, "HONEYPOT_DECOY_SECRET", "")
    assert decoy.host_of(_token2("web1.example.org", "s3cret")) == ""


def test_reports_are_throttled(clean):
    for _ in range(5):
        decoy.token_used("web1", "192.0.2.7")
        decoy.played("203.0.113.9")
    assert [e["plugin"] for e in clean] == ["sentinel_alert_decoy", "sentinel_alert_maze"]
    assert all(e["status"] == "active" for e in clean)


def test_a_flood_of_forged_tokens_is_capped(clean):
    for i in range(200):
        decoy.token_used("host%d" % i, "192.0.2.7")
    assert len(clean) == decoy.TOKEN_PER_HOUR and all(e["severity"] == "high" for e in clean)


def test_an_undelivered_report_is_tried_again(monkeypatch):
    async def refused(event):
        return False

    monkeypatch.setattr(decoy.bridge, "send_event", refused)
    decoy._last["k"] = 1.0
    asyncio.run(decoy._deliver({}, "k"))
    assert "k" not in decoy._last


def test_an_invented_token_is_not_a_new_player(clean, monkeypatch):
    for i in range(20):
        _http(b"GET /recover?token=rk_%d HTTP/1.1\r\n\r\n" % i, "192.168.1.60", monkeypatch)
    assert list(maze._players) == ["192.168.1.60"]


def _http(request, src_ip, monkeypatch):
    """One request to the HTTP honeypot from `src_ip`; returns the answer and what was recorded as an attack."""
    recorded = []

    async def record(*a):
        recorded.append(a)

    class Writer:
        data = b""

        def write(self, b):
            Writer.data += b

        async def drain(self):
            pass

        def close(self):
            pass

        async def wait_closed(self):
            pass

    monkeypatch.setattr(honeypot, "_record", record)

    async def run():
        r = asyncio.StreamReader()
        r.feed_data(request)
        r.feed_eof()
        await honeypot._session(r, Writer(), "http", 8080, honeypot.HTTP_RESPONSE, src_ip)

    asyncio.run(run())
    return Writer.data, recorded


def test_recover_answers_an_internal_reader_of_a_decoy_but_records_no_attack(clean, monkeypatch):
    req = b"GET /recover?token=" + _token("web1").encode() + b" HTTP/1.1\r\nHost: x\r\n\r\n"
    out, recorded = _http(req, "192.168.1.50", monkeypatch)
    assert b"200 OK" in out and b"three vaults" in out and recorded == []
    assert clean and clean[0]["details"] == {"decoy_host": "web1", "src_ip": "192.168.1.50"}


def test_recover_from_the_internet_is_recorded_and_other_paths_are_unchanged(clean, monkeypatch):
    out, recorded = _http(b"GET /recover/north HTTP/1.1\r\n\r\n", "8.8.4.4", monkeypatch)
    assert b"200 OK" in out and recorded and recorded[0][0] == "http"
    assert [e["plugin"] for e in clean] == ["sentinel_alert_maze"]
    out, recorded = _http(b"GET /admin HTTP/1.1\r\n\r\n", "8.8.4.4", monkeypatch)
    assert out.startswith(b"HTTP/1.1 401") and recorded and "GET /admin" in recorded[0][3]


def test_the_ssh_shell_serves_the_game_only_to_its_group(monkeypatch):
    ssh_trap = pytest.importorskip("ssh_trap")
    monkeypatch.setattr(ssh_trap, "MAZE_SHARE", 100)
    sh = ssh_trap.FakeShell()
    sh.ip = "203.0.113.5"
    assert "README-recovery.txt" in sh.run("ls") and "./recover" in sh.run("cat README-recovery.txt")
    assert "vault 1" in sh.run("./recover north")
    assert ssh_trap.maze_entry(sh.ip) == "yes:1/1"
    sh.run("./recover look")
    for _ in range(ssh_trap.MAX_MOVES + 9):
        sh.run("./recover north")
    import honeypot_ipc
    assert len(sh.moves) == ssh_trap.MAX_MOVES and honeypot_ipc.MOVES.fullmatch(sh.moves_entry())
    monkeypatch.setattr(ssh_trap, "MAZE_SHARE", 0)
    assert "command not found" in sh.run("./recover") and ssh_trap.maze_entry(sh.ip) == ""


def test_an_unsigned_token_is_refused_once_a_secret_is_configured(monkeypatch):
    monkeypatch.setattr(decoy.conf, "HONEYPOT_DECOY_SECRET", "s3cret")
    monkeypatch.setattr(decoy.conf, "HONEYPOT_DECOY_ACCEPT_UNSIGNED", False)
    assert decoy.host_of(_token("web1.example.org")) == ""
    monkeypatch.setattr(decoy.conf, "HONEYPOT_DECOY_ACCEPT_UNSIGNED", True)     # while agents are being moved over
    assert decoy.host_of(_token("web1.example.org")) == "web1.example.org"


def test_a_non_ascii_tag_is_just_a_wrong_token(monkeypatch):
    monkeypatch.setattr(decoy.conf, "HONEYPOT_DECOY_SECRET", "s3cret")
    token = _token2("web1.example.org", "s3cret").split(".")[0] + ".\ufffd\u00e9"
    assert decoy.host_of(token) == ""


def test_the_connection_is_closed_when_a_session_fails(monkeypatch):
    class Writer:
        closed = False

        def get_extra_info(self, name):
            return ("192.0.2.7", 1)

        def close(self):
            self.closed = True

    async def boom(*args):
        raise TypeError("broken")

    monkeypatch.setattr(honeypot, "_session", boom)
    writer = Writer()
    try:
        asyncio.run(honeypot._handle(None, writer, "http", 8080, b""))
    except TypeError:
        pass
    assert writer.closed


def test_a_webhook_event_never_blocks_but_still_notifies(monkeypatch):
    import playbooks
    done = []
    monkeypatch.setattr(playbooks, "load_rules", lambda: [{"name": "r", "match": {}, "actions": ["block", "notify", "tag"]}])
    monkeypatch.setitem(playbooks._cb, "block", lambda *a: done.append("block"))
    monkeypatch.setitem(playbooks._cb, "notify", lambda *a: done.append("notify"))
    monkeypatch.setitem(playbooks._cb, "tag", lambda *a: done.append("tag"))
    playbooks.evaluate({"type": "attack", "src_ip": "203.0.113.9", "source": "webhook"})
    assert done == ["notify", "tag"]
    done.clear()
    playbooks.evaluate({"type": "attack", "src_ip": "203.0.113.9", "source": "honeypot"})
    assert done == ["block", "notify", "tag"]
