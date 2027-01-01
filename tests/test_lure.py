"""The lure and the fake graphics cards: both off by default, text only, commands invented."""
import asyncio
import re

import pytest

import conf
import maze
import webmaze

asyncssh = pytest.importorskip("asyncssh")
import ssh_trap

# what bots typically send, invented
BOTS = ["cd /tmp || cd /var/run; echo ok", "uname -s -v -n -r -m", "echo -e 'probe-1'", "cat /proc/uptime", "id"]


@pytest.fixture
def lure(monkeypatch):
    maze._players.clear()
    monkeypatch.setattr(ssh_trap, "MAZE_SHARE", 100)
    monkeypatch.setattr(ssh_trap, "LURE", True)
    monkeypatch.setattr(maze, "RICH", True)
    yield
    maze._players.clear()


@pytest.fixture
def gpu(monkeypatch):
    monkeypatch.setattr(ssh_trap, "GPU", True)
    monkeypatch.setattr(ssh_trap, "MAZE_SHARE", 0)


def _shell(ip="203.0.113.5"):
    sh = ssh_trap.FakeShell()
    sh.ip = ip
    return sh


def test_off_by_default(monkeypatch):
    assert conf.HONEYPOT_LURE is False and ssh_trap.LURE is False and maze.RICH is False
    assert conf.HONEYPOT_FAKE_GPU is False and ssh_trap.GPU is False
    monkeypatch.setattr(ssh_trap, "MAZE_SHARE", 100)
    sh = _shell()
    for command in ("echo ok", "nvidia-smi", "lspci", "nproc"):
        assert sh.run(command).endswith("command not found")
    assert sh.hint("id") == ""
    assert "three vaults" in maze.play("off", "") and "unknown command" in maze.play("off", "story")


@pytest.mark.parametrize("command", BOTS)
def test_reconnaissance_gets_one_hint_per_connection(lure, command):
    sh = _shell()
    assert "README-recovery" in sh.hint(command) and sh.hint(command) == ""
    assert "README-recovery" not in sh.run(command)         # the output of the command is not touched


def test_no_hint_for_the_control_group_or_other_commands(lure, monkeypatch):
    assert _shell().hint("wget http://198.51.100.9/x") == ""
    monkeypatch.setattr(ssh_trap, "MAZE_SHARE", 0)
    assert _shell().hint("id") == "" and "not found" in _shell().run("cd /tmp")


def test_plausible_answers(lure):
    sh = _shell()
    assert sh.run("cd /tmp || cd /var/run") == ""
    assert sh.run("echo -e 'probe-1'") == "probe-1" and sh.run("echo ok") == "ok" and sh.run("echo x > /tmp/y") == ""
    assert sh.run("uname -s -v -n -r -m").startswith("Linux srv01 5.15.0-91-generic #101-Ubuntu")
    assert sh.run("uname -m") == "x86_64" and "Emergency" in sh.run("cat /etc/motd")


def test_the_richer_game_has_four_exits_and_no_end(lure):
    out = maze.play("a", "")
    assert "five vaults" in out and "story" in out
    for level in range(1, 5):
        steps = int(re.search(r"(\d+) steps", maze.play("a", "hint")).group(1))
        assert "An arrow points" in maze.play("a", "read")
        p = maze._players["a"]
        path = {p["pos"]: []}
        todo = [p["pos"]]
        while todo:
            cell = todo.pop(0)
            for name, (dx, dy) in maze._DIRS.items():
                n = (cell[0] + dx, cell[1] + dy)
                if n not in path and frozenset((cell, n)) in p["open"]:
                    path[n] = path[cell] + [name]
                    todo.append(n)
        route = path[(maze.RICH_SIZES[level] - 1,) * 2]
        assert len(route) == steps
        for step in route:
            out = maze.play("a", step)
        assert "key fragment " + maze.RICH_FRAGMENTS[level] in out
    assert maze.progress("a")[0] == 5 and "no bearing" in maze.play("a", "hint")
    assert maze.RICH_FRAGMENTS[4] in maze.play("a", "status")


def test_the_machine_agrees_with_itself(gpu):
    sh = _shell()
    assert sh.run("nvidia-smi -L").count("RTX 4090") == 2
    table = sh.run("nvidia-smi")
    assert "550.120" in table and "CUDA Version: 12.4" in table and "24564MiB" in table and "00000000:41:00.0" in table
    assert len({len(x) for x in table.split("\n")[1:] if x}) == 1          # the frame is not crooked
    query = sh.run("nvidia-smi --query-gpu=name,memory.total --format=csv,noheader,nounits")
    assert query == "NVIDIA GeForce RTX 4090, 24564\n" * 1 + "NVIDIA GeForce RTX 4090, 24564"
    assert sh.run("nvidia-smi --query-gpu=name --format=csv").startswith("name\n")
    assert "not a valid field" in sh.run("nvidia-smi --query-gpu=rm --format=csv")
    assert sh.run("lspci | grep -i nvidia | wc -l") == "4" and sh.run("lspci | grep -i vga").count("AD102") == 2
    assert "550.120" in sh.run("cat /proc/driver/nvidia/version")
    assert "0000:41:00.0" in sh.run("cat /proc/driver/nvidia/gpus/0000:41:00.0/information")
    assert sh.run("nproc") == "32" and sh.run("cat /proc/cpuinfo | grep name | wc -l") == "32"
    assert "CPU(s):                  32" in sh.run("lscpu") and "131841264" in sh.run("free")
    assert "125.7Gi" in sh.run("free -h") and sh.run("lspci 2>/dev/null | grep -c NVIDIA") == "4"
    assert sh.run("ls") == "training" and "train_llm.py" in sh.run("cd /root/training; ls training")
    assert "recover" not in sh.run("cat training/NOTES.txt")               # not an address of the game


def test_temperature_and_power_vary_and_the_notes_lead_to_the_game(gpu, monkeypatch):
    sh = _shell()
    seen = {sh.run("nvidia-smi --query-gpu=temperature.gpu,power.draw --format=csv,noheader") for _ in range(20)}
    assert len(seen) > 1
    monkeypatch.setattr(ssh_trap, "MAZE_SHARE", 100)
    assert "/root/recover" in sh.run("cat /root/training/NOTES.txt") and "recover" in sh.run("ls -la")


def test_odd_input_is_harmless(gpu):
    sh = _shell()
    for line in ("|", "|| x", "lspci |", "lspci | sh", "nvidia-smi | head -n 999999999", "lspci | grep", "free -x | awk '{print}'"):
        sh.run(line)


def test_the_texts_hold_no_addresses_or_links():
    texts = list(maze._NOTES) + list(maze._CHAPTERS.values()) + [
        ssh_trap._HINT, ssh_trap._MOTD, ssh_trap._STORY_TEXT, ssh_trap._NOTES_TEXT, ssh_trap._NOTES_GAME, ssh_trap._TRAIN_PY]
    assert not any(re.search(r"https?:|www\.|\d+\.\d+\.\d+\.\d+|@\w+\.", t) for t in texts)


def test_web_maze_mail_carries_a_note_only_when_on(monkeypatch):
    webmaze.configure("s~cret")
    plain = webmaze._render("mail", 1, "0" * 16, "qv_x")[1]
    monkeypatch.setattr(maze, "RICH", True)
    assert webmaze._render("mail", 1, "0" * 16, "qv_x")[1].startswith(plain) and "P.S. " not in plain


def test_a_command_only_session_gets_the_hint_on_stderr(tmp_path, lure, monkeypatch):
    monkeypatch.setattr(ssh_trap, "_has_maze", lambda ip: True)

    async def run():
        srv = await ssh_trap.listen("127.0.0.1", 0, str(tmp_path / "k"), on_session=lambda **kw: None)
        try:
            async with asyncssh.connect("127.0.0.1", srv.sockets[0].getsockname()[1], username="root", password="x",
                                        known_hosts=None) as c:
                return await c.run("uname -a", check=False)
        finally:
            srv.close()

    r = asyncio.run(run())
    assert r.stdout == ssh_trap._ANSWERS["uname -a"] + "\n" and "README-recovery" in r.stderr
