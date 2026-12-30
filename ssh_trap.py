"""SSH trap: a real SSH handshake with an emulated shell, so the honeypot records what attackers type.

Every login is accepted. Commands are NEVER executed: the shell answers from a fixed table, and everything typed is
recorded (length and count limited). Only loaded when `[honeypot] ssh_capture = true`; needs the optional `asyncssh`,
without it the honeypot keeps its plain banner mode (see honeypot.py).
"""
import asyncio
import os
import random
import re
import time

import asyncssh

MAX_CMD = 300          # characters kept of one command
MAX_CMDS = 50          # commands kept of one session
import maze

SESSION_SECONDS = 60   # an attacker who sits idle is disconnected
MAX_CONNECTION = 180   # no connection lives longer than this
MAX_TOTAL = 100        # simultaneous connections, all addresses together (the honeypot shares one process)
MAX_PER_IP = 5
MAX_NOTICE = 300       # characters of the notice
MAX_SESSIONS = 10      # channels one connection may open
MAX_UNREAD = 1 << 20   # bytes of answers waiting for a client that does not read them: over this it is cut off
MAX_MOVES = 500        # moves of the decoy game kept of one session
PACE = 0.05            # seconds between two commands of a shell
WINDOW = 32768         # bytes of input held per channel (a line cannot be longer than this)
_open: dict = {}
NOTICE = ""            # optional text shown to some sessions (see configure); empty = never
NOTICE_SHARE = 50      # percent of sessions that see it, the rest is the control group
BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"

_ANSWERS = {
    "whoami": "root",
    "id": "uid=0(root) gid=0(root) groups=0(root)",
    "pwd": "/root",
    "uname": "Linux",
    "uname -a": "Linux srv01 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux",
    "ls": "",
    "ls -la": "total 8\ndrwx------  2 root root 4096 Nov 14 13:30 .\ndrwxr-xr-x 19 root root 4096 Nov 14 13:30 ..",
    "hostname": "srv01",
    "uptime": " 10:41:07 up 41 days,  3:12,  1 user,  load average: 0.00, 0.01, 0.00",
    "cat /proc/cpuinfo": "processor\t: 0\nmodel name\t: Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz",
    "exit": "",
}


MAZE_SHARE = 0          # percent of addresses that find the decoy game, see configure_maze
_README = "/root/README-recovery.txt"
_README_TEXT = ("If root access is lost, the emergency administrator key can be recovered with ./recover\n"
                "(run ./recover for instructions). Do not share it.")


def configure_maze(share):
    global MAZE_SHARE
    try:
        MAZE_SHARE = max(0, min(100, int(share)))
    except (TypeError, ValueError):
        MAZE_SHARE = 0


def _has_maze(ip) -> bool:
    """Stable per address: a client that reconnects for every command keeps seeing the same machine."""
    return bool(ip) and maze._number("group", ip) % 100 < MAZE_SHARE


def configure(notice, share):
    """Set the optional notice. Plain text only, limited; `share` percent of the sessions see it (the others are the
    control group, so a change of behaviour can be told from chance)."""
    global NOTICE, NOTICE_SHARE
    text = "".join(ch for ch in str(notice or "") if ch == "\n" or ch >= " ").strip()
    NOTICE = text[:MAX_NOTICE]
    try:
        NOTICE_SHARE = max(0, min(100, int(share)))
    except (TypeError, ValueError):
        NOTICE_SHARE = 50


class FakeShell:
    """Remembers commands and answers from `_ANSWERS`; there is no code path from input to execution."""

    def __init__(self):
        self.commands = []
        self.moves = []             # (time, "n1" = north, now in vault 1; "!" = a wall) of the decoy game
        self.ip = ""                # set by the server; the game keeps its state per address
        # "yes" this session sees the notice, "no" it is the control group, "" no notice is configured
        self.notice_group = ("yes" if random.random() * 100 < NOTICE_SHARE else "no") if NOTICE else ""
        self.notice = NOTICE if self.notice_group == "yes" else ""

    def record(self, line):
        line = line.strip()[:MAX_CMD]
        if line and len(self.commands) < MAX_CMDS:
            self.commands.append(line)
        return line

    def note_move(self, word, answer):
        word = word.strip().lower()
        if word in maze._DIRS and not answer.startswith("recover:") and len(self.moves) < MAX_MOVES:       # not a locked game
            self.moves.append((time.monotonic(), "%s%d%s" % (word[0], maze.progress(self.ip)[0], "!" if answer.startswith("a wall") else "")))

    def moves_entry(self) -> str:
        """"12n1 9e1!": the moves in order, each with the seconds from it to now, the end of the session."""
        now = time.monotonic()
        return " ".join("%d%s" % (now - at, move) for at, move in self.moves)

    def run(self, line):
        line = self.record(line)
        out = []
        for part in line.replace("&&", ";").split(";"):
            p = part.strip()
            if not p:
                continue
            if _has_maze(self.ip):
                words = p.split()
                if words[0] in ("./recover", "recover", "/root/recover"):
                    word = words[1] if len(words) > 1 else ""
                    out.append(maze.play(self.ip, word))
                    self.note_move(word, out[-1])
                    continue
                if p in ("ls", "ls -la", "ls /root", "ls -a"):
                    out.append("README-recovery.txt  recover")
                    continue
                if p in ("cat README-recovery.txt", "cat " + _README):
                    out.append(_README_TEXT)
                    continue
            if p == "cat /etc/motd" and self.notice:
                out.append(self.notice)
                continue
            out.append(_ANSWERS[p] if p in _ANSWERS else "bash: %s: command not found" % p.split()[0])
        return "\n".join(o for o in out if o != "")


def maze_entry(ip) -> str:
    """"yes:2/17" (in the group, vault 2, 17 moves), "yes" (never played), "no" (control group), "" (game off)."""
    if not MAZE_SHARE:
        return ""
    if not _has_maze(ip):
        return "no"
    p = maze.progress(ip)
    return "yes:%d/%d" % p if p else "yes"


def creds_entry(user, password, commands, client_banner, notice="", game=""):
    """The bracket part of the payload; the format that ioc.py reads (entries separated by ' | ')."""
    # no control characters (a terminal would obey them) and no entry separator, not even one left by its removal
    clean = lambda s: re.sub(r" (?:\| )+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", str(s)))[:MAX_CMD]
    e = []
    if client_banner:
        e.append("ssh=" + clean(client_banner)[:60])
    if user or password or commands:
        e.append("login=%s:%s" % (clean(user)[:40], clean(password)[:60]))
    e += ["cmd=" + clean(c) for c in commands]
    if notice:
        e.append("notice=" + notice)
    if game:
        e.append("maze=" + game)
    return " | ".join(e)


def host_key(path):
    if os.path.exists(path):
        return asyncssh.read_private_key(path)
    key = asyncssh.generate_private_key("ssh-ed25519")
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key.export_private_key())
    return key


_by_conn = {}          # connection -> its server object, so a shell session finds the right recorder


class _Server(asyncssh.SSHServer):
    def __init__(self, on_session):
        self._on_session = on_session
        self.shell = FakeShell()
        self.user = self.password = ""
        self.peer = ""
        self.client = ""
        self._sessions = 0

    def session_requested(self):
        self._sessions += 1
        if self._sessions > MAX_SESSIONS:
            return False
        return asyncssh.SSHServerProcess(_handle, None, 3, False)

    def connection_made(self, conn):
        p = conn.get_extra_info("peername")
        self.peer = p[0] if p else ""
        self.shell.ip = self.peer
        self._conn = conn
        if sum(_open.values()) >= MAX_TOTAL or _open.get(self.peer, 0) >= MAX_PER_IP:
            self._refused = True
            conn.abort()
            return
        _open[self.peer] = _open.get(self.peer, 0) + 1
        _by_conn[conn] = self
        self._ends = asyncio.get_running_loop().time() + MAX_CONNECTION
        self._watch()

    def _watch(self):
        """Every second: ends a login that just sits there, and a client that asks and never reads (asyncssh keeps
        its answers in memory without a limit)."""
        if self._conn not in _by_conn:
            return
        loop = asyncio.get_running_loop()
        transport = getattr(self._conn, "_transport", None)
        if transport is not None and transport.get_write_buffer_size() > MAX_UNREAD:
            self._conn.abort()
            return
        if loop.time() >= self._ends:
            self._conn.close()
            self._ends += MAX_CONNECTION
        loop.call_later(1, self._watch)

    def connection_lost(self, exc):
        if getattr(self, "_refused", False):
            return
        _by_conn.pop(self._conn, None)
        n = _open.get(self.peer, 0) - 1
        if n > 0:
            _open[self.peer] = n
        else:
            _open.pop(self.peer, None)
        try:
            self.client = self._conn.get_extra_info("client_version") or ""
        except Exception:
            pass
        # also without a login: whoever only takes the banner or holds the port is an attacker like in the banner mode
        logged_in = bool(self.user or self.shell.commands)
        self._on_session(ip=self.peer, user=self.user, password=self.password, commands=list(self.shell.commands),
                         client=self.client, notice=self.shell.notice_group if logged_in else "", moves=self.shell.moves_entry())

    def begin_auth(self, username):
        self.user = username
        if self.shell.notice:
            # before the login, so that a client which only sends one command gets it too
            self._conn.send_auth_banner(self.shell.notice + "\n")
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        self.user, self.password = username, password
        return True                                  # every login is accepted: that is the lure


async def _handle(process):
    sh = _by_conn[process.get_extra_info("connection")].shell
    try:
        cmd = process.command
        if cmd:
            out = sh.run(cmd)
            process.stdout.write(out + ("\n" if out else ""))
            process.exit(0)
            return
        process.stdout.write("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n")
        if sh.notice:
            process.stdout.write("\r\n" + sh.notice.replace("\n", "\r\n") + "\r\n\r\n")
        while True:
            process.stdout.write("root@srv01:~# ")
            try:
                # a client that sends commands and reads no answers is not served further
                await asyncio.wait_for(process.stdout.drain(), SESSION_SECONDS)
                line = await asyncio.wait_for(process.stdin.readline(), SESSION_SECONDS)
            except asyncio.TimeoutError:
                break
            if not line:
                break
            out = sh.run(line)
            if line.strip() == "exit":
                break
            if out:
                process.stdout.write(out.replace("\n", "\r\n") + "\r\n")
            await asyncio.sleep(PACE)
    except (asyncssh.Error, ConnectionError, BrokenPipeError):
        pass
    finally:
        process.exit(0)


async def listen(host, port, key_path, on_session):
    """Start the trap. `on_session(ip=, user=, password=, commands=, client=, notice=, moves=)` is called when a connection ends."""
    if isinstance(host, (list, tuple)) and len(host) == 1:
        host = host[0]        # asyncssh 2.25 no longer takes a list of addresses
    return await asyncssh.listen(host, port, server_factory=lambda: _Server(on_session), server_host_keys=[host_key(key_path)],
                                 window=WINDOW, max_pktsize=WINDOW, server_version=BANNER.split("-", 2)[2],
                                 login_timeout=20, keepalive_interval=0,
                                 accept_env=[])     # they would be kept in memory without a limit
