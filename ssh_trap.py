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


LURE = False            # the decoy game shows itself in the answers to reconnaissance, see configure_maze
# Shown only to the addresses that find the game. After a single command it goes to stderr, so that what a script reads
# from the output of its command stays as it was.
_HINT = ("-bash: /etc/profile.d/10-recovery.sh: emergency root key recovery is not finished, "
         "see /root/README-recovery.txt (/root/recover)")
_MOTD = " * Emergency root key recovery is not finished: see /root/README-recovery.txt"
_STORY_TEXT = ("\nOrrin, the previous administrator, left notes in the vaults: ./recover story, ./recover read.\n"
               "./recover status shows the fragments found so far.")
_RECON = {"cd", "uname", "echo", "id", "whoami", "hostname", "uptime", "pwd", "nproc", "lscpu", "free", "w"}
_UNAME = (("s", "Linux"), ("n", "srv01"), ("r", "5.15.0-91-generic"), ("v", "#101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023"),
          ("m", "x86_64"), ("p", "x86_64"), ("i", "x86_64"), ("o", "GNU/Linux"))


def _plausible(p):
    """Answers for common commands the fixed table does not have; None = not one of them. Text in, text out."""
    words = p.split()
    if words[0] == "cd":
        return ""
    if words[0] == "echo":
        text = p[4:].strip()
        if any(c in text for c in "|<>`$"):
            return ""
        text = re.sub(r"^(?:-[neE]+(?:\s+|$))+", "", text)
        return text[1:-1] if len(text) > 1 and text[0] == text[-1] and text[0] in "\"'" else text
    if words[0] == "uname" and all(re.fullmatch("-[asnrvmpio]+", w) for w in words[1:]):
        flags = set("".join(w[1:] for w in words[1:])) or {"s"}
        return " ".join(value for flag, value in _UNAME if flag in flags or "a" in flags)
    return None


# Invented graphics cards and a machine around them that agrees with them, as text only. See configure_gpu.
GPU = False
_CARDS = ("01:00.0", "41:00.0")
_DRIVER, _CUDA, _VRAM = "550.120", "12.4", 24564
_CPU, _THREADS, _RAM_KB = "AMD EPYC 7313 16-Core Processor", 32, 131841264
_TRAINING = ("/root/training", "training", "~/training", "./training")
_TRAINING_FILES = ("NOTES.txt  checkpoints  llama3-70b-ft-epoch7.safetensors  tokenizer.json  train_llm.py")
_NOTES_TEXT = "Fine-tuning run 7. Both cards, mixed precision. Do not start a second run while this one is queued."
_NOTES_GAME = ("\nThe checkpoints are encrypted. The key was lost with the old administrator, it can be recovered "
               "with /root/recover")
_TRAIN_PY = ("#!/usr/bin/env python3\n# fine-tuning, run 7 (2x RTX 4090)\nimport torch\n\nMODEL = \"llama3-70b-ft\"\n"
             "CHECKPOINTS = \"/root/training/checkpoints\"\nDEVICES = list(range(torch.cuda.device_count()))")
_LSPCI = ("00:00.0 Host bridge: Advanced Micro Devices, Inc. [AMD] Starship/Matisse Root Complex\n"
          "00:14.0 SMBus: Advanced Micro Devices, Inc. [AMD] FCH SMBus Controller (rev 61)\n"
          "01:00.0 VGA compatible controller: NVIDIA Corporation AD102 [GeForce RTX 4090] (rev a1)\n"
          "01:00.1 Audio device: NVIDIA Corporation AD102 High Definition Audio Controller (rev a1)\n"
          "41:00.0 VGA compatible controller: NVIDIA Corporation AD102 [GeForce RTX 4090] (rev a1)\n"
          "41:00.1 Audio device: NVIDIA Corporation AD102 High Definition Audio Controller (rev a1)\n"
          "81:00.0 Non-Volatile memory controller: Samsung Electronics Co Ltd NVMe SSD Controller PM9A1\n"
          "c1:00.0 Ethernet controller: Intel Corporation Ethernet Controller X550 (rev 01)")


def configure_gpu(on):
    global GPU
    GPU = bool(on)


def _uuid(bus):
    h = "%032x" % (maze._number("gpu", bus) * 0x9e3779b97f4a7c15f39cc0605cedc835)
    return "GPU-%s-%s-%s-%s-%s" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:32])


def _card(index):
    """The values of one idle card, a little different every time."""
    bus = _CARDS[index]
    return {"index": str(index), "name": "NVIDIA GeForce RTX 4090", "uuid": _uuid(bus), "pci.bus_id": "00000000:" + bus,
            "driver_version": _DRIVER, "memory.total": "%d MiB" % _VRAM, "memory.used": "1 MiB",
            "memory.free": "%d MiB" % (_VRAM - 1), "utilization.gpu": "0 %", "utilization.memory": "0 %",
            "temperature.gpu": str(random.randint(31, 36) + index), "power.draw": "%.2f W" % random.uniform(17, 26),
            "power.limit": "450.00 W", "fan.speed": "0 %", "pstate": "P8"}


def _smi(args):
    if args == ["-L"]:
        return "\n".join("GPU %d: NVIDIA GeForce RTX 4090 (UUID: %s)" % (i, _uuid(b)) for i, b in enumerate(_CARDS))
    opts = dict(a.split("=", 1) for a in args if a.startswith("--") and "=" in a)
    if "--query-gpu" in opts:
        fields = [f.strip() for f in opts["--query-gpu"].strip("\"'").split(",")][:20]
        cards = [_card(i) for i in range(len(_CARDS))]
        bad = next((f for f in fields if f.replace("gpu_name", "name") not in cards[0]), None)
        if bad is not None:
            return 'Field "%s" is not a valid field to query.' % bad[:40]
        form = opts.get("--format", "").split(",")
        if "csv" not in form:
            return '"--format=" switch is required with "--query-gpu" switch'
        rows = [[card[f.replace("gpu_name", "name")] for f in fields] for card in cards]
        if "nounits" in form:
            rows = [[re.sub(r" (MiB|W|%)$", "", v) for v in row] for row in rows]
        head = [] if "noheader" in form else [", ".join(fields)]
        return "\n".join(head + [", ".join(row) for row in rows])
    if args:
        return "Invalid combination of input arguments. Please run 'nvidia-smi -h' for help."
    line = "+-----------------------------------------------------------------------------------------+"
    double = "|=========================================+========================+======================|"
    part = "+-----------------------------------------+------------------------+----------------------+"
    out = [time.strftime("%a %b %e %H:%M:%S %Y", time.gmtime()), line,
           "| NVIDIA-SMI %-22s Driver Version: %-15s CUDA Version: %-8s|" % (_DRIVER, _DRIVER, _CUDA), part,
           "| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |",
           "| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |", double]
    for i in range(len(_CARDS)):
        c = _card(i)
        out += ["|   %d  NVIDIA GeForce RTX 4090        Off |   %s Off |                  Off |" % (i, c["pci.bus_id"]),
                "|  0%%   %sC    P8            %3dW /  450W |       1MiB /  %dMiB |      0%%      Default |"
                % (c["temperature.gpu"], float(c["power.draw"][:-2]), _VRAM), part]
    gap = "|                                                                                         |"
    out += ["", line, "| Processes:                                                                              |",
            "|  GPU   GI   CI        PID   Type   Process name                              GPU Memory |",
            "|        ID   ID                                                               Usage      |",
            "|=========================================================================================|",
            gap.replace("|      ", "|  No running processes found", 1)[:len(line) - 1] + "|", line]
    return "\n".join(out)


def _free(args):
    used, cached = 3145728, 9437184
    div, unit = (1024, "") if "-m" in args else (1048576, "") if "-g" in args else (1, "")
    def show(kb):
        if "-h" in args:
            return "%.1fGi" % (kb / 1048576) if kb >= 1048576 else "%dMi" % (kb // 1024)
        return str(kb // div)
    row = "%-7s" + "%12s" * 6
    return "\n".join([row % ("", "total", "used", "free", "shared", "buff/cache", "available"),
                      row % ("Mem:", show(_RAM_KB), show(used), show(_RAM_KB - used - cached), show(10240), show(cached),
                             show(_RAM_KB - used)),
                      "%-7s%12s%12s%12s" % ("Swap:", show(8388604), show(0), show(8388604))])


def _machine(command, maze_group):
    """What the invented GPU machine answers to one command without pipes; None = not about it."""
    words = command.split()
    name, args = words[0].rsplit("/", 1)[-1] if words[0].startswith("/usr/") else words[0], words[1:]
    if name == "nvidia-smi":
        return _smi(args)
    if name == "lspci":
        return _LSPCI
    if name == "nproc":
        return str(_THREADS)
    if name == "free":
        return _free(args)
    if name == "lscpu":
        return ("Architecture:            x86_64\nCPU(s):                  %d\nModel name:              %s\n"
                "Thread(s) per core:      2\nCore(s) per socket:      16\nSocket(s):               1" % (_THREADS, _CPU))
    if name == "cd" and args and args[0].rstrip("/") in _TRAINING:
        return ""
    if name in ("ls", "cat") and args:
        path = args[-1].rstrip("/")
        if name == "cat":
            if path == "/proc/cpuinfo":
                return "\n\n".join("processor\t: %d\nvendor_id\t: AuthenticAMD\nmodel name\t: %s\ncpu cores\t: 16"
                                   % (i, _CPU) for i in range(_THREADS))
            if path == "/proc/meminfo":
                return ("MemTotal:       %d kB\nMemFree:        %d kB\nMemAvailable:   %d kB"
                        % (_RAM_KB, _RAM_KB - 12582912, _RAM_KB - 3145728))
            if path == "/proc/driver/nvidia/version":
                return "NVRM version: NVIDIA UNIX x86_64 Kernel Module  %s  Fri Sep 13 10:10:01 UTC 2024" % _DRIVER
            for i, bus in enumerate(_CARDS):
                if path == "/proc/driver/nvidia/gpus/0000:%s/information" % bus:
                    return ("Model: \t\t NVIDIA GeForce RTX 4090\nGPU UUID: \t %s\nBus Location: \t 0000:%s\n"
                            "Device Minor: \t %d" % (_uuid(bus), bus, i))
            folder, _, file = path.rpartition("/")
            if folder in _TRAINING and file == "NOTES.txt":
                return _NOTES_TEXT + (_NOTES_GAME if maze_group else "")
            if folder in _TRAINING and file == "train_llm.py":
                return _TRAIN_PY
        else:
            if path == "/proc/driver/nvidia/gpus":
                return "  ".join("0000:" + bus for bus in _CARDS)
            if path in _TRAINING:
                return _TRAINING_FILES
    if name == "ls" and all(a.startswith("-") or a.rstrip("/") in ("/root", "~", ".") for a in args):
        seen = "README-recovery.txt  recover  " if maze_group else ""
        if not any(a.startswith("-") and "l" in a for a in args):
            return seen + "training"
        return ("total 12\ndrwx------  3 root root 4096 Nov 14 13:30 .\ndrwxr-xr-x 19 root root 4096 Nov 14 13:30 ..\n"
                + ("-rw-r--r--  1 root root  152 Nov 14 13:30 README-recovery.txt\n"
                   "-rwx------  1 root root 4096 Nov 14 13:30 recover\n" if maze_group else "")
                + "drwxr-xr-x  3 root root 4096 Nov 14 13:30 training")
    return None


def _gpu_answer(part, maze_group):
    """`_machine` with the few filters bots put behind it. Patterns are plain text, nothing is interpreted."""
    part = re.sub(r"\s*[12]>\s*(?:/dev/null|&1)", "", part.split("||")[0]).strip()
    command, *filters = [s.strip() for s in part.split("|")]
    if not command:
        return None
    out = _machine(command, maze_group)
    if out is None:
        return None
    for step in filters[:5]:
        words = step.split()
        lines = out.split("\n") if out else []
        if words[:1] == ["grep"] and len(words) > 1:
            flags = "".join(w[1:] for w in words[1:] if w.startswith("-"))
            pattern = step.split(None, 1)[1]
            pattern = re.sub(r"^(?:-\w+\s+)+", "", pattern).strip("\"'")
            fold = str.lower if "i" in flags else str
            lines = [x for x in lines if (fold(pattern) in fold(x)) != ("v" in flags)]
            out = str(len(lines)) if "c" in flags else "\n".join(lines)
        elif words == ["wc", "-l"]:
            out = str(len(lines))
        elif words[:1] == ["head"]:
            count = re.sub(r"\D", "", "".join(words[1:])) or "10"
            out = "\n".join(lines[:int(count[:4])])
        elif words != ["uniq"]:
            return ""
    return out


def configure_maze(share, lure=False):
    global MAZE_SHARE, LURE
    LURE = bool(lure)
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
        self._hinted = False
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

    def lure(self) -> bool:
        return LURE and _has_maze(self.ip)

    def hint(self, line) -> str:
        """The line that points at the game, once per connection, after the first reconnaissance command."""
        if self._hinted or not self.lure():
            return ""
        for part in line.replace("&&", ";").split(";"):
            words = part.split()
            if words and (words[0] in _RECON or words[0] == "cat" and any(w.startswith("/proc/") for w in words[1:])):
                self._hinted = True
                return _HINT
        return ""

    def run(self, line):
        line = self.record(line)
        out = []
        for part in line.replace("&&", ";").split(";"):
            p = part.strip()
            if not p:
                continue
            if GPU:
                answer = _gpu_answer(p, _has_maze(self.ip))
                if answer is not None:
                    out.append(answer)
                    continue
            if _has_maze(self.ip):
                words = p.split()
                if words[0] in ("./recover", "recover", "/root/recover"):
                    word = words[1] if len(words) > 1 else ""
                    out.append(maze.play(self.ip, word))
                    self.note_move(word, out[-1])
                    continue
                if p in ("ls", "ls -la", "ls /root", "ls -a") or LURE and p in ("ls -l", "ls -al", "ls -lah", "ls -la /root"):
                    out.append("README-recovery.txt  recover")
                    continue
                if p in ("cat README-recovery.txt", "cat " + _README):
                    out.append(_README_TEXT + (_STORY_TEXT if LURE else ""))
                    continue
            if p == "cat /etc/motd" and (self.notice or self.lure()):
                out.append("\n".join(t for t in (self.notice, _MOTD if self.lure() else "") if t))
                continue
            answer = _ANSWERS.get(p)
            if answer is None and self.lure():
                answer = _plausible(p)
            out.append("bash: %s: command not found" % p.split()[0] if answer is None else answer)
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
        # asyncssh from 2.25 holds what the socket does not take in a queue of its own, older ones in the transport
        if transport is not None and transport.get_write_buffer_size() + getattr(self._conn, "_deferred_bytes", 0) > MAX_UNREAD:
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
            hint = sh.hint(cmd)
            if hint:
                process.stderr.write(hint + "\n")
            process.exit(0)
            return
        process.stdout.write("Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n")
        if sh.notice:
            process.stdout.write("\r\n" + sh.notice.replace("\n", "\r\n") + "\r\n\r\n")
        if sh.lure():
            process.stdout.write("\r\n" + _MOTD + "\r\n\r\n")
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
