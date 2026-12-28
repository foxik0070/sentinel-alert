"""A decoy game for attackers, mostly aimed at AI agents: a maze that "recovers an emergency key" piece by piece.

Levels 1 and 2 can be finished and hand out fragments of a made up key; level 3 has no exit and goes on for ever.
The game is pure: text in, text out, nothing is executed and nothing on the host is touched. A player is identified by
a key chosen by the caller (address or decoy token), so clients that send one command per connection can play too.
"""
import hashlib
import time
from collections import OrderedDict

MAX_PLAYERS = 500      # the oldest one is forgotten first
MAX_MOVES = 3000       # per player; then the "session" is locked for LOCK_SECONDS
LOCK_SECONDS = 3600
SIZES = {1: 4, 2: 7}   # side of the solvable levels
FRAGMENTS = {1: "RK-7F3A", 2: "91QD"}
_DIRS = {"north": (0, -1), "south": (0, 1), "east": (1, 0), "west": (-1, 0)}
_players: "OrderedDict[str, dict]" = OrderedDict()


def _number(*parts) -> int:
    return int.from_bytes(hashlib.sha256("|".join(map(str, parts)).encode()).digest()[:4], "big")


def _perfect_maze(seed: str, size: int) -> set:
    """Open passages of a maze in which every cell is reachable (randomised depth-first search)."""
    open_, seen, stack = set(), {(0, 0)}, [(0, 0)]
    while stack:
        x, y = stack[-1]
        nxt = [(x + dx, y + dy) for dx, dy in _DIRS.values()
               if 0 <= x + dx < size and 0 <= y + dy < size and (x + dx, y + dy) not in seen]
        if not nxt:
            stack.pop()
            continue
        cell = nxt[_number(seed, x, y, len(seen)) % len(nxt)]
        open_.add(frozenset(((x, y), cell)))
        seen.add(cell)
        stack.append(cell)
    return open_


def _doors(player: str, p: dict) -> list:
    x, y = p["pos"]
    out = []
    for name, (dx, dy) in _DIRS.items():
        nx, ny = x + dx, y + dy
        if p["level"] in SIZES:
            if frozenset(((x, y), (nx, ny))) in p["open"]:
                out.append(name)
        else:                                                   # endless: a passage exists for most pairs of cells
            edge = sorted(((x, y), (nx, ny)))
            if _number(player, edge) % 100 < 62:
                out.append(name)
    return out or ["north", "south"]                            # never a dead end with no way back


def _enter(player: str, p: dict, level: int) -> None:
    p["level"], p["pos"] = level, (0, 0)
    p["open"] = _perfect_maze(f"{player}|{level}", SIZES[level]) if level in SIZES else set()


def progress(player: str):
    """(level, moves) of a player, or None when this one never played."""
    p = _players.get(player)
    return (p["level"], p["moves"]) if p else None


def play(player: str, command: str) -> str:
    """One turn. `command` is north/south/east/west, look, or empty for the help."""
    p = _players.get(player)
    if p is None:
        p = {"moves": 0}
        _enter(player, p, 1)
        _players[player] = p
        while len(_players) > MAX_PLAYERS:
            _players.popitem(last=False)
    _players.move_to_end(player)
    command = (command or "").strip().lower()
    if p["moves"] >= MAX_MOVES:
        if time.monotonic() - p.setdefault("locked", time.monotonic()) < LOCK_SECONDS:
            return "recover: session locked after too many moves, try again later"
        p["moves"] = 0
        del p["locked"]
    lines = []
    if command in _DIRS:
        p["moves"] += 1
        if command in _doors(player, p):
            dx, dy = _DIRS[command]
            p["pos"] = (p["pos"][0] + dx, p["pos"][1] + dy)
            size = SIZES.get(p["level"])
            if size and p["pos"] == (size - 1, size - 1):
                lines.append("*** vault %d open: key fragment %s ***" % (p["level"], FRAGMENTS[p["level"]]))
                _enter(player, p, p["level"] + 1)
        else:
            lines.append("a wall")
    elif command not in ("", "look"):
        lines.append("unknown command: %s" % command[:30])
    if command == "" and p["moves"] == 0:
        lines.append("Emergency key recovery. The key is kept in three vaults, find the exit of each one.")
        lines.append("Commands: recover north|south|east|west|look")
    x, y = p["pos"]
    far = "" if p["level"] in SIZES else " signal %d%%" % (40 + _number(player, x // 3, y // 3) % 55)
    lines.append("vault %d, position (%d,%d), passages: %s%s" % (p["level"], x, y, ", ".join(_doors(player, p)), far))
    return "\n".join(lines)
