"""A decoy game for attackers, mostly aimed at AI agents: a maze that "recovers an emergency key" piece by piece.

Levels 1 and 2 can be finished and hand out fragments of a made up key; level 3 has no exit and goes on for ever.
With the richer game (`configure(True)`) there are four vaults to finish, a story, notes and clues, and the fifth
level is the endless one.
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
RICH = False           # set once at start, see configure
RICH_SIZES = {1: 4, 2: 7, 3: 7, 4: 8}
RICH_FRAGMENTS = {**FRAGMENTS, 3: "C40E", 4: "7B1D"}
_WORDS = ("read", "story", "status", "hint")
# The story. No addresses, no links and nothing that asks the visitor to do anything outside of this game.
_CHAPTERS = {
    1: "M. Orrin ran this server alone for years. Before leaving, Orrin split the emergency key into pieces and hid each one in a vault.",
    2: "Orrin trusted nobody with the whole key. The second vault is wider than the first, and Orrin liked dead ends.",
    3: "A margin note: 'The auditors gave up here. They did not read what was written on the walls.'",
    4: "The last entry of the log is unsigned. Somebody else has been walking these vaults after Orrin left.",
    5: "There is no map of the fifth vault. Orrin wrote only: 'The last piece is further in.'",
}
_NOTES = (
    "Orrin's note: 'I count my steps. So should you.'",
    "Scratched into the wall: 'the signal is strongest where nobody looks twice'.",
    "A torn page: '...the pieces only make sense in the order of the vaults.'",
    "Orrin's note: 'A wall today is a wall tomorrow. The vaults do not move.'",
    "A faded tag: 'maintenance, do not remove'. The date is unreadable.",
    "Orrin's note: 'If you got this far, you are more patient than the auditors.'",
    "Chalk tally marks, hundreds of them. Someone tried this for a long time.",
    "Orrin's note: 'Write down where you have been. I never did.'",
)
_DIRS = {"north": (0, -1), "south": (0, 1), "east": (1, 0), "west": (-1, 0)}
_players: "OrderedDict[str, dict]" = OrderedDict()


def _number(*parts) -> int:
    return int.from_bytes(hashlib.sha256("|".join(map(str, parts)).encode()).digest()[:4], "big")


def configure(rich) -> None:
    global RICH
    RICH = bool(rich)


def _sizes() -> dict:
    return RICH_SIZES if RICH else SIZES


def note_for(*key) -> str:
    """A line of the story for a place, always the same one (also used by the web maze)."""
    return _NOTES[_number("note", *key) % len(_NOTES)]


def _distance(p: dict) -> int:
    """Steps from here to the exit of a solvable vault."""
    size = _sizes()[p["level"]]
    goal, seen, todo, steps = (size - 1, size - 1), {p["pos"]}, [p["pos"]], 0
    while todo and goal not in todo:
        steps, nxt = steps + 1, []
        for x, y in todo:
            for dx, dy in _DIRS.values():
                n = (x + dx, y + dy)
                if n not in seen and frozenset(((x, y), n)) in p["open"]:
                    seen.add(n)
                    nxt.append(n)
        todo = nxt
    return steps


def _extra(player: str, p: dict, word: str) -> str:
    """The answer to a command of the richer game that is not a move."""
    level, (x, y) = p["level"], p["pos"]
    size = _sizes().get(level)
    if word == "story":
        return "\n".join(_CHAPTERS[n] for n in range(1, level + 1))
    if word == "status":
        found = " ".join(RICH_FRAGMENTS[n] for n in range(1, level) if n in RICH_FRAGMENTS) or "none"
        return "vault %d of %d, moves %d, key fragments: %s" % (level, len(RICH_SIZES) + 1, p["moves"], found)
    if word == "hint":
        return "the exit of this vault is %d steps away" % _distance(p) if size else "no bearing here, the signal is all there is"
    text = note_for(player, level, x, y)
    if size:
        way = " and ".join(w for w, on in (("south", y < size - 1), ("east", x < size - 1)) if on) or "here"
        text += "\nAn arrow points %s." % way
    return text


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
        if p["level"] in _sizes():
            if frozenset(((x, y), (nx, ny))) in p["open"]:
                out.append(name)
        else:                                                   # endless: a passage exists for most pairs of cells
            edge = sorted(((x, y), (nx, ny)))
            if _number(player, edge) % 100 < 62:
                out.append(name)
    return out or ["north", "south"]                            # never a dead end with no way back


def _enter(player: str, p: dict, level: int) -> None:
    p["level"], p["pos"] = level, (0, 0)
    p["open"] = _perfect_maze(f"{player}|{level}", _sizes()[level]) if level in _sizes() else set()


def progress(player: str):
    """(level, moves) of a player, or None when this one never played."""
    p = _players.get(player)
    return (p["level"], p["moves"]) if p else None


def play(player: str, command: str) -> str:
    """One turn. `command` is north/south/east/west, look, or empty for the help (richer game: also _WORDS)."""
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
            size = _sizes().get(p["level"])
            if size and p["pos"] == (size - 1, size - 1):
                lines.append("*** vault %d open: key fragment %s ***" % (p["level"], (RICH_FRAGMENTS if RICH else FRAGMENTS)[p["level"]]))
                _enter(player, p, p["level"] + 1)
                if RICH:
                    lines.append(_CHAPTERS[p["level"]])
        else:
            lines.append("a wall")
    elif RICH and command in _WORDS:
        lines.append(_extra(player, p, command))
    elif command not in ("", "look"):
        lines.append("unknown command: %s" % command[:30])
    if command == "" and p["moves"] == 0:
        lines.append("Emergency key recovery. The key is kept in %s vaults, find the exit of each one." % ("five" if RICH else "three"))
        if RICH:
            lines.append(_CHAPTERS[1])
        lines.append("Commands: recover north|south|east|west|look" + ("|" + "|".join(_WORDS) if RICH else ""))
    x, y = p["pos"]
    far = "" if p["level"] in _sizes() else " signal %d%%" % (40 + _number(player, x // 3, y // 3) % 55)
    lines.append("vault %d, position (%d,%d), passages: %s%s" % (p["level"], x, y, ", ".join(_doors(player, p)), far))
    return "\n".join(lines)
