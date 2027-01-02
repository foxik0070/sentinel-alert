"""Response playbooks — rules → chains of actions on incoming attacks.

Rule: {name, enabled, match:{...}, actions:[...]}.
Match keys (AND): known_bad(bool), watchlist(bool), protocol(str/list),
  country(str/list), min_hits(int — number of hits from the IP per session).
Saving checks the rules (check_rules); a rule broken in the file is skipped, the others run.
Actions: "block" (MikroTik; never for events received by the inbound webhook; short for an event marked short_block), "notify" (alerts), "tag" (log event).
Stored in data/playbooks.json. Evaluated on attack/ban events.

Callbacks (block/notify) are injected by app.py so the module has no dependencies.
"""
import json
import os
import threading
import conf as _conf

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PLAYBOOKS_PATH = os.path.join(_conf.DATA_DIR, "playbooks.json")

_lock = threading.Lock()
_cache = {"mtime": -1.0, "rules": []}
_hits: dict = {}  # ip -> number of hits (for min_hits)
_webhook_hits: dict = {}  # counted apart: the read token must not bring an address closer to a block

# callbacks injected from app.py
_cb = {"block": None, "notify": None, "tag": None}


def set_callbacks(block=None, notify=None, tag=None):
    if block:  _cb["block"] = block
    if notify: _cb["notify"] = notify
    if tag:    _cb["tag"] = tag


def load_rules() -> list:
    try:
        m = os.path.getmtime(PLAYBOOKS_PATH)
    except OSError:
        return []
    if m != _cache["mtime"]:
        try:
            with open(PLAYBOOKS_PATH) as f:
                data = json.load(f)
            _cache.update(mtime=m, rules=data if isinstance(data, list) else [])
        except Exception:
            _cache.update(mtime=m, rules=[])
    return list(_cache["rules"])


MAX_RULES = 100
ACTIONS = ("block", "notify", "tag")
_reported: set = set()      # broken rules already printed


class RuleError(ValueError):
    def __init__(self, code: str, rule: int = 0, field: str = ""):
        super().__init__(f"rule {rule}: {code} {field}".strip())
        self.code, self.rule, self.field = code, rule, field


def check_rules(rules: list) -> None:
    """Raises RuleError. A rule can block on the router: a mistyped condition must not be saved as no condition."""
    if len(rules) > MAX_RULES:
        raise RuleError("too_many")
    for n, rule in enumerate(rules, 1):
        if not isinstance(rule, dict):
            raise RuleError("rule", n)
        for key in rule:
            if key not in ("name", "enabled", "match", "actions"):
                raise RuleError("key", n, str(key)[:40])
        if not isinstance(rule.get("name", ""), str) or len(rule.get("name", "")) > 80:
            raise RuleError("name", n)
        if not isinstance(rule.get("enabled", True), bool):
            raise RuleError("enabled", n)
        match = rule.get("match", {})
        if not isinstance(match, dict):
            raise RuleError("match", n)
        for key, value in match.items():
            if key in ("known_bad", "watchlist"):
                if not isinstance(value, bool):
                    raise RuleError("bool", n, key)
            elif key in ("protocol", "country"):
                values = value if isinstance(value, list) else [value]
                if not values or not all(isinstance(v, str) and v for v in values):
                    raise RuleError("list", n, key)
            elif key == "min_hits":
                if type(value) is not int or value < 1:
                    raise RuleError("min_hits", n)
            else:
                raise RuleError("match_key", n, str(key)[:40])
        actions = rule.get("actions")
        if not isinstance(actions, list) or not actions or any(a not in ACTIONS for a in actions):
            raise RuleError("actions", n)


def save_rules(rules: list):
    with _lock:
        os.makedirs(os.path.dirname(PLAYBOOKS_PATH), exist_ok=True)
        _conf.write_data(PLAYBOOKS_PATH, json.dumps(rules, indent=1))
    _cache["mtime"] = -1.0  # invalidace


def _as_list(v):
    if v is None:
        return None
    return v if isinstance(v, list) else [v]


def _matches(rule: dict, ev: dict, ip: str) -> bool:
    m = rule.get("match", {})
    if m.get("known_bad") and not ev.get("known_bad"):
        return False
    if m.get("watchlist") and not ev.get("_watched"):
        return False
    protos = _as_list(m.get("protocol"))
    if protos and (ev.get("protocol") or "") not in protos:
        return False
    countries = _as_list(m.get("country"))
    if countries and (ev.get("country") or "") not in countries:
        return False
    mh = m.get("min_hits")
    if mh and (_webhook_hits if ev.get("source") in ("webhook", "demo") else _hits).get(ip, 0) < int(mh):
        return False
    return True


def dry_run(rules: list, events: list) -> list:
    """What each rule would have done with the events (oldest first): [{name, events, addresses}]. Changes nothing;
    the hits of min_hits are counted within these events."""
    hits: dict = {}
    found = [[0, set()] for _ in rules]
    for ev in events:
        ip = ev.get("src_ip") or ""
        if not ip:
            continue
        hits[ip] = hits.get(ip, 0) + 1
        for i, rule in enumerate(rules):
            m = rule.get("match", {})
            rest = {k: v for k, v in m.items() if k != "min_hits"}
            if hits[ip] >= m.get("min_hits", 0) and _matches({"match": rest}, ev, ip):
                found[i][0] += 1
                found[i][1].add(ip)
    return [{"name": r.get("name", ""), "events": n, "addresses": len(a)} for r, (n, a) in zip(rules, found)]


def evaluate(ev: dict):
    """Evaluates an event against the rules and runs the actions. Returns the list of actions performed."""
    ip = ev.get("src_ip") or ev.get("ip") or ""
    if not ip:
        return []
    hits = _webhook_hits if ev.get("source") in ("webhook", "demo") else _hits
    hits[ip] = hits.get(ip, 0) + 1
    if len(hits) > 20000:
        hits.clear()
    done = []
    for n, rule in enumerate(load_rules(), 1):
        try:
            if not rule.get("enabled", True) or not _matches(rule, ev, ip):
                continue
            actions = list(rule.get("actions", []))
        except Exception as e:          # one broken rule must not switch the others off
            if (n, _cache["mtime"]) not in _reported:
                _reported.add((n, _cache["mtime"]))
                print(f"playbooks: rule {n} is broken and skipped: {e}", flush=True)
            continue
        for action in actions:
            try:
                if action == "block" and _cb["block"] and ev.get("source") not in ("webhook", "demo") \
                        and not ev.get("no_block"):     # the read token must not block, nor what is over the limit
                    _cb["block"](ip, "playbook:" + rule.get("name", "rule"),
                                 **({"short": True} if ev.get("short_block") else {}))
                    done.append("block")
                elif action == "notify" and _cb["notify"]:
                    _cb["notify"]("PLAYBOOK " + rule.get("name", ""),
                                  f"{ip} — {ev.get('protocol', '?')} ({ev.get('country', '?')})")
                    done.append("notify")
                elif action == "tag" and _cb["tag"]:
                    _cb["tag"](ip, rule.get("name", "tagged"))
                    done.append("tag")
            except Exception:
                pass
    return done
