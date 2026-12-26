"""Escalating blocks: an address that comes back after a block expired is blocked longer each time."""
import time

import escalation


def _db(tmp_path):
    return str(tmp_path / "e.db")


def test_parse_steps():
    assert escalation.parse("1d, 1w ,4w") == ["1d", "1w", "4w"]
    assert escalation.parse("") == []
    assert escalation.parse("1d,bogus,1w") == []          # one bad step disables it rather than guessing
    assert escalation.parse("1d;rm") == []


def test_first_block_uses_first_step_then_grows(tmp_path):
    db, steps = _db(tmp_path), ["1d", "1w", "4w"]
    assert escalation.next_timeout("203.0.113.5", steps, db=db, now=1000) == "1d"
    assert escalation.next_timeout("203.0.113.5", steps, db=db, now=2000) == "1w"
    assert escalation.next_timeout("203.0.113.5", steps, db=db, now=3000) == "4w"
    assert escalation.next_timeout("203.0.113.5", steps, db=db, now=4000) == "4w"   # stays at the last step


def test_addresses_are_independent(tmp_path):
    db, steps = _db(tmp_path), ["1d", "1w"]
    escalation.next_timeout("203.0.113.5", steps, db=db, now=1)
    assert escalation.next_timeout("203.0.113.6", steps, db=db, now=2) == "1d"


def test_forgotten_after_quiet_period(tmp_path):
    db, steps = _db(tmp_path), ["1d", "1w"]
    escalation.next_timeout("203.0.113.5", steps, db=db, now=1000)
    later = 1000 + escalation.FORGET_AFTER + 1
    assert escalation.next_timeout("203.0.113.5", steps, db=db, now=later) == "1d"


def test_no_steps_returns_none(tmp_path):
    assert escalation.next_timeout("203.0.113.5", [], db=_db(tmp_path)) is None


def test_level_is_readable(tmp_path):
    db = _db(tmp_path)
    assert escalation.level("203.0.113.5", db=db) == 0
    escalation.next_timeout("203.0.113.5", ["1d", "1w"], db=db, now=time.time())
    assert escalation.level("203.0.113.5", db=db) == 1
