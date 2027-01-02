"""Time windows written as text: maintenance of a service and the quiet hours of the notifications.

    22:00-07:00                  every day, over midnight too
    sat,sun 04:00-05:00          these weekdays (also so,ne ...); the day is the one the window starts in
    2027-01-05 02:00-03:00       once
Several windows are separated by ";".
"""
import re
from datetime import date, datetime, timedelta

_DAYS = [("mon", "po"), ("tue", "ut", "út"), ("wed", "st"), ("thu", "ct", "čt"), ("fri", "pa", "pá"), ("sat", "so"), ("sun", "ne")]
_DAY = {name: n for n, names in enumerate(_DAYS) for name in names}
_ONE = re.compile(r"(?:(?P<when>\S+)\s+)?(?P<h1>\d{1,2}):(?P<m1>\d\d)\s*-\s*(?P<h2>\d{1,2}):(?P<m2>\d\d)")


def parse(text: str) -> list:
    """[(days or date or None, start minute, end minute)]. Raises ValueError on anything it does not understand."""
    out = []
    for part in filter(None, (p.strip() for p in str(text or "").split(";"))):
        m = _ONE.fullmatch(part)
        if not m:
            raise ValueError(f"not a time window: {part[:40]}")
        h1, m1, h2, m2 = (int(m[k]) for k in ("h1", "m1", "h2", "m2"))
        start, end = h1 * 60 + m1, h2 * 60 + m2
        if h1 > 23 or m1 > 59 or m2 > 59 or end > 1440 or start == end:
            raise ValueError(f"not a time window: {part[:40]}")
        when = (m["when"] or "").lower()
        if not when or when == "daily":
            days = None
        elif when[:1].isdigit():
            days = date.fromisoformat(when)
        else:
            try:
                days = frozenset(_DAY[d] for d in when.split(","))
            except KeyError:
                raise ValueError(f"unknown day: {when[:40]}") from None
        out.append((days, start, end))
    return out


def _on(days, day: date) -> bool:
    return days is None or (day == days if isinstance(days, date) else day.weekday() in days)


def active(text: str, now: datetime = None) -> bool:
    """Is `now` inside one of the windows? A text that cannot be read is no window."""
    try:
        parsed = parse(text)
    except ValueError:
        return False
    now = now or datetime.now()
    minute = now.hour * 60 + now.minute
    today = now.date()
    for days, start, end in parsed:
        if start < end:
            if _on(days, today) and start <= minute < end:
                return True
        elif (_on(days, today) and minute >= start) or (_on(days, today - timedelta(days=1)) and minute < end):
            return True
    return False
