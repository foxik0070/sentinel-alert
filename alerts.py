"""Alerting engine + watchlist.

Watchlist: data/watchlist.json — an array of entries: exact IP ("1.2.3.4"),
prefix ("1.2.3.") or CIDR ("1.2.3.0/24").
Notifications: ntfy (POST to the topic URL) and/or a Telegram bot — the [alerts] section in the configuration.
"""
import base64
import ipaddress
import json
import os
import queue
import threading
import time
import urllib.request
import conf as _conf
import netguard
import texts
import windows

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WATCHLIST_PATH = os.path.join(_conf.DATA_DIR, "watchlist.json")

_lock = threading.Lock()
_cfg = {"enabled": False, "ntfy_url": "", "telegram_token": "", "telegram_chat": "",
        "slack_webhook": "", "discord_webhook": "", "rocketchat_webhook": "",
        "smtp_host": "", "smtp_ca": "", "smtp_port": 587, "smtp_user": "", "smtp_pass": "", "smtp_to": "",
        "syslog_host": "", "syslog_port": 514, "quiet_hours": "",
        "ntfy_only": "", "telegram_only": "", "slack_only": "", "discord_only": "", "rocketchat_only": "",
        "email_only": "", "syslog_only": ""}
KINDS = ("service", "attack", "network", "system")
_held: list = []            # (title, message, kind) kept back during the quiet hours
HELD_MAX = 200
_wl_cache = {"stamp": None, "items": []}


def configure(**kwargs):
    """Updates the configuration of alerting channels (known keys only)."""
    for k, v in kwargs.items():
        if k in _cfg:
            _cfg[k] = v


def load_watchlist() -> list:
    """Returns the watchlist; read again when the file changes."""
    try:
        st = os.stat(WATCHLIST_PATH)
    except OSError:
        return []
    # not the time alone: two writes within one step of the file system clock have the same one
    m = (st.st_mtime_ns, st.st_ino, st.st_size)
    if m != _wl_cache["stamp"]:
        try:
            with open(WATCHLIST_PATH) as f:
                data = json.load(f)
            _wl_cache.update(stamp=m, items=data if isinstance(data, list) else [])
        except Exception:
            _wl_cache.update(stamp=m, items=[])
    return list(_wl_cache["items"])


def save_watchlist(items: list):
    with _lock:
        _conf.write_data(WATCHLIST_PATH, json.dumps(sorted({str(i).strip() for i in items if str(i).strip()}), indent=1))
        _wl_cache["stamp"] = None          # the new file may get the number and the time of the replaced one


def valid_entry(entry: str) -> bool:
    """An address, a network (CIDR) or the beginning of IPv4 addresses ending with a dot ("192.0.2.")."""
    if entry.endswith("."):
        parts = entry[:-1].split(".")
        return len(parts) < 4 and all(p.isascii() and p.isdigit() and int(p) < 256 for p in parts)
    try:
        if "/" in entry:
            ipaddress.ip_network(entry, strict=False)
        else:
            ipaddress.ip_address(entry)
    except ValueError:
        return False
    return True


def is_watched(ip: str) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for entry in load_watchlist():
        entry = str(entry).strip()
        if not entry:
            continue
        if "/" in entry:
            try:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        elif entry.endswith("."):
            if ip.startswith(entry):
                return True
        elif entry == ip:
            return True
    return False


def _header_text(text: str) -> str:
    """HTTP header value: plain ASCII as is, otherwise RFC 2047 (ntfy decodes it)."""
    try:
        text.encode("ascii")
        return text
    except UnicodeEncodeError:
        return "=?UTF-8?B?" + base64.b64encode(text.encode()).decode() + "?="


# One sender and a bounded queue: a wave of hits must not start a thread and a message for every one of them.
GROUP_SECONDS = 1800                    # one push per watched address in this time, the next one says how many came
_queue: queue.Queue = queue.Queue(maxsize=100)
_groups: dict = {}                      # (title, group) -> [time of the last push, hits held back since]
_sender = None


def notify(title: str, message: str, group: str = None, kind: str = "system", critical: bool = False):
    """Fire-and-forget push — never blocks the caller. `group` (an address) limits how often it is repeated.
    During the quiet hours only a critical message is sent, the others wait for the summary."""
    if not _cfg["enabled"]:
        return
    with _lock:
        if group:
            now, key = time.monotonic(), (title, group)
            seen = _groups.get(key)
            if seen and now - seen[0] < GROUP_SECONDS:
                seen[1] += 1
                return
            if seen and seen[1]:
                message += " " + texts.t("repeated", n=seen[1])
            if len(_groups) >= 5000:
                _groups.clear()
            _groups[key] = [now, 0]
    if not critical and windows.active(_cfg["quiet_hours"]):
        with _lock:
            if len(_held) < HELD_MAX:
                _held.append((title, message, kind))
        return
    _enqueue(title, message, kind, critical)


def flush_quiet() -> None:
    """Called every minute: after the quiet hours sends what waited as one message."""
    with _lock:
        if not _held or windows.active(_cfg["quiet_hours"]):
            return
        held, _held[:] = list(_held), []
    lines = [f"{title}: {message}" for title, message, _ in held[:20]]
    if len(held) > 20:
        lines.append(texts.t("repeated", n=len(held) - 20))
    _enqueue(texts.t("quiet_title", n=len(held)), "\n".join(lines), ",".join(sorted({k for _, _, k in held})), False)


def _enqueue(title: str, message: str, kind: str, critical: bool) -> None:
    global _sender
    with _lock:
        if _sender is None or not _sender.is_alive():
            _sender = threading.Thread(target=_send_queued, daemon=True)
            _sender.start()
    try:
        _queue.put_nowait((title, message, kind, critical))
    except queue.Full:
        print(f"alerts: too many messages waiting, not sent: {title}", flush=True)


def _send_queued():
    while True:
        title, message, kind, critical = _queue.get()
        try:
            _notify_sync(title, message, kind, critical)
        except Exception as e:
            print(f"alerts: message not sent: {e!r}", flush=True)


_last: dict = {}          # channel -> {"ts", "ok", "error"} of the last message sent through it


def _channels() -> list:
    """(name, sender) of every channel that is configured."""
    out = []
    if _cfg["ntfy_url"]:
        out.append(("ntfy", _send_ntfy))
    if _cfg["telegram_token"] and _cfg["telegram_chat"]:
        out.append(("telegram", _send_telegram))
    for name, text in (("slack", lambda t, m: {"text": f"*{t}*\n{m}"}), ("discord", lambda t, m: {"content": f"**{t}**\n{m}"}),
                       ("rocketchat", lambda t, m: {"text": f"*{t}*\n{m}"})):
        if _cfg[name + "_webhook"]:
            out.append((name, lambda t, m, url=_cfg[name + "_webhook"], text=text: _post_json(url, text(t, m))))
    if _cfg["smtp_host"] and _cfg["smtp_to"]:
        out.append(("email", _send_email))
    if _cfg["syslog_host"]:
        out.append(("syslog", _send_syslog))
    return out


def _why(e: Exception) -> str:
    """A failure in words that carry no URL: the address of a webhook or of the Telegram API holds its token."""
    code = getattr(e, "code", None) or getattr(e, "smtp_code", None)
    reason = getattr(e, "reason", None)
    detail = f" {code}" if code else f": {reason}" if isinstance(reason, (str, OSError)) else ""
    return f"{type(e).__name__}{detail}"[:120]


def wanted(only: str, kind: str, critical: bool) -> bool:
    """Does a channel limited to `only` (kinds and/or "critical", comma separated; empty = all) take the message?"""
    names = {n.strip().lower() for n in str(only).split(",") if n.strip()}
    return not names or (critical and "critical" in names) or bool(names & set(kind.split(",")))


def _notify_sync(title: str, message: str, kind: str = None, critical: bool = False) -> dict:
    """Sends through every configured channel that takes such a message (`kind` None: all of them, the test);
    returns what happened with each."""
    done = {}
    for name, send in _channels():
        if kind is not None and not wanted(_cfg[name + "_only"], kind, critical):
            continue
        try:
            send(title, message)
            done[name] = {"ts": int(time.time()), "ok": True, "error": ""}
        except Exception as e:
            done[name] = {"ts": int(time.time()), "ok": False, "error": _why(e)}
            print(f"alerts: {name}: message not sent: {done[name]['error']}", flush=True)
    _last.update(done)
    return done


def test() -> dict:
    """A test message through every configured channel, also while alerting is off."""
    return _notify_sync("Sentinel-Alert", texts.t("alert_test"))


def status() -> dict:
    return {"enabled": _cfg["enabled"], "channels": {name: _last.get(name) for name, _ in _channels()}}


def _send_ntfy(title: str, message: str):
    req = urllib.request.Request(_cfg["ntfy_url"], data=message.encode(),
                                 headers={"Title": _header_text(title), "Priority": "high"})
    netguard.urlopen(req, timeout=10).close()


def _send_telegram(title: str, message: str):
    _post_json(f"https://api.telegram.org/bot{_cfg['telegram_token']}/sendMessage",
               {"chat_id": _cfg["telegram_chat"], "text": f"{title}\n{message}"})


def _send_email(title: str, message: str):
    import smtplib
    import ssl
    from email.message import EmailMessage
    msg = EmailMessage()
    msg["Subject"] = f"[Sentinel-Alert] {title}"
    msg["From"] = _cfg["smtp_user"] or "sentinel@localhost"
    msg["To"] = _cfg["smtp_to"]
    msg.set_content(message)
    # the certificate is checked: the password goes over this connection
    context = ssl.create_default_context(cafile=_cfg["smtp_ca"] or None)
    port = int(_cfg["smtp_port"])
    implicit = port == 465
    server = (smtplib.SMTP_SSL(_cfg["smtp_host"], port, timeout=15, context=context) if implicit
              else smtplib.SMTP(_cfg["smtp_host"], port, timeout=15))
    with server as s:
        if not implicit:
            s.starttls(context=context)
        if _cfg["smtp_user"]:
            s.login(_cfg["smtp_user"], _cfg["smtp_pass"])
        s.send_message(msg)


def _send_syslog(title: str, message: str):
    # RFC 5424 over UDP; facility 16 (local0), severity 4 (warning) → pri 132
    import socket
    host = socket.gethostname()
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    pkt = f"<132>1 {ts} {host} sentinel-alert - - - {title}: {message}"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(pkt.encode(), (_cfg["syslog_host"], int(_cfg["syslog_port"])))


def _post_json(url: str, payload: dict):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={"Content-Type": "application/json"})
    netguard.urlopen(req, timeout=10).close()
