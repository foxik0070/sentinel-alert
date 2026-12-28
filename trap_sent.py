"""What somebody sent to a service of the trap, read from its stored record: requests, lines, a login to a game.

Only for showing in the phone application (routes/phone.py). Nothing is executed or looked up. A value is shown when its name
is known to hold no password or when it is an attack (a command, a path); any other one is replaced by ***, rather too much
than too little. What looks like a password is replaced everywhere. No rule knows every password: a common word typed where a
name or a command belongs stays to be seen.
"""
import json
import re
from functools import lru_cache
from urllib.parse import unquote

MASK = "***"
MAX_BODY = 300                                          # characters of the body of a request

_ENTRY = re.compile(r"browser-like(?= \||$)|(?:basic|ua|ssh|mysql_user|mc|mc_[a-z]+|ja3|maze)=")
_SECRET = (r"(?:pass|pwd|psw|psd|pword|secret|token|api[_-]?key|auth(?!or)|cred|private[_-]?key|session|signature"
           r"|(?<![a-z])(?:pw|pin|key)(?![a-z]))")
_SECRET_KEY = re.compile(_SECRET + r"[\w.\[\]-]{0,40}[\"'\\]{0,4}\s{0,5}[=:]", re.I)
_SECRET_NAME = re.compile(_SECRET, re.I)
_SECRET_PAIR = re.compile(rf"({_SECRET}[\w.\[\]-]{{0,40}}[\"'\\]{{0,4}}\s{{0,5}}[=:]\s{{0,5}})(\\*\"[^\"]*\"?|\\*'[^']*'?|[^\s&\"'}}]+)", re.I)
_LOGIN = re.compile(r"log[_-]?[io]n|sign[_-]?[io]n|auth(?!or)|pass|pwd|psw|psd|user|account|xmlrpc|session|cred", re.I)
_USER_NAME = re.compile(r"user|login|name|mail|account|usuario|jmeno|^(?:log|uid|u|usr|nom)$", re.I)
_PLAIN_NAME = re.compile(
    r"^(?:action|act|do|method|methodname|jsonrpc|id|redirect\w*|next|lang|language|locale|page|(?:wp-)?submit|cmd|command|exec|function|func|s|q|query"
    r"|search|form|operation|option|type|mode|module|file|filename|path|dir|url|uri|host|dest_host|port|ip|country|image|entrypoint|binds|model|role"
    r"|content|messages|prompt|stream|version|encoding|xmlns(?::\w+)?|xsi:type|soap:\w+|operationname)$", re.I)
_PLAIN_VALUE = re.compile(r"\s*(?:-?\d{1,3}|\d\.\d{1,2}|true|false|null|none|yes|no|on|off)?\s*", re.I)
# The same as somebody's name: root, admin1, web.master, Administrator, ORACLE.
_NAME = re.compile(r"(?:[A-Za-z]?[a-z]{0,15}(?:[._-][a-z]{1,15}){0,2}[._-]?\d{0,3}|[A-Z]{2,14})(?:@[\w.-]{1,60})?")
# A command or a path in a value is an attack worth seeing, not a password.
_ATTACK = re.compile(r"\b(?:wget|curl|busybox|chmod|system|shell_exec|passthru|phpinfo|uname|whoami)\b|/bin/|/tmp/|/etc/|\.\./|jndi:|<\?|php://", re.I)
_HEADERS = re.compile(r"^([\w-]{0,40}(?:authorization|cookie|key|token|auth)[\w-]{0,40}[ \t]{0,5}:).*$", re.I | re.M)
_SCHEME = re.compile(r"\b(basic|bearer|digest|ntlm|negotiate)(?:\s{1,5}|%20|\+)[\w+/=.~%-]{6,}", re.I)
_IN_URL = re.compile(r"://[^\s/@:]{0,200}:[^\s]{0,200}@")
_CALL = re.compile(rf"({_SECRET}\w{{0,20}}[\"'\\]{{1,4}}\s{{0,3}},\s{{0,3}}[\"'\\]{{1,4}})[^\"'\\]+", re.I)      # call('auth', '...')
# A word of small and capital letters and digits is a password sooner than anything else. Not one: an address, a file, an
# escaped byte, a program with its version.
_WORD = re.compile(r"\w{1,10}://[^\s\"'<>;|)]+|(?:\\{1,2}x[0-9A-Fa-f]{2})+|%[0-9A-Fa-f]{2}|[^\s/;,&|<>()\"'`=:{}\[\]?%+\\]+")
_NO_PASSWORD = re.compile(
    r"(?:(?:nmap|phpmyadmin|iphone|ipad|hnap|openssh|libssh|putty|paramiko|dropbear|jsch|asyncssh|backup|android|windows|firefox|chrome|ubuntu|debian).*"
    r"|.*\.(?:sh|php\d?|html?|js|aspx?|jsp|cgi|xml|json|txt|arm\w*|mips\w*|mpsl|x86\w*|i\d86|so|dll|exe|scr|bin|py|pl|zip|gz|tar|css|png|jpe?g|ico|axd|do|action))", re.I)
_ECHOED = re.compile(r"(\b(?:echo|printf)\s)[^|;]{1,200}(\|\s{0,5}(?:sudo\s{1,5}|/[\w/]{1,20}/)?(?:ch)?passwd\b)", re.I)
_OPTION = re.compile(r"(\b(?:sshpass|mysql\w{0,10}|mariadb|useradd|usermod|adduser|plink|redis-cli)\b[^|;]{0,80}?\s-(?:p|a)\s?|\s-u\s?[\w.-]{1,40}:)[^\s|;]+")


# Attackers repeat themselves: keeping the last texts makes three months of records several times faster to read.
@lru_cache(maxsize=512)
def _clean(text) -> str:
    """Secrets that can be recognised anywhere in a text."""
    if ":" in text:
        text = _HEADERS.sub(rf"\1 {MASK}", text)
        text = _IN_URL.sub(f"://{MASK}@", text)
    low = text.lower()
    if any(x in low for x in ("basic", "bearer", "digest", "ntlm", "negotiate")):
        text = _SCHEME.sub(rf"\1 {MASK}", text)
    if "," in text:
        text = _CALL.sub(rf"\1{MASK}", text)
    if ":" in text or "=" in text:
        text = _SECRET_PAIR.sub(lambda m: m.group(1) + MASK, text)
    return text if "base64" in low else _WORD.sub(_word, text)


def _word(m) -> str:
    w = m.group(0)
    odd = 8 <= len(w) <= 64 and any(c.isdigit() for c in w) and any(c.islower() for c in w) and any(c.isupper() for c in w)
    return MASK if odd and "://" not in w and w[0] != "\\" and not _NO_PASSWORD.fullmatch(w) else w


def command(text) -> str:
    """A line typed to a shell, without the password in it."""
    if "passwd" in text:
        text = _ECHOED.sub(rf"\1{MASK} \2", text)
    return _clean(_OPTION.sub(rf"\1{MASK}", text) if " -" in text else text)


def name(text) -> str:
    """A tried name; somebody types the password there too."""
    return text if _NAME.fullmatch(text) and not _SECRET_NAME.search(text) else MASK


def _decoded(text) -> str:
    text = text.replace("+", " ")
    return unquote(unquote(text)) if "%" in text else text


def _hide(field, value, login) -> bool:
    if _SECRET_NAME.search(field):
        return True
    if not value.strip() or not login and _PLAIN_VALUE.fullmatch(value) or _PLAIN_NAME.match(field) or _ATTACK.search(value):
        return False
    return not _USER_NAME.search(field) or name(value.strip("\"' \r\n")) == MASK


def _pair(part, login) -> str:
    """One name=value of a query or a form."""
    for form in (part, _decoded(part)):
        m = _SECRET_KEY.search(form)
        if m:
            return _clean(form[:m.end()]) + MASK
    field, eq, value = part.partition("=")
    if not value:
        return MASK if login and part and not eq else _clean(part)
    plain = _decoded(field).strip()
    if not re.fullmatch(r"[\w.\[\]$ -]{1,80}", plain):
        return MASK if login else _clean(part)
    return f"{_clean(field)}={MASK}" if _hide(plain, _decoded(value), login) else _clean(part)


@lru_cache(maxsize=512)
def _target(target) -> str:
    path, *parts = re.split(r"([?&])", target)
    login = bool(_LOGIN.search(_decoded(target)))
    path = re.sub(r"(?i)/(pass(?:word|wd)?|pwd|token|secret)/[^/;]+", rf"/\1/{MASK}", path)
    m = _SECRET_KEY.search(_decoded(path))
    out = [_clean(_decoded(path)[:m.end()]) + MASK if m else _clean(path)]
    for i in range(0, len(parts), 2):
        out += [parts[i], _pair(parts[i + 1], login)]
    return "".join(out)


_JSON = re.compile(r'\s+|"(?:[^"\\]|\\.)*"?|[{}\[\],:]|[^\s"{}\[\],:]+', re.S)


def _json_body(body, login) -> str:
    tokens, out, field = _JSON.findall(body), [], ""
    for i, t in enumerate(tokens):
        if t.isspace() or t in "{}[],:":
            field = field if t != "[" or _PLAIN_NAME.match(field) else ""      # a list may hold a name and its password
            out.append(t)
            continue
        after = next((x for x in tokens[i + 1:i + 3] if not x.isspace()), "")
        if after == ":":
            field = t.strip("\"'\\ ")
            out.append(_clean(t))
        else:
            out.append(MASK if _hide(field, t.strip("\"'"), login) else _clean(t))
    return "".join(out)


_CDATA = re.compile(r"<!\[CDATA\[(.*?)(?:\]\]>|\Z)", re.S)
_ATTRIBUTE = re.compile(r"([\w:.-]{0,40})(\s{0,5}=\s{0,5})(\"[^\"]*\"?|'[^']*'?)")


def _xml_body(body, login) -> str:
    body = _CDATA.sub(lambda m: f"<![CDATA[{_clean(m.group(1)) if _ATTACK.search(m.group(1)) else MASK}]]>", body)
    body = _ATTRIBUTE.sub(lambda m: m.group(1) + m.group(2) + (f'"{MASK}"' if _hide(m.group(1), m.group(3).strip("\"'"), login) else m.group(3)), body)

    def text(m):
        tag = re.split(r"[\s:]", m.group(1))[0]
        hide = not m.group(2).isspace() and _hide(tag, m.group(2), login)
        return f"<{_clean(m.group(1))}>" + (MASK if hide else _clean(m.group(2)))
    return re.sub(r"<([^<>]*)>([^<]+)", text, body)


def _multipart(body, login) -> str:
    out = []
    for part in re.split(r"(?:^|\r?\n)--", body):
        head, blank, value = re.sub(r"\r\n", "\n", part).partition("\n\n")
        m = re.search(r'name="([^"\n]{0,80})"(?:; filename="([^"\n]{0,200})")?', head)
        if m and blank:
            out.append(f"{_clean(m.group(1))}=" + (_clean(m.group(2) or "") + " " + (MASK if _hide(m.group(1), value, login) else _clean(value))).strip())
    return "\n".join(out)


@lru_cache(maxsize=512)
def _body(target, body) -> str:
    body = body.strip()
    if not body:
        return ""
    login = bool(_LOGIN.search(_decoded(target)) or _LOGIN.search(_decoded(body)))
    if 'name="' in body and body.startswith("--"):
        return _multipart(body, login)
    if body[0] in "{[":
        return _json_body(body, login)
    if body[0] == "<" and not body.startswith("<?php"):
        return _xml_body(body, login)
    if "=" in body:
        return "".join(_pair(p, login) if i % 2 == 0 else p for i, p in enumerate(re.split(r"(&|\r?\n)", body)))
    one = len(body) <= 64 and not re.search(r"\s", body) and not _ATTACK.search(body)      # one word and nobody knows what it is
    return MASK if login or one else _clean(body)


_REQUEST = re.compile(r"^([A-Za-z-]{2,20}) (\S.*?)(?: (HTTP/\d(?:\.\d)?))?\r?$", re.M)
_NEXT_REQUEST = re.compile(r"^[A-Z-]{3,20} \S.* HTTP/1\.[01]\r?$", re.M)
_AGENT = re.compile(r"^User-Agent:[ \t]*(.{1,400}?)\s*$", re.I | re.M)


def _http(text) -> list:
    out, starts = [], [0, *(m.start() for m in _NEXT_REQUEST.finditer(text) if m.start())]
    for start, end in zip(starts, [*starts[1:], len(text)]):
        part = text[start:end]
        m = _REQUEST.match(part)
        if not m or not (m.group(3) or m.group(2)[0] in "/*"):
            continue
        blank = re.search(r"\r?\n\r?\n", part)
        head, body = (part[:blank.start()], part[blank.end():]) if blank else (part, "")
        agent, body = _AGENT.search(head), _body(m.group(2), body)
        out.append(_item("http", f"{m.group(1)} {_target(m.group(2))}", [("body", body[:MAX_BODY])] if body else [],
                         agent=_clean(agent.group(1))[:300] if agent else "", cut=len(body) > MAX_BODY))
    return out


def _item(kind, text="", fields=(), agent="", cut=False) -> dict:
    return {"kind": kind, "text": text, "fields": tuple(fields), "agent": agent, "cut": cut}


def _foreign(text) -> list:
    """Something that belongs to another service, under its own name. The bytes that are no text were stored as U+FFFD."""
    first = text.split("\n", 1)[0].strip("\r")
    if text.startswith("\x16\x03"):
        return [_item("tls")]
    if text.startswith("SSH-"):
        return [_item("ssh", "-".join([*first[:255].split("-", 2)[:2], *map(_clean, first[:255].split("-", 2)[2:])]))]
    if m := re.match(r"MGLNDD_[\w.:-]{0,80}", text):
        return [_item("scan", m.group(0))]
    if re.match(r"[A-Z]{3,12} sips?:", text):
        return [_item("sip", _clean(first[:300]))]
    if re.match(r"[A-Za-z-]{2,20} \S.* HTTP/\d", first):
        return _http(text)
    if text.startswith("RFB "):
        return [_item("vnc", first[:12])]
    if text.startswith("\x03\x00") and "\ufffd" in text[:12]:
        m = re.search(r"Cookie: mstshash=([^\r\n]{1,64})", text)
        return [_item("rdp", fields=[("name", name(m.group(1)))] if m else [])]
    if (at := text[:16].find("SMB")) > 0:
        dialects = dict.fromkeys(re.findall(r"\x02([\x20-\x7e]{3,40})\x00", text))
        return [_item("smb", fields=[("version", "2/3" if text[at + 3:at + 4] == "@" else "1"), *([("dialects", ", ".join(dialects))] if dialects else [])])]
    return []


# ---- text services: one entry for a line ----
_TELNET = re.compile("\ufffd\ufffd[\x18\x1f\x20\x27][^\ufffd\r\n]{1,60}\ufffd\ufffd|\ufffd\ufffd[\x00-\x27]")
_SHELL = re.compile(r"/[\w.-]+/|(?:enable|system|shell|linuxshell|sh|bash|ash|busybox|cat|cd|chmod|config|cp|curl|dd|echo|exit|export|free|ftpget|help"
                    r"|history|id|iptables|kill|killall|ls|mkdir|mount|mv|nproc|ping|printf|ps|pwd|quit|rm|run|show|sleep|tftp|top|uname|uptime|w|wget"
                    r"|while|whoami)(?![\w.@!-])")
_FTP = ("USER PASS ACCT CWD CDUP QUIT REIN PORT PASV TYPE STRU MODE RETR STOR STOU APPE ALLO REST RNFR RNTO ABOR DELE RMD MKD PWD LIST NLST SITE "
        "SYST STAT HELP NOOP FEAT OPTS AUTH PBSZ PROT EPSV EPRT MLSD MLST SIZE MDTM CLNT ADAT").split()
_SMTP = "HELO EHLO MAIL RCPT DATA RSET VRFY EXPN HELP NOOP QUIT STARTTLS AUTH BDAT".split()


def _telnet(text) -> list:
    """The trap asks for a name and never answers: the first line is the name, the second the password. Later lines may be
    another name and password, so only those that begin as a command are kept."""
    text = _TELNET.sub("", text).replace("\ufffd", "").lstrip("\x00")
    named = text[:1] not in ("\r", "\n")                # an empty line first: nobody knows which line is the name
    lines = [x for x in (y.strip() for y in re.split(r"[\r\n\x00]+", text)) if x]
    out = [_item("name", name(lines[0]))] if lines and named else []
    return out + [_item("line", command(x)) for i, x in enumerate(lines) if i > 1 and _SHELL.match(x)]


def _verbs(text, verbs, secret) -> list:
    out = []
    for line in re.split(r"[\r\n]+", text):
        verb, *rest = line.split()[:20] or [""]
        if verb.upper() not in verbs:
            continue
        if verb.upper() == "USER":
            rest = [name(w) for w in rest]
        at = 0 if verb.upper() in secret else next((i for i, w in enumerate(rest, 1) if _SECRET_NAME.search(w)), None)
        out.append(_item("line", _clean(" ".join([verb, *rest])) if at is None or at == len(rest) else _clean(" ".join([verb, *rest[:at]])) + f" {MASK}"))
    return out


def _resp(text, p):
    """(words, next position) of one command in the form *N $len word …; None = cut or broken."""
    m = re.compile(r"\*(\d{1,4})\r\n").match(text, p)
    if not m:
        return None
    words, p, one = [], m.end(), re.compile(r"\$(\d{1,5})\r\n")
    for _ in range(int(m.group(1))):
        size = one.match(text, p)
        if not size:
            return None
        end = size.end() + int(size.group(1))
        if text[end:end + 2] != "\r\n":                 # not only plain letters: characters are fewer than bytes
            end = text.find("\r\n", size.end())
            if end < 0:
                return None
        words.append(text[size.end():end])
        p = end + 2
    return words, p


_REDIS_SECRET = re.compile(r"^(?:auth2?|requirepass|masterauth|masteruser|setuser|echo)$|pass", re.I)
_REDIS = set(("PING INFO QUIT COMMAND FLUSHALL FLUSHDB SAVE BGSAVE DBSIZE ROLE MONITOR TIME SYNC PSYNC HELLO LASTSAVE MULTI EXEC SHUTDOWN CONFIG "
              "SET SETEX GET DEL KEYS SCAN TYPE SLAVEOF REPLICAOF EVAL EVALSHA SCRIPT MODULE CLIENT CLUSTER SELECT AUTH ACL MIGRATE EXISTS ECHO").split())


def _redis(text) -> list:
    out, p, wait = [], 0, False                         # wait: AUTH without a password, which may follow alone
    while p < len(text):
        got = _resp(text, p)
        if got:
            words, p = got
        elif text[p] == "*":                            # the rest cannot be told apart from a password
            break
        else:
            end = text.find("\n", p)
            end = len(text) if end < 0 else end
            words, p = text[p:end].strip().split(" "), end + 1
            if words[0].upper() not in _REDIS or wait and len(words) == 1:
                continue
        if not words or not re.fullmatch(r"[A-Za-z][A-Za-z.]{1,30}", words[0]):
            continue
        at = next((i for i, w in enumerate(words) if _REDIS_SECRET.search(w)), None)
        wait = at is not None and at == len(words) - 1
        out.append(_item("line", _clean(" ".join(words)) if at is None else _clean(" ".join(words[:at + 1])) + (f" {MASK}" if not wait else "")))
    return out


# ---- Minecraft ----
_MC = {4: "1.7.2–1.7.5", 5: "1.7.6–1.7.10", 47: "1.8", 107: "1.9", 108: "1.9.1", 109: "1.9.2", 110: "1.9.3–1.9.4", 210: "1.10", 315: "1.11",
       316: "1.11.1–1.11.2", 335: "1.12", 338: "1.12.1", 340: "1.12.2", 393: "1.13", 401: "1.13.1", 404: "1.13.2", 477: "1.14", 480: "1.14.1",
       485: "1.14.2", 490: "1.14.3", 498: "1.14.4", 573: "1.15", 575: "1.15.1", 578: "1.15.2", 735: "1.16", 736: "1.16.1", 751: "1.16.2",
       753: "1.16.3", 754: "1.16.4–1.16.5", 755: "1.17", 756: "1.17.1", 757: "1.18–1.18.1", 758: "1.18.2", 759: "1.19", 760: "1.19.1–1.19.2",
       761: "1.19.3", 762: "1.19.4", 763: "1.20–1.20.1", 764: "1.20.2", 765: "1.20.3–1.20.4", 766: "1.20.5–1.20.6", 767: "1.21–1.21.1",
       768: "1.21.2–1.21.3", 769: "1.21.4", 770: "1.21.5", 771: "1.21.6", 772: "1.21.7–1.21.8", 773: "1.21.9–1.21.10",
       774: "1.21.11"}
_MC_LOGIN = re.compile(r"(?<!\w)(/?(?:l|login|reg|register|changepassword|changepw|unregister|authme|auth|pin|2fa|totp|otp|code|pass|password)\s).*", re.I | re.S)


def _minecraft(entries) -> list:
    d = {}
    for e in entries:
        field, _, value = e.partition("=")
        d.setdefault(field, []).append(value)
    kind = {"status": "mc-list", "login": "mc-login", "legacy-ping": "mc-ping"}.get(d.get("mc", [""])[0])
    if not kind:
        return []
    fields = []
    if number := d.get("mc_proto", [""])[0]:
        known = _MC.get(int(number)) if number.isdecimal() else None
        fields.append(("version", f"{known} ({number})" if known else number))
    fields += [(label, d[key][0]) for label, key in (("host", "mc_host"), ("player", "mc_user")) if d.get(key, [""])[0]]
    if d.get("mc_next"):
        fields.append(("sent", "\n".join(_clean(_MC_LOGIN.sub(rf"\1{MASK}", x)) for x in d["mc_next"])))
    return [_item(kind, fields=fields)]


def items(service, payload) -> list:
    """What one record holds, in order: [{"kind", "text", "fields": ((name, value), …), "agent", "cut"}]."""
    payload, entries = payload or "", []
    head, end, text = payload.partition("] ")
    if end and head[:1] == "[" and _ENTRY.match(head[1:]):
        entries = head[1:].replace("]\u00a0", "] ").split(" | ")
    else:
        text = payload
    if service == "minecraft" and (out := _minecraft(entries)):
        return out
    user = next((e[11:] for e in entries if e.startswith("mysql_user=")), "")
    if service == "mysql" and user:
        return [_item("mysql", fields=[("name", name(user))])]
    if not text.strip("\x00\r\n "):
        return [_item("nothing")]
    out = _http(text) if service == "http" else []
    out = out or _foreign(text)
    if not out:
        out = (_telnet(text) if service == "telnet" else _redis(text) if service == "redis" else _verbs(text, _FTP, ("PASS", "ACCT", "ADAT")) if service == "ftp"
               else _verbs(text, _SMTP, ("AUTH",)) if service == "smtp" else [])
    return out or [_item("other")]


def masked(service, payload) -> str:
    """A record as one text without the passwords, for who may read but not everything: a viewer, the API token."""
    out, head = [], (payload or "").partition("] ")
    if head[1] and (_ENTRY.match(head[0][1:]) or head[0].startswith(("[login=", "[cmd="))):
        for e in head[0][1:].split(" | "):
            field, eq, value = e.partition("=")
            if field in ("login", "basic"):
                value = name(value.partition(":")[0]) + ":" + MASK if ":" in value else MASK
            elif field == "mysql_user":
                value = name(value)
            elif field == "mc_next":
                value = _clean(_MC_LOGIN.sub(rf"\1{MASK}", value))
            elif field not in ("ja3", "maze", "notice", "mc_user"):
                value = command(value)
            out.append(field + eq + value)
    text = "" if service == "ssh" else "\n".join(
        " ".join([i["text"] or "" if i["text"] or i["fields"] else f"({i['kind']})", *(f"{n}: {v}" for n, v in i["fields"])]).strip()
        for i in items(service, payload) if i["kind"] != "nothing")
    return (f"[{' | '.join(out)}] " if out else "") + text


def key(item) -> str:
    """The same for the same thing sent again; the user agent does not matter."""
    return json.dumps([item["kind"], item["text"], item["fields"]], ensure_ascii=False)
