"""What would go wrong, before a restart. Reads only, prints one line per check, exits 1 when something fails:

    /opt/sentinel-alert/venv/bin/python3 /opt/sentinel-alert/selfcheck_cli.py --check
"""
import os
import socket
import sys

if os.path.dirname(os.path.abspath(__file__)) == "/opt/sentinel-alert":       # what the unit of the package sets for the service
    os.environ.setdefault("SENTINEL_PATHS_DATA_DIR", "/var/lib/sentinel-alert")

import conf  # noqa: E402
import geoip  # noqa: E402
import netbind  # noqa: E402


def _config():
    bad = []
    for section in conf._c.sections():
        for key, value in conf._c.items(section):
            problem = conf.value_problem(section, key, value)
            if problem:
                bad.append(f"[{section}] {key}: expected {problem}")
    return bad


def _port_free(host: str, port: int) -> str:
    try:
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((host, port))
    except OSError as e:
        return f"{host}:{port}: {e.strerror} (expected while the service runs)"
    return ""


def checks() -> list:
    """(level, name, detail): level "ok", "warn" or "fail" (fail: the service would not work)."""
    out = []
    exists = os.path.exists(conf.CONF_PATH)
    out.append(("ok" if exists else "warn", "configuration", conf.CONF_PATH if exists else f"{conf.CONF_PATH} missing"))
    out += [("fail", "configuration", line) for line in _config()]
    problem = conf.dir_problem(conf.DATA_DIR)
    out.append(("fail" if problem else "ok", "data directory", problem or conf.DATA_DIR))
    for name, path in (("SSH key", conf.SSH_KEY), ("router SSH key", conf.MIKROTIK_SSH_KEY)):
        used = conf.MIKROTIK_HOST if name.startswith("router") else conf.COLLECTOR_ENABLED or conf.PROXY_SERVER
        if path and used:
            ok = os.access(path, os.R_OK)
            out.append(("ok" if ok else "fail", name, path if ok else f"{path} cannot be read"))
    for name, state in geoip.db_status().items():
        level = "ok" if state["state"] == "ok" else "warn"
        out.append((level, f"GeoIP {name}", state["state"]))
    try:
        why = _port_free(netbind.listen_address(conf.SERVER_HOST), conf.SERVER_PORT)
    except (OSError, ValueError, SystemExit) as e:
        why = str(e)
    out.append(("warn" if why else "ok", "web port", why or str(conf.SERVER_PORT)))
    return out


def main() -> int:
    results = checks()
    for level, name, detail in results:
        print(f"{level.upper():5} {name}: {detail}")
    return int(any(level == "fail" for level, _, _ in results))


if __name__ == "__main__":
    sys.exit(main())
