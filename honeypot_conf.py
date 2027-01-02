"""Run as root before the honeypot's service starts: gives it the [honeypot] section of the configuration and nothing
else (no passwords, tokens or keys). Standard library only.

    honeypot_conf.py /etc/sentinel/sentinel-alert.conf /run/sentinel-alert-honeypot-conf/honeypot.conf
"""
import configparser
import os
import sys

# the decoy secret stays with the web service, which checks the tokens; `socket` is set by the unit itself
KEEP = ("enabled", "host", "ssh_port", "http_port", "ssh_capture", "notice", "notice_share", "maze", "maze_share", "lure", "fake_gpu", "extra_services",
        "web_maze", "web_maze_hold")


def main(source: str, target: str) -> None:
    full = configparser.ConfigParser(interpolation=None)
    if os.path.exists(source):
        with open(source) as f:
            full.read_file(f)
    part = configparser.ConfigParser(interpolation=None)
    part["honeypot"] = {k: full["honeypot"][k] for k in KEEP if full.has_option("honeypot", k)}
    tmp = target + ".new"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o640)
    with os.fdopen(fd, "w") as f:
        part.write(f)
    os.chmod(tmp, 0o640)
    group = os.stat(os.path.dirname(target)).st_gid
    os.chown(tmp, -1, group)
    os.replace(tmp, target)


if __name__ == "__main__":
    main(*sys.argv[1:3])
