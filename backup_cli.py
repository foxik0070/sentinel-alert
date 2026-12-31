"""Backups of Alert from the command line, with the service stopped or on a machine that has none yet:

    /opt/sentinel-alert/venv/bin/python3 /opt/sentinel-alert/backup_cli.py --new-key [--key-file FILE]
    ... backup_cli.py --check FILE [--identity KEYFILE]
    ... backup_cli.py --restore FILE [--identity KEYFILE] [--replace] [--databases-only]
"""
import argparse
import os
import re
import sys

WHY = {"denied": "the service may not read it", "absent": "the configuration names it, but it is not there", "large": "it is too large",
       "link": "it is a link", "private_key": "it holds a private key of backups, which does not belong on the server",
       "old_copy": "an old copy", "download": "Alert downloads it again, or put it back by hand"}


def _parser():
    p = argparse.ArgumentParser(description="Backups of Sentinel Alert")
    what = p.add_mutually_exclusive_group(required=True)
    what.add_argument("--restore", metavar="FILE", help="restore from this encrypted backup; the service must be stopped")
    what.add_argument("--check", metavar="FILE", help="check this backup and change nothing")
    what.add_argument("--new-key", action="store_true", help="make a key pair; the public key goes to the configuration, the private one only to you")
    p.add_argument("--identity", metavar="KEYFILE", help="the file with the private key (AGE-SECRET-KEY-1...)")
    p.add_argument("--replace", action="store_true", help="overwrite an existing installation; the replaced files stay as *.pre-restore")
    p.add_argument("--databases-only", action="store_true", help="leave the configuration and the keys of this machine as they are")
    p.add_argument("--key-file", metavar="FILE", help="write the private key into this new file instead of showing it")
    p.add_argument("--print-only", action="store_true", help="do not touch the configuration, only show the line for it")
    return p


def main(argv=None):
    args = _parser().parse_args(argv)
    if os.path.dirname(os.path.abspath(__file__)) == "/opt/sentinel-alert":       # what the unit of the package sets for the service
        os.environ.setdefault("SENTINEL_PATHS_DATA_DIR", "/var/lib/sentinel-alert")
    import age_file
    import backup
    import backup_archive
    try:
        if args.new_key:
            return _new_key(args)
        keys = ()
        if args.identity:
            with open(args.identity) as f:
                keys = age_file.identities(f.read(1 << 20))
        if args.check:
            return _show_check(backup_archive.verify(args.check, keys))
        return _show_restore(backup.restore(args.restore, keys, args.replace, args.databases_only))
    except (OSError, EOFError, ValueError, backup_archive.BackupError) as e:
        print("failed:", e, file=sys.stderr)
        return 1


def _list(title, rows):
    if rows:
        print(title)
        for r in rows:
            print("  %s (%s)" % (r.get("path"), " ".join(x for x in (WHY.get(r.get("why"), r.get("why")), r.get("detail")) if x)))


def _show_check(r):
    for f in r["files"]:
        print("%-8s %s" % ("ok" if f["ok"] else "BAD", f["name"] + ("" if f["ok"] else ": " + f["detail"])))
    if r.get("error"):
        print("BAD     ", r["error"])
    if "contents" in r["not_verified"]:
        print("Not checked without the private key: that the key opens it, and the files inside (add --identity KEYFILE).")
    if "changes" in r["not_verified"]:
        print("Not checked: whether the file has changed since it was made (FILE.json is not next to it).")
    _list("Not in the backup:", r.get("missing"))
    print("The backup is good." if r["ok"] and not r["not_verified"] else "Nothing wrong was found." if r["ok"] else "The backup CANNOT be used.")
    return 0 if r["ok"] else 1


def _show_restore(r):
    for p in r["restored"]:
        print("restored", p)
    if r["kept"]:
        print("The replaced files stay beside them as *%s." % r["kept"])
    if r["aside"]:
        print("These lay outside the directories of Alert. Look at them and copy by hand what you need:")
        for p in r["aside"]:
            print(" ", p)
    _list("Not restored, because it was not in the backup:", r["missing"])
    _list("Left out on purpose:", r["left_out"])
    if r["notes"]:
        print("These had an access list (ACL), which is not restored; installing the package again sets those it needs:")
        for n in r["notes"]:
            print(" ", n["path"])
    print("Done. Start the service, sign in and delete the file with the private key from this machine.")
    return 0


def _new_key(args):
    import age_file
    import conf
    if args.key_file:
        target = os.path.realpath(args.key_file)
        for d in (os.path.dirname(conf.CONF_PATH), conf.DATA_DIR, os.path.dirname(os.path.abspath(__file__))):
            if target.startswith(os.path.realpath(d) + os.sep):
                raise ValueError("the private key does not belong into %s: choose a directory of your own" % d)
    elif not sys.stdout.isatty():
        raise ValueError("the private key would end in a file or a log: run this in a terminal, or add --key-file FILE")
    private, public = age_file.new_identity()
    text = "# private key of the backups of Sentinel Alert\n# public key: %s\n%s\n" % (public, private)
    if args.key_file:
        with open(os.open(args.key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "w") as f:
            f.write(text)
        print("The private key is in %s. Move it to your vault and delete it here: Alert does not need it." % args.key_file)
    else:
        print("Private key, shown only now. Put it into your vault; without it no backup can be opened:\n\n%s" % text)
    print("Public key:  %s\nFingerprint: %s\n" % (public, age_file.fingerprint(public)))
    if args.print_only or not os.path.isfile(conf.CONF_PATH) or not _store(conf.CONF_PATH, public):
        print("Put this into sentinel-alert.conf on the server and restart the service:\n\n[db]\nbackup_public_key = %s" % public)
    else:
        print("The public key is in %s; restart the service. When a tool such as Ansible writes that file, add [db] backup_public_key there too."
              % conf.CONF_PATH)
    return 0


def with_key(text, public):
    """The text of the configuration with [db] backup_public_key set and everything else as it was."""
    lines = text.splitlines()
    line = "backup_public_key = " + public
    at = next((i for i, x in enumerate(lines) if x.strip().lower() == "[db]"), None)
    if at is None:
        return "\n".join(lines + ["", "[db]", line]) + "\n"
    end = next((i for i in range(at + 1, len(lines)) if lines[i].startswith("[")), len(lines))
    old = next((i for i in range(at + 1, end) if re.match(r"backup_public_key\s*[=:]", lines[i], re.I)), None)
    lines[at + 1 if old is None else old:at + 1 if old is None else old + 1] = [line]
    return "\n".join(lines) + "\n"


def _store(path, public):
    try:
        with open(path, "r+") as f:                     # in place: owner, mode and access list stay
            new = with_key(f.read(), public)
            f.seek(0)
            f.write(new)
            f.truncate()
        return True
    except OSError as e:
        print("%s cannot be written: %s" % (path, e.strerror))
        return False


if __name__ == "__main__":
    raise SystemExit(main())
