"""Extra ssh options common to every ssh call of Alert.

When `SENTINEL_SSH_CONTROL_DIR` is set (the packaged unit sets it to its private runtime directory),
the connection-sharing socket goes there instead of wherever the host's ssh_config puts it
(typically ~/.ssh). A command-line `-o` wins over ssh_config, so multiplexing keeps working while the
unit's home directory stays read-only.
"""
import os


def control_opts() -> list:
    d = os.environ.get("SENTINEL_SSH_CONTROL_DIR", "").strip()
    return ["-o", f"ControlPath={d.rstrip('/')}/cm-%C"] if d else []
