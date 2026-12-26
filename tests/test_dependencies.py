"""The package installs requirements.txt into its own venv, so an import that is not declared there
works on a developer machine and fails on an installed one (two-factor login did)."""
import ast
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# import name -> distribution, where the two differ
DISTRIBUTION: dict = {}
# not listed on purpose: it comes with a listed package
NOT_LISTED = {"starlette": "comes with fastapi", "urllib3": "comes with requests"}


def _norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _imports():
    paths = [p for p in ROOT.rglob("*.py") if not {"tests", "venv", ".venv"} & set(p.relative_to(ROOT).parts)]
    local = {p.stem for p in paths} | {"routes"}
    found = set()
    for path in paths:
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                found.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and not node.level:
                found.add(node.module.split(".")[0])
    return found - set(sys.stdlib_module_names) - local


def _declared():
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    return {_norm(re.match(r"[A-Za-z0-9._-]+", line).group()) for line in lines if line[:1].isalnum()}


def test_every_third_party_import_is_declared():
    declared = _declared()
    missing = sorted(m for m in _imports() - set(NOT_LISTED) if _norm(DISTRIBUTION.get(m, m)) not in declared)
    assert not missing, f"imported but not in requirements.txt: {missing}"


def test_hash_locks_cover_the_requirements():
    """The package installs the lock with --no-deps: what is not in the lock is not installed."""
    for lock in ROOT.glob("requirements-py*.lock"):
        locked = {_norm(n) for n in re.findall(r"^([A-Za-z0-9._-]+)==", lock.read_text(), re.M)}
        assert not _declared() - locked, f"{lock.name} lacks {sorted(_declared() - locked)}"
