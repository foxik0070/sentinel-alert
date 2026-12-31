"""The backup button works over plain HTTP too: a form post there arrives with `Origin: null` (no-referrer)."""
import pathlib
import shutil
import subprocess

import pytest

JS = pathlib.Path(__file__).resolve().parents[1] / "static" / "js" / "03-core.js"

STUBS = """
const calls = [], results = [], saved = [];
global.fetch = async (url, opts) => { calls.push([url, opts.method]); return ANSWER; };
global.document = { createElement: tag => { if (tag !== 'a') throw new Error('a form is posted'); return { click() { saved.push(this.download); } }; } };
global.URL = { createObjectURL: () => 'blob:x', revokeObjectURL: () => {} };
global.showResult = (ok, msg) => results.push([ok, msg]);
global.tr = k => k;
"""


@pytest.mark.skipif(not shutil.which("node"), reason="needs node")
@pytest.mark.parametrize("answer, expected", [
    ("""{ ok: true, blob: async () => 'data', headers: { get: () => 'attachment; filename="alerts-1.db"' } }""",
     '[[["/api/backup","POST"]],["alerts-1.db"],[]]'),
    ("""{ ok: false, status: 403, json: async () => ({ error: 'cross-origin request refused' }) }""",
     '[[["/api/backup","POST"]],[],[[false,"cross-origin request refused"]]]'),
])
def test_the_backup_is_fetched_and_saved(answer, expected):
    source = JS.read_text(encoding="utf-8")
    start = source.index("function downloadBackup")
    start -= len("async ") if source[:start].endswith("async ") else 0
    body = source[start:source.index("\n}\n", start) + 3]
    script = STUBS + "const ANSWER = %s;\n" % answer + body + \
        "Promise.resolve(downloadBackup()).then(() => console.log(JSON.stringify([calls, saved, results])));"
    out = subprocess.run(["node", "-e", script], stdout=subprocess.PIPE, universal_newlines=True, check=True, timeout=20)
    assert out.stdout.strip() == expected
