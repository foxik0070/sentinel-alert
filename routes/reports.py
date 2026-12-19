"""HTML/PDF report generation and report files."""

import conf
import os
import texts
from fastapi.responses import FileResponse, JSONResponse
from fastapi import Request
from datetime import datetime
from fastapi import APIRouter

from app_core import _audit, _client_ip, _is_authed, _query


router = APIRouter()

# ── PiHole ───────────────────────────────────────────────────────────────────

# ── Trends + scheduled reports ────────────────────────────────────────────────
REPORTS_DIR = os.path.join(conf.DATA_DIR, "reports")


@router.post("/api/reports/generate-pdf")
def report_generate_pdf(request: Request):
    """Generates a PDF report from HTML via headless Chromium (if available)."""
    if not _is_authed(request, require_admin=True):
        return JSONResponse({"error": "unauthorized"}, 401)
    import shutil
    import subprocess
    import tempfile
    chromium = shutil.which("chromium") or shutil.which("chromium-browser") or shutil.which("google-chrome")
    if not chromium:
        return JSONResponse({"ok": False, "error": "Chromium is not installed"}, status_code=501)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d")
    html_path = os.path.join(tempfile.gettempdir(), f"sentinel-report-{stamp}.html")
    pdf_path = os.path.join(REPORTS_DIR, f"report-{stamp}.pdf")
    with open(html_path, "w") as f:
        f.write(_generate_report_html(request.query_params.get("lang")))
    try:
        subprocess.run(
            [chromium, "--headless", "--no-sandbox", "--disable-gpu",
             f"--print-to-pdf={pdf_path}", "--no-pdf-header-footer",
             "file://" + html_path],
            timeout=60, check=True, capture_output=True)
    except Exception as e:
        return JSONResponse({"ok": False, "error": str(e)[:120]}, status_code=500)
    finally:
        try:
            os.remove(html_path)
        except OSError:
            pass
    _audit(_client_ip(request), "report_pdf", os.path.basename(pdf_path))
    return {"ok": True, "name": os.path.basename(pdf_path)}


def _generate_report_html(lang=None) -> str:
    lang = texts.lang_or_default(lang)
    T = lambda k: texts.t(k, lang)  # noqa: E731
    top = _query(
        "SELECT src_ip, country, isp, COUNT(*) AS n FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day') GROUP BY src_ip ORDER BY n DESC LIMIT 15")
    protos = _query(
        "SELECT COALESCE(protocol,'?') AS p, COUNT(*) AS n FROM attacks "
        "WHERE ts >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day') GROUP BY p ORDER BY n DESC")
    bans = _query(
        "SELECT COUNT(*) AS n FROM ban_history WHERE timestamp >= strftime('%Y-%m-%dT%H:%M:%S','now','localtime','-1 day')")[0]["n"]
    devs = _query("SELECT COUNT(*) AS n, COALESCE(SUM(is_online),0) AS online FROM devices")[0]
    total = sum(p["n"] for p in protos)
    day = datetime.now().strftime("%Y-%m-%d")

    def _esc(v):
        return str(v).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    proto_rows = "".join(
        f"<tr><td>{_esc(p['p']).upper()}</td><td style='text-align:right'>{p['n']}</td></tr>"
        for p in protos)
    top_rows = "".join(
        f"<tr><td>{_esc(t['src_ip'])}</td><td>{_esc(t['country'] or '?')}</td>"
        f"<td>{_esc(t['isp'] or '—')}</td><td style='text-align:right'>{t['n']}×</td></tr>"
        for t in top)
    return f"""<!DOCTYPE html><html lang="{lang}"><head><meta charset="utf-8">
<title>Sentinel-Alert report {day}</title>
<style>
body{{background:#02060a;color:#cfe7ec;font-family:'JetBrains Mono',monospace;font-size:13px;padding:30px;}}
h1{{color:#f97316;font-size:18px;letter-spacing:2px;}} h2{{color:#4d7479;font-size:12px;letter-spacing:2px;margin-top:24px;}}
table{{border-collapse:collapse;width:100%;max-width:700px;}}
td,th{{border:1px solid #14333a;padding:5px 10px;text-align:left;}}
.stat{{display:inline-block;border:1px solid #14333a;padding:10px 18px;margin:4px;}}
.stat b{{font-size:20px;color:#f97316;display:block;}}
</style></head><body>
<h1>◤ SENTINEL-ALERT — {T("rep_title")} {day}</h1>
<div>
<span class="stat"><b>{total}</b>{T("rep_attacks")}</span>
<span class="stat"><b>{bans}</b>{T("rep_bans")}</span>
<span class="stat"><b>{devs['online']}/{devs['n']}</b>{T("rep_devices")}</span>
</div>
<h2>◤ {T("rep_by_vector")}</h2><table>{proto_rows or '<tr><td>—</td></tr>'}</table>
<h2>◤ {T("rep_top")}</h2>
<table><tr><th>IP</th><th>{T("rep_country")}</th><th>ISP</th><th>{T("rep_count")}</th></tr>{top_rows or '<tr><td colspan=4>—</td></tr>'}</table>
<p style="color:#4d7479;margin-top:30px;">{T("rep_footer")}</p>
</body></html>"""


@router.get("/api/reports")
def reports_list(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    try:
        return sorted(
            (f for f in os.listdir(REPORTS_DIR) if f.endswith((".html", ".pdf"))), reverse=True)
    except OSError:
        return []


@router.get("/api/reports/{name}")
def report_file(name: str, request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    if "/" in name or ".." in name or not name.endswith((".html", ".pdf")):
        return JSONResponse({"error": "bad name"}, 400)
    path = os.path.join(REPORTS_DIR, name)
    if not os.path.exists(path):
        return JSONResponse({"error": "not found"}, 404)
    media = "application/pdf" if name.endswith(".pdf") else "text/html"
    return FileResponse(path, media_type=media)


@router.post("/api/reports/generate")
def report_generate_now(request: Request):
    if not _is_authed(request):
        return JSONResponse({"error": "unauthorized"}, 401)
    os.makedirs(REPORTS_DIR, exist_ok=True)
    name = f"report-{datetime.now():%Y-%m-%d}.html"
    with open(os.path.join(REPORTS_DIR, name), "w") as f:
        f.write(_generate_report_html(request.query_params.get("lang")))
    return {"ok": True, "name": name}
