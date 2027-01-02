// 08-services.js — Services tab
// ================================================================
// SERVICES TAB — domain / HTTP / HTTPS monitor
// ================================================================

// ── Service Monitor ───────────────────────────────────────────────────────────

function _esc(s) {
    return String(s ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

let _svcInitDone = false;
let _svcData     = [];  // full list from /api/services

function svcInit() {
    if (_svcInitDone) { svcLoad(); return; }
    _svcInitDone = true;

    $('svc-check-btn').addEventListener('click', svcCheckAll);
    $('svc-add-btn').addEventListener('click', svcOpenModal);

    const intervalSel = $('svc-interval');
    fetch('/api/services/settings').then(r => r.json()).then(cfg => {
        intervalSel.value = String(cfg.interval_min || 5);
    }).catch(() => {});
    intervalSel.addEventListener('change', () => {
        fetch('/api/services/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ interval_min: Number(intervalSel.value) }),
        });
    });

    $('svc-modal-overlay').addEventListener('click', e => {
        if (e.target === $('svc-modal-overlay')) svcCloseModal();
    });
    $('svc-detail-overlay').addEventListener('click', e => {
        if (e.target === $('svc-detail-overlay')) $('svc-detail-overlay').style.display = 'none';
    });
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape') {
            if ($('svc-detail-overlay').style.display !== 'none') $('svc-detail-overlay').style.display = 'none';
            else if ($('svc-modal-overlay').style.display !== 'none') svcCloseModal();
        }
    });

    svcLoad();
}

let _svcEditId = null;    // the service the form changes; null = it adds one

function _svcModalMode(id) {
    _svcEditId = id;
    for (const [el, key] of [['m-title', id ? 'svc_edit_title' : 'core_add_service_2'],
                             ['m-submit', id ? 'svc_edit_save' : 'core_add_service']]) {
        $(el).setAttribute('data-i18n', key);
        $(el).textContent = tr(key);
    }
}

function svcOpenEdit(sid) {
    const svc = _svcData.find(s => s.id === sid);
    if (!svc) return;
    svcOpenModal();
    _svcModalMode(sid);
    const type = svc.type === 'https' ? 'http' : svc.type;
    const values = {
        'm-svc-type': type, 'm-svc-name': svc.name, 'm-f-url': svc.target, 'm-f-method': svc.method || 'GET',
        'm-f-status': svc.expected_status || 200, 'm-f-text': svc.expected_text,
        'm-f-hostval': svc.host || svc.target, 'm-f-port': svc.port,
        'm-f-dnsq': svc.dns_query || svc.host || svc.target, 'm-f-dnssrv': svc.dns_server,
        'm-f-hbint': svc.heartbeat_interval || 300,
        'm-f-interval': svc.interval_min || '', 'm-f-after': svc.alert_after || '',
        'm-f-depends': svc.depends_on, 'm-f-maint': svc.maintenance,
    };
    _svcParents(sid);
    for (const [id, v] of Object.entries(values)) $(id).value = v ?? '';
    $('m-f-ssl-verify').checked = svc.ssl_verify !== false;
    $('m-f-notify').checked = svc.notify !== false;
    $('svc-detail-overlay').style.display = 'none';
    svcModalUpdateFields();
}

async function svcSetEnabled(sid, enabled) {
    const r = await fetch(`/api/services/${encodeURIComponent(sid)}/enabled`, { method: 'POST',
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ enabled }) })
        .then(r => r.json()).catch(e => ({ error: e.message }));
    if (!r.ok) { showToast({ title: tr('svc_change_failed'), body: r.error || '?', color: 'var(--red)' }); return; }
    const detail = $('svc-detail-overlay').style.display !== 'none';
    await svcLoad();
    if (detail) svcShowDetail(sid);
}

// The services this one may depend on (all but itself)
function _svcParents(id) {
    $('m-f-depends').innerHTML = '<option value="">—</option>' + _svcData.filter(s => s.id !== id)
        .map(s => `<option value="${_escHtml(s.id)}">${_escHtml(s.name)}</option>`).join('');
}

function svcOpenModal() {
    _svcModalMode(null);
    $('m-f-method').value = 'GET';
    // Reset form
    ['m-svc-name','m-f-url','m-f-text','m-f-hostval','m-f-port','m-f-dnsq','m-f-dnssrv'].forEach(id => {
        const el = $(id); if (el) el.value = '';
    });
    ['m-f-interval','m-f-after','m-f-maint'].forEach(id => { $(id).value = ''; });
    _svcParents(null);
    $('m-svc-type').value = 'http';
    $('m-f-status').value = '200';
    $('m-f-hbint').value = '300';
    $('m-f-ssl-verify').checked = true;
    $('m-f-notify').checked = true;
    $('m-results').style.display = 'none';
    $('m-test-status').textContent = '';
    $('m-add-status').textContent = '';
    svcModalUpdateFields();
    $('svc-modal-overlay').style.display = 'flex';
    setTimeout(() => { const u = $('m-f-url'); if (u && u.offsetParent) u.focus(); }, 50);
}

function svcCloseModal() {
    $('svc-modal-overlay').style.display = 'none';
}

function svcModalUpdateFields() {
    const t = $('m-svc-type').value;
    const isHttp = t === 'http';
    const isHostType = t === 'tcp' || t === 'ping';
    // http group uses display:contents — toggle child elements
    const httpEls = $('m-f-http').children;
    for (const el of httpEls) el.style.display = isHttp ? '' : 'none';
    $('m-f-host').style.display    = isHostType ? 'grid' : 'none';
    $('m-f-portrow').style.display  = (t === 'tcp') ? 'flex' : 'none';
    $('m-f-dns').style.display     = (t === 'dns') ? 'grid' : 'none';
    $('m-f-hb').style.display      = (t === 'heartbeat') ? 'block' : 'none';
}

function _svcModalPayload() {
    const type = $('m-svc-type').value;
    const payload = { type, name: ($('m-svc-name').value || '').trim(), notify: $('m-f-notify').checked,
        interval_min: Number($('m-f-interval').value) || 0, alert_after: Number($('m-f-after').value) || 0,
        depends_on: $('m-f-depends').value, maintenance: ($('m-f-maint').value || '').trim() };
    if (type === 'http') {
        payload.target         = ($('m-f-url').value || '').trim();
        payload.method         = $('m-f-method').value;
        payload.expected_status = Number($('m-f-status').value) || 200;
        payload.expected_text  = ($('m-f-text').value || '').trim();
        payload.ssl_verify     = $('m-f-ssl-verify').checked;
    } else if (type === 'tcp' || type === 'ping') {
        payload.host = ($('m-f-hostval').value || '').trim();
        if (type === 'tcp') payload.port = Number($('m-f-port').value) || 80;
    } else if (type === 'dns') {
        payload.dns_query  = ($('m-f-dnsq').value || '').trim();
        payload.dns_server = ($('m-f-dnssrv').value || '').trim();
        payload.host = payload.dns_query;
    } else if (type === 'heartbeat') {
        payload.heartbeat_interval = Number($('m-f-hbint').value) || 300;
    }
    return payload;
}

async function svcTestPreview() {
    const btn = $('m-test-btn');
    btn.textContent = '⟳ ' + tr('svc_testing');
    btn.disabled = true;
    $('m-test-status').textContent = '';
    $('m-results').style.display = 'none';
    try {
        const res = await fetch('/api/services/preview', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(_svcModalPayload()),
        });
        const j = await res.json();
        _svcRenderPreviewResult(j);
        $('m-results').style.display = 'block';
        $('m-test-status').textContent = j.check?.up ? '✓ UP' : '✗ DOWN';
        $('m-test-status').style.color = j.check?.up ? 'var(--green)' : 'var(--red)';
    } catch (e) {
        $('m-test-status').textContent = tr('svc_error_msg', {msg: e.message});
        $('m-test-status').style.color = 'var(--red)';
    }
    btn.textContent = '▶ ' + tr('svc_test_btn');
    btn.disabled = false;
}

function _svcRenderPreviewResult(j) {
    const chk = j.check || {};
    const up = chk.up;
    const colUp = up ? 'var(--green)' : 'var(--red)';
    let html = `<span style="font-weight:700;color:${colUp};">${up ? '▲ UP' : '▼ DOWN'}</span>`;
    if (chk.message) html += ` &nbsp;·&nbsp; <span style="color:var(--fg);">${_esc(chk.message)}</span>`;
    if (chk.response_ms != null) html += ` &nbsp;·&nbsp; <span style="color:var(--muted);">${chk.response_ms} ms</span>`;
    if (chk.status_code) html += ` &nbsp;·&nbsp; HTTP ${chk.status_code}`;
    if (chk.ssl) {
        const s = chk.ssl;
        const sc = s.valid ? 'var(--green)' : 'var(--red)';
        html += `<br><span style="color:var(--muted);">SSL:</span> <span style="color:${sc};">${s.valid ? '✓' : '✗'}</span>`;
        if (s.valid) html += ` ${_esc(s.issuer_cn || s.issuer_org || '')} · ${tr('svc_ssl_expires', {date: s.not_after, days: s.days_left})} · ${s.tls_version || ''} · ${s.cipher || ''}`;
        else if (s.error) html += ` <span style="color:var(--red);">${_esc(s.error)}</span>`;
        if (s.sans?.length) html += `<br><span style="color:var(--muted);">SANs:</span> ${s.sans.map(_esc).join(', ')}`;
    }
    if (chk.server) html += `<br><span style="color:var(--muted);">Server:</span> <span style="color:var(--fg);">${_esc(chk.server)}</span>`;
    if (chk.x_powered_by) html += ` &nbsp;·&nbsp; <span style="color:var(--muted);">Powered-By:</span> <span style="color:var(--fg);">${_esc(chk.x_powered_by)}</span>`;
    $('m-check-result').innerHTML = html;

    // Security findings
    const sec = j.security || [];
    if (sec.length) {
        const rows = sec.map(f => {
            const icon = f.status === 'ok' ? '<span style="color:var(--green);">✓</span>' :
                         f.status === 'warn' ? '<span style="color:var(--yellow);">⚠</span>' :
                         '<span style="color:var(--red);">✗</span>';
            return `<tr>
                <td style="padding:3px 8px;color:var(--muted);white-space:nowrap;">${icon} ${_esc(f.name)}</td>
                <td style="padding:3px 8px;color:var(--fg);">${_esc(f.detail)}</td>
            </tr>`;
        }).join('');
        $('m-security-result').innerHTML = `
            <div style="font-size:13px;font-weight:700;letter-spacing:1px;color:var(--muted);margin-bottom:4px;">${tr('svc_security_scan')}</div>
            <table style="width:100%;border-collapse:collapse;background:var(--input-bg);border:1px solid var(--border);">${rows}</table>`;

        // Recommendations
        const recs = _svcSecurityRecs(sec);
        if (recs.length) {
            $('m-recommendations').innerHTML = `<div style="font-size:13px;font-weight:700;letter-spacing:1px;color:var(--muted);margin:8px 0 4px;">${tr('svc_recommendations')}</div>`
                + recs.map(r => `<div style="margin-bottom:3px;">· ${r}</div>`).join('');
        } else {
            $('m-recommendations').innerHTML = `<div style="color:var(--green);margin-top:6px;">· ${tr('svc_all_checks_passed')}</div>`;
        }
    } else {
        $('m-security-result').innerHTML = '';
        $('m-recommendations').innerHTML = '';
    }
}

function _svcSecurityRecs(findings) {
    const recs = [];
    const map = {
        'HSTS': tr('svc_rec_hsts'),
        'X-Frame-Options': tr('svc_rec_xfo'),
        'X-Content-Type-Options': tr('svc_rec_xcto'),
        'CSP': tr('svc_rec_csp'),
        'Referrer-Policy': tr('svc_rec_referrer'),
        'HTTPS Redirect': tr('svc_rec_https_redirect'),
        'Server Header': tr('svc_rec_server_header'),
        'X-Powered-By': tr('svc_rec_xpb'),
        'Permissions-Policy': tr('svc_rec_permissions'),
    };
    for (const f of findings) {
        if (f.status !== 'ok' && map[f.name]) recs.push(map[f.name]);
    }
    return recs;
}

async function svcSubmitFromModal() {
    const payload = _svcModalPayload();
    $('m-add-status').textContent = '';
    const id = _svcEditId;
    const res = await fetch(id ? `/api/services/${encodeURIComponent(id)}` : '/api/services', {
        method: id ? 'PUT' : 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
    });
    if (res.ok) {
        const j = await res.json();
        svcCloseModal();
        await svcCheckOne(j.id);     // a paused one answers 409, the list is loaded either way
    } else {
        const j = await res.json().catch(() => ({}));
        $('m-add-status').textContent = j.error || tr(id ? 'svc_change_failed' : 'svc_add_error');
    }
}

async function svcLoad() {
    // An error response (401 without login, 5xx) carries an {error} object, not a list —
    // rendering crashed on it with an uncaught exception.
    const d = await fetch('/api/services').then(r => r.ok ? r.json() : []).catch(() => []);
    _svcData = Array.isArray(d) ? d : [];
    svcRender();
}

async function svcCheckAll() {
    const btn = $('svc-check-btn');
    btn.textContent = '⟳ ' + tr('svc_checking');
    btn.disabled = true;
    $('svc-status').textContent = '';
    try {
        await fetch('/api/services/check', { method: 'POST' });
        await svcLoad();
        $('svc-status').textContent = tr('svc_checked_at', {time: new Date().toLocaleTimeString()});
    } catch (e) {
        $('svc-status').textContent = tr('svc_check_failed');
    }
    btn.textContent = tr('core_check_all');
    btn.disabled = false;
}

async function svcCheckOne(sid) {
    await fetch(`/api/services/${sid}/check`, { method: 'POST' });
    await svcLoad();
}

async function svcToggleNotify(sid) {
    const svc = _svcData.find(s => s.id === sid);
    if (!svc) return;
    const r = await fetch(`/api/services/${encodeURIComponent(sid)}/notify`, { method: 'POST',
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ notify: svc.notify === false }) })
        .then(r => r.json()).catch(e => ({ error: e.message }));
    if (!r.ok) { showToast({ title: tr('svc_mt_refused'), body: r.error || '?', color: 'var(--red)' }); return; }
    svc.notify = r.notify;
    svcShowDetail(sid);
}

async function svcDelete(sid, fromDetail) {
    if (!await uiConfirm(tr('svc_confirm_remove'))) return;
    // The result must be checked: on 401/404 nothing visible used to happen
    // and the user had no way to tell the deletion failed.
    let r;
    try {
        r = await fetch(`/api/services/${sid}`, { method: 'DELETE' });
    } catch (e) {
        showToast({ title: tr('svc_delete_failed'), body: tr('svc_no_response'), color: '#ef4444' });
        return;
    }
    if (!r.ok) {
        const msg = r.status === 401 ? tr('svc_delete_needs_login')
                  : r.status === 404 ? tr('svc_gone')
                  : tr('svc_delete_http', {status: r.status});
        showToast({ title: tr('svc_delete_failed'), body: msg, color: '#ef4444' });
        if (r.status !== 404) return;
    }
    if (fromDetail) $('svc-detail-overlay').style.display = 'none';
    await svcLoad();
}

// ── Render helpers ─────────────────────────────────────────────────────────────

const _SVC_TYPE_LABEL = { http:'HTTP', https:'HTTPS', tcp:'TCP', ping:'PING', dns:'DNS', heartbeat:'BEAT' };

function _svcTypeBadge(type) {
    const lbl = _SVC_TYPE_LABEL[type] || type.toUpperCase();
    return `<span class="svc-type">${_esc(lbl)}</span>`;
}

function _svcTarget(svc) {
    const t = svc.type;
    if (t === 'http' || t === 'https') {
        const url = svc.target || '';
        return `<a href="${_esc(url)}" target="_blank" rel="noopener" style="color:var(--link);text-decoration:none;">${_esc(url)}</a>`;
    }
    if (t === 'tcp')  return `<span style="color:var(--fg);">${_esc(svc.host)}:${svc.port}</span>`;
    if (t === 'ping') return `<span style="color:var(--fg);">${_esc(svc.host)}</span>`;
    if (t === 'dns')  return `<span style="color:var(--fg);">${_esc(svc.dns_query || svc.host)}${svc.dns_server ? ' @'+_esc(svc.dns_server) : ''}</span>`;
    if (t === 'heartbeat') return `<span style="color:var(--link);font-size:13px;word-break:break-all;">POST /api/heartbeat/${svc.id}</span>`;
    return '—';
}

function _svcLastChecked(svc) {
    const ts = svc.last_checked || svc.last_check_db?.ts;
    if (!ts) return `<span style="color:var(--muted);">${tr('svc_never')}</span>`;
    return `<span style="color:var(--muted);">${new Date(ts*1000).toLocaleTimeString()}</span>`;
}

// Uptime Kuma-style bar sparkline
function _svcDots(spark, n = 45) {
    if (!spark?.length) return `<span style="color:var(--muted);font-size:13px;">${tr('svc_no_data_yet')}</span>`;
    return spark.slice(-n).map(p => {
        const up = p.status === 'up';
        const cls = !up ? 'down' : p.response_ms < 300 ? '' : p.response_ms < 800 ? 'slow' : 'vslow';
        const tip = _svcWhen(p.ts) + ' · ' + (up ? `${tr('svc_state_up')} · ${p.response_ms ?? '—'} ms` : tr('svc_state_down'));
        return `<i class="svc-bar ${cls}" title="${_esc(tip)}"></i>`;
    }).join('');
}

// Security score badge for card footer
function _svcSecBadge(sec) {
    if (!sec?.length) return '';
    const fail = sec.filter(f => f.status === 'fail').length;
    const warn = sec.filter(f => f.status === 'warn').length;
    const ok   = sec.filter(f => f.status === 'ok').length;
    if (fail > 0) return `<span class="svc-sec-badge fail" title="${tr('svc_sec_tip_fail', {ok, warn, fail})}">✗ ${tr(fail > 1 ? 'svc_issue_many' : 'svc_issue_one', {n: fail})}</span>`;
    if (warn > 0) return `<span class="svc-sec-badge warn" title="${tr('svc_sec_tip_warn', {ok, warn})}">⚠ ${tr(warn > 1 ? 'svc_warning_many' : 'svc_warning_one', {n: warn})}</span>`;
    return `<span class="svc-sec-badge ok" title="${tr('svc_sec_tip_ok', {ok})}">✓ ${tr('svc_secure')}</span>`;
}

// Compact SSL cell for card stats bar
function _svcSslStatCell(svc) {
    const isHttps = (svc.target || '').startsWith('https://') || svc.type === 'https';
    if (!isHttps) return '';
    const s = svc.last_result?.ssl;
    if (!s) return `<div class="svc-stat-cell"><span class="val" style="color:var(--muted);font-size:13px;">— SSL</span><span class="lbl">${tr('svc_cert')}</span></div>`;
    if (!s.valid) return `<div class="svc-stat-cell"><span class="val" style="color:var(--red);font-size:13px;">✗ ${tr('svc_cert')}</span><span class="lbl">${tr('svc_cert_invalid_lbl')}</span></div>`;
    const col = s.days_left < 14 ? 'var(--red)' : s.days_left < 30 ? 'var(--yellow)' : 'var(--green)';
    return `<div class="svc-stat-cell" title="${s.issuer_org||s.issuer_cn||''} · ${s.not_after}"><span class="val" style="color:${col};">🔒 ${s.days_left}d</span><span class="lbl">${tr('svc_cert')}</span></div>`;
}

// Single table row
function _svcRow(svc) {
    const lr  = svc.last_result;
    const ldb = svc.last_check_db;
    const cls = _svcState(svc);
    const dot = `<span class="svc-status-dot ${cls}">${_svcStateText(cls)}</span>`;

    const rms    = cls === 'paused' ? null : lr?.response_ms ?? ldb?.response_ms;
    const rmsStr = rms != null ? (rms >= 1000 ? `${(rms/1000).toFixed(1)}s` : `${rms}ms`) : '—';
    const rmsCol = rms == null ? 'var(--muted)' : rms < 300 ? 'var(--green)' : rms < 800 ? 'var(--yellow)' : 'var(--orange)';
    const u24    = svc.uptime_24h != null ? `${svc.uptime_24h}%` : '—';
    const u30    = svc.uptime_30d != null ? `${svc.uptime_30d}%` : '—';
    const u24col = svc.uptime_24h == null ? 'var(--muted)' : svc.uptime_24h >= 99 ? 'var(--green)' : svc.uptime_24h >= 95 ? 'var(--yellow)' : 'var(--red)';
    const u30col = svc.uptime_30d == null ? 'var(--muted)' : svc.uptime_30d >= 99 ? 'var(--green)' : svc.uptime_30d >= 95 ? 'var(--yellow)' : 'var(--red)';

    // SSL cell
    const isHttps = (svc.target || '').startsWith('https://') || svc.type === 'https';
    let sslTd = '<td class="svc-ssl-none" style="color:var(--muted);">—</td>';
    if (isHttps) {
        const s = lr?.ssl;
        if (!s) sslTd = `<td data-l="ssl" style="color:var(--muted);font-size:13px;">${tr('svc_pending_lc')}</td>`;
        else if (!s.valid) sslTd = `<td data-l="ssl" style="color:var(--red);font-weight:700;">✗ ${tr('svc_invalid_lc')}</td>`;
        else {
            const col = s.days_left < 14 ? 'var(--red)' : s.days_left < 30 ? 'var(--yellow)' : 'var(--green)';
            sslTd = `<td data-l="ssl" style="color:${col};" title="${s.issuer_org||s.issuer_cn||''} · ${s.not_after}">🔒 ${s.days_left}d</td>`;
        }
    }

    // Target / name cell
    const isHttp = svc.type === 'http' || svc.type === 'https';
    const tgtStr = isHttp
        ? `<a href="${_esc(svc.target)}" target="_blank" rel="noopener" data-stop class="svc-row-target-link">${_esc(svc.target)}</a>`
        : `<span class="svc-row-target-text">${_esc(svc.host || svc.dns_query || (svc.type === 'heartbeat' ? `POST /api/heartbeat/${svc.id}` : ''))}</span>`;

    const server = lr?.server || '';
    const xpb    = lr?.x_powered_by || '';
    const soft   = [server, xpb].filter(Boolean).join(' · ');

    const codeHint = lr?.status_code ? `<span style="color:var(--muted);font-size:13px;margin-left:6px;">HTTP ${lr.status_code}</span>` : '';

    return `<tr class="svc-row ${cls}"${_da('click', 'svcShowDetail', svc.id)}>
        <td class="svc-row-status">${dot}</td>
        <td>${_svcTypeBadge(svc.type)}${codeHint}</td>
        <td>
            <div class="svc-row-name" title="${_esc(svc.name)}">${_esc(svc.name)}</div>
            ${_svcReason(svc) ? `<div class="svc-row-why" title="${_esc(_svcReason(svc))}">${_esc(_svcSince(svc))} · ${_esc(_svcReason(svc))}</div>` : ''}
            <div class="svc-row-sub">${tgtStr}${soft ? `<span class="svc-row-soft"> · ${_esc(soft)}</span>` : ''}</div>
        </td>
        <td data-l="${tr('svc_lbl_resp')}"><span style="color:${rmsCol};font-weight:700;">${rmsStr}</span></td>
        <td data-l="24h"><span style="color:${u24col};">${u24}</span></td>
        <td data-l="30d"><span style="color:${u30col};">${u30}</span></td>
        ${sslTd}
        <td data-l="${tr('svc_lbl_check')}" style="color:var(--muted);">${_svcLastChecked(svc)}</td>
        <td class="svc-row-spark"><div class="svc-bars">${_svcDots(svc.spark)}</div></td>
        <td class="svc-row-actions" data-stop>
            ${_svcSecBadge(lr?.security)}
            ${cls === 'paused' ? '' : `<button class="btn" ${_da('click', 'svcCheckOne', svc.id)} style="font-size:13px;padding:2px 5px;" title="${tr('svc_btn_check_now')}">⟳</button>`}
            <button class="btn" ${_da('click', 'svcSetEnabled', svc.id, cls === 'paused')} style="font-size:13px;padding:2px 5px;" title="${tr(cls === 'paused' ? 'svc_resume_btn' : 'svc_pause_btn')}">${cls === 'paused' ? '▶' : '‖'}</button>
            <button class="btn" ${_da('click', 'svcDelete', svc.id)} style="font-size:13px;padding:2px 5px;color:var(--red);border-color:var(--red);" title="${tr('svc_btn_remove')}">✕</button>
        </td>
    </tr>`;
}

// ── Detail modal ───────────────────────────────────────────────────────────────

let _svcDetailId = null;

function svcShowDetail(svcId) {
    _svcDetailId = svcId;
    const svc = _svcData.find(s => s.id === svcId);
    if (!svc) return;
    const lr  = svc.last_result;
    const ldb = svc.last_check_db;
    const up  = lr ? lr.up : (ldb ? ldb.status === 'up' : null);
    const st    = _svcState(svc);
    const upCol = { up: 'var(--green)', down: 'var(--red)', flap: 'var(--yellow)', pending: 'var(--muted)', paused: 'var(--muted)' }[st];
    const rms   = st === 'paused' ? null : lr?.response_ms ?? ldb?.response_ms;
    const rmsCol = rms == null ? 'var(--muted)' : rms < 300 ? 'var(--green)' : rms < 800 ? 'var(--yellow)' : 'var(--orange)';

    function _statBlock(lbl, val, col) {
        return `<div style="text-align:center;padding:0 16px;">
            <div style="font-size:13px;color:var(--muted);letter-spacing:1px;">${lbl}</div>
            <div style="font-size:20px;font-weight:900;color:${col};margin-top:2px;">${val}</div>
        </div>`;
    }

    const u24col = svc.uptime_24h == null ? 'var(--muted)' : svc.uptime_24h >= 99 ? 'var(--green)' : svc.uptime_24h >= 95 ? 'var(--yellow)' : 'var(--red)';
    const u30col = svc.uptime_30d == null ? 'var(--muted)' : svc.uptime_30d >= 99 ? 'var(--green)' : svc.uptime_30d >= 95 ? 'var(--yellow)' : 'var(--red)';

    let html = (lr?.quiet ? `<div style="padding:8px 16px;color:var(--yellow);">${tr(lr.quiet === 'parent' ? 'svc_quiet_parent' : 'svc_quiet_maintenance')}</div>` : '') + `
    <div class="svc-d-head">
        <div class="svc-d-id">
            <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:2px;">◤ ${tr('svc_service_detail')} · ${_svcTypeBadge(svc.type)}</div>
            <div class="svc-d-name">${_esc(svc.name)}</div>
        </div>
        <div class="svc-d-acts">
            ${st === 'paused' ? '' : `<button class="btn" ${_da('click', '_svcDetailRecheck', svc.id)} style="font-size:13px;">⟳ ${tr('svc_recheck')}</button>`}
            <button class="btn" ${_da('click', 'svcOpenEdit', svc.id)} style="font-size:13px;">✎ ${tr('svc_edit_btn')}</button>
            <button class="btn" ${_da('click', 'svcSetEnabled', svc.id, st === 'paused')} style="font-size:13px;">${st === 'paused' ? '▶ ' + tr('svc_resume_btn') : '‖ ' + tr('svc_pause_btn')}</button>
            <button class="btn" aria-pressed="${svc.notify !== false}" ${_da('click', 'svcToggleNotify', svc.id)} style="font-size:13px;">${tr(svc.notify !== false ? 'svc_notify_on' : 'svc_notify_off')}</button>
            <button class="btn" ${_da('click', 'svcDelete', svc.id, true)} style="font-size:13px;color:var(--red);border-color:var(--red);" title="${tr('svc_remove_service')}">🗑 ${tr('svc_remove_btn')}</button>
            <button ${_da('click', 'hideStyle', 'svc-detail-overlay')} style="background:none;border:none;color:var(--muted);cursor:pointer;font-size:18px;line-height:1;padding:0 4px;">✕</button>
        </div>
    </div>
    <div style="padding:18px;">

    <!-- Status metrics row -->
    <div style="display:flex;align-items:center;justify-content:space-around;padding:14px 0;border:1px solid var(--border);margin-bottom:16px;background:var(--input-bg);flex-wrap:wrap;gap:8px;">
        ${_statBlock(tr('svc_status'), _svcStateText(st), upCol)}
        ${rms != null ? _statBlock(tr('svc_response'), rms + ' ms', rmsCol) : ''}
        ${lr?.status_code && st !== 'paused' ? _statBlock('HTTP', lr.status_code, 'var(--fg)') : ''}
        ${svc.uptime_24h != null ? _statBlock(tr('svc_uptime_24h'), svc.uptime_24h + '%', u24col) : ''}
        ${svc.uptime_30d != null ? _statBlock(tr('svc_uptime_30d'), svc.uptime_30d + '%', u30col) : ''}
    </div>

    ${st === 'down' || st === 'flap' ? `<div class="svc-why ${st}">${_esc(_svcSince(svc))}${_svcReason(svc) ? `<br>${tr('svc_reason')}: ${_esc(_svcReason(svc))}` : ''}</div>` : ''}
    ${st === 'paused' ? `<div class="svc-why paused">${tr('svc_paused_note')}</div>` : ''}

    <!-- Target -->
    <div style="margin-bottom:14px;">
        <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:4px;">${tr('svc_target')}</div>
        <div style="font-size:13px;overflow-wrap:anywhere;">${_svcTarget(svc)}</div>
        ${svc.type === 'heartbeat' ? `<div style="margin-top:8px;padding:8px 12px;background:var(--input-bg);border:1px solid var(--border);font-size:13px;color:var(--muted);">${tr('svc_heartbeat_hint')} <span style="color:var(--link);font-family:monospace;">POST /api/heartbeat/${svc.id}</span>${svc.token ? `<br>${tr('svc_header_label')} <span style="color:var(--link);font-family:monospace;word-break:break-all;">X-Heartbeat-Token: ${_esc(svc.token)}</span>` : ''}</div>` : ''}
    </div>

    <!-- Server software -->
    ${(lr?.server || lr?.x_powered_by) ? `
    <div style="margin-bottom:14px;padding-bottom:14px;border-bottom:1px solid var(--border);">
        <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:6px;">${tr('svc_server_software')}</div>
        <div style="display:flex;gap:16px;flex-wrap:wrap;font-size:13px;">
            ${lr.server ? `<div><span style="color:var(--muted);font-size:13px;">SERVER · </span><span style="color:var(--fg);">${_esc(lr.server)}</span></div>` : ''}
            ${lr.x_powered_by ? `<div><span style="color:var(--muted);font-size:13px;">X-POWERED-BY · </span><span style="color:var(--fg);">${_esc(lr.x_powered_by)}</span></div>` : ''}
        </div>
    </div>` : ''}

    ${lr?.ssl ? _svcDetailSsl(lr.ssl) : ''}
    ${lr?.security?.length ? _svcDetailSecurity(lr.security) : (svc.type === 'http' || svc.type === 'https') && up ? `<div style="color:var(--muted);font-size:13px;margin-bottom:14px;">${tr('svc_sec_next_check')}</div>` : ''}

    <!-- History sparkline -->
    <div style="padding-top:14px;border-top:1px solid var(--border);">
        <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:8px;">${tr('svc_history_title')}</div>
        <div class="svc-bars">${_svcDots(svc.spark)}</div>
        <div style="display:flex;justify-content:space-between;margin-top:4px;font-size:13px;color:var(--muted);">
            <span>${tr('svc_older')}</span><span>${tr('svc_recent')}</span>
        </div>
        <div class="svc-t-foot"><span>${tr('svc_last_down')}: <b>${_svcLastDown(svc)}</b></span><span>${tr('svc_th_last')}: ${_svcLastChecked(svc)}</span></div>
    </div>

    </div>`;

    $('svc-detail-body').innerHTML = html;
    $('svc-detail-overlay').style.display = 'flex';
}

async function _svcDetailRecheck(svcId) {
    const btn = document.querySelector('#svc-detail-body .btn');
    if (btn) { btn.textContent = '⟳ ' + tr('svc_checking'); btn.disabled = true; }
    await svcCheckOne(svcId);
    svcShowDetail(svcId);
}

function _svcDetailSsl(s) {
    if (!s) return '';
    if (!s.valid) {
        return `<div style="margin-bottom:14px;padding-bottom:14px;border-bottom:1px solid var(--border);">
            <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:6px;">${tr('svc_ssl_cert')}</div>
            <div style="color:var(--red);font-weight:700;">✗ ${tr('svc_invalid_up')}${s.error ? ' — ' + _esc(s.error) : ''}</div>
        </div>`;
    }
    const col = s.days_left < 14 ? 'var(--red)' : s.days_left < 30 ? 'var(--yellow)' : 'var(--green)';
    const fields = [
        [tr('svc_status'), `<span style="color:${col};font-weight:700;">${tr('svc_ssl_valid', {days: s.days_left})}</span>`],
        [tr('svc_expires'), _esc(s.not_after || '—')],
        s.issuer_org || s.issuer_cn ? [tr('svc_issuer'), _esc(s.issuer_org || s.issuer_cn)] : null,
        s.subject_cn ? [tr('svc_subject'), _esc(s.subject_cn)] : null,
        s.tls_version ? [tr('svc_tls_version'), _esc(s.tls_version)] : null,
        s.cipher ? [tr('svc_cipher'), `<span style="font-size:13px;">${_esc(s.cipher)}</span>`] : null,
    ].filter(Boolean);
    return `<div style="margin-bottom:14px;padding-bottom:14px;border-bottom:1px solid var(--border);">
        <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:8px;">${tr('svc_ssl_cert')}</div>
        <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:8px;margin-bottom:${s.sans?.length ? '8px':'0'};">
            ${fields.map(([l,v])=>`<div><div style="font-size:13px;color:var(--muted);">${l}</div><div style="color:var(--fg);margin-top:2px;">${v}</div></div>`).join('')}
        </div>
        ${s.sans?.length ? `<div><div style="font-size:13px;color:var(--muted);margin-bottom:2px;">SANs</div><div style="color:var(--link);font-size:13px;word-break:break-all;">${s.sans.map(_esc).join(', ')}</div></div>` : ''}
    </div>`;
}

function _svcDetailSecurity(sec) {
    if (!sec?.length) return '';
    const rows = sec.map(f => {
        const icon = f.status === 'ok'   ? '<span style="color:var(--green);">✓</span>'
                   : f.status === 'warn' ? '<span style="color:var(--yellow);">⚠</span>'
                   : '<span style="color:var(--red);">✗</span>';
        const bg = f.status === 'fail' ? 'background:rgba(239,68,68,0.08);' : '';
        return `<tr style="border-bottom:1px solid var(--border);${bg}">
            <td style="padding:5px 10px;white-space:nowrap;">${icon} <span style="color:var(--fg);font-size:13px;">${_esc(f.name)}</span></td>
            <td style="padding:5px 10px;color:var(--fg);font-size:13px;">${_esc(f.detail)}</td>
        </tr>`;
    }).join('');
    const recs = _svcSecurityRecs(sec);
    return `<div style="margin-bottom:14px;padding-bottom:14px;border-bottom:1px solid var(--border);">
        <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:6px;">${tr('svc_security_scan')}</div>
        <table style="width:100%;border-collapse:collapse;background:var(--input-bg);border:1px solid var(--border);">${rows}</table>
        ${recs.length
            ? `<div style="margin-top:10px;padding:8px 12px;background:var(--input-bg);border:1px solid var(--border);">
                <div style="font-size:13px;color:var(--muted);letter-spacing:1px;margin-bottom:6px;">${tr('svc_recommendations')}</div>
                ${recs.map(r=>`<div style="font-size:13px;color:var(--fg);margin-bottom:3px;">· ${r}</div>`).join('')}
               </div>`
            : `<div style="font-size:13px;color:var(--green);margin-top:6px;">· ${tr('svc_all_checks_passed')}</div>`}
    </div>`;
}

// ── Main render ────────────────────────────────────────────────────────────────

// ── Overview: what does not work first, with the reason; the healthy ones in short ──
let _svcView = UIState.get('svc-view', 'tiles');
let _svcFilter = 'all';   // all | down | flap | pending | up | paused | cert (the counts in the toolbar are the filter)
const _SVC_ORDER = { down: 0, flap: 1, pending: 2, up: 3, paused: 4 };

// flap: works now, but failed at least twice in the last 24 hours; paused: switched off in the file, nobody checks it
function _svcState(s) {
    if (s.enabled === false) return 'paused';
    const lr = s.last_result, ldb = s.last_check_db;
    const up = lr ? lr.up : (ldb ? ldb.status === 'up' : null);
    return up === true ? (s.outages_24h >= 2 ? 'flap' : 'up') : up === false ? 'down' : 'pending';
}

// A certificate that is invalid or ends within 30 days (the same limit as the warning sign on a tile).
function _svcCertSoon(s) {
    const ssl = s.last_result?.ssl;
    return s.enabled !== false && !!ssl && (!ssl.valid || ssl.days_left < 30);
}
const _svcMatches = s => _svcFilter === 'all' || (_svcFilter === 'cert' ? _svcCertSoon(s) : _svcState(s) === _svcFilter);

function _svcStateText(st) {
    return { up: '● ' + tr('svc_state_up'), down: '✖ ' + tr('svc_state_down'), flap: '⚠ ' + tr('svc_state_flap'), pending: '— ' + tr('svc_pending'), paused: '‖ ' + tr('svc_state_paused') }[st];
}

// "1 neběží", "2 kolísají": Czech needs three forms
function _svcCount(key, n) { return tr(`${key}_${n === 1 ? 'one' : n >= 2 && n <= 4 ? 'few' : 'many'}`, { n }); }

function _svcWhen(ts) {
    const d = new Date(ts * 1000), hm = d.toLocaleTimeString(currentLang, { hour: '2-digit', minute: '2-digit' });
    return d.toDateString() === new Date().toDateString() ? hm : d.toLocaleDateString(currentLang, { day: 'numeric', month: 'numeric' }) + ' ' + hm;
}

function _svcSince(s) {
    const st = _svcState(s);
    if (st === 'flap') return _svcCount('svc_outages', s.outages_24h);
    if (st !== 'down' || !s.down_since) return '';
    const m = Math.max(0, Math.floor((Date.now() / 1000 - s.down_since) / 60));
    const dur = m < 60 ? `${m} min` : m < 2880 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${Math.floor(m / 1440)} ${tr('svc_days_short')}`;
    return tr(s.never_up ? 'svc_since_least' : 'svc_since', { when: _svcWhen(s.down_since), dur });
}

function _svcReason(s) {
    const st = _svcState(s);
    return st === 'down' ? s.last_result?.message || s.last_down?.message || '' : st === 'flap' ? s.last_down?.message || '' : '';
}

function _svcPct(v) { return v != null ? Number(v).toLocaleString(currentLang) + ' %' : '—'; }
function _svcMs(s) {
    const rms = s.enabled === false ? null : s.last_result?.response_ms ?? s.last_check_db?.response_ms;
    return rms == null ? '—' : rms >= 1000 ? `${(rms / 1000).toLocaleString(currentLang, { maximumFractionDigits: 1 })} s` : `${rms} ms`;
}
function _svcTargetText(s) {
    if (s.type === 'http' || s.type === 'https') return s.target || '';
    if (s.type === 'heartbeat') return `POST /api/heartbeat/${s.id}`;
    return (s.host || s.dns_query || '') + (s.type === 'tcp' && s.port ? ':' + s.port : '');
}

// Last outage: from the last day, otherwise the newest failed check among those that came with the list.
function _svcLastDown(s) {
    if (s.last_down?.ts) return timeAgo(new Date(s.last_down.ts * 1000).toISOString());
    const down = (s.spark || []).filter(p => p.status !== 'up' && p.ts);
    if (!down.length) return (s.spark || []).length ? tr('svc_none_down', { n: s.spark.length }) : '—';
    const ts = Math.max(...down.map(p => +p.ts || Date.parse(p.ts) / 1000 || 0));
    return ts ? timeAgo(new Date(ts * 1000).toISOString()) : '—';
}

function _svcTileParts(svc) {
    const ssl = svc.last_result?.ssl;
    return {
        open: `tabindex="0" role="button" data-sid="${_esc(svc.id)}" ${_da('click', 'svcShowDetail', svc.id)} data-enter="svcShowDetail"`,
        ssl: !ssl ? '' : ssl.valid
            ? `<span class="svc-t-ssl${ssl.days_left < 14 ? ' crit' : ssl.days_left < 30 ? ' warn' : ''}" title="${tr('svc_cert')}: ${_esc(tr('svc_ssl_expires', { date: ssl.not_after, days: ssl.days_left }))}">${ssl.days_left < 30 ? '⚠ ' : ''}🔒 ${Number(ssl.days_left)} ${tr('svc_days_short')}</span>`
            : `<span class="svc-t-ssl crit">✗ ${tr('svc_cert')}</span>`,
        acts: `${svc.enabled === false ? '' : `<button type="button" class="ph-ico" ${_da('click', 'svcCheckOne', svc.id)} title="${tr('svc_btn_check_now')}" aria-label="${tr('svc_btn_check_now')}">${PP_ICONS.refresh || '⟳'}</button>`}
                <button type="button" class="ph-ico" ${_da('click', 'svcSetEnabled', svc.id, svc.enabled === false)} title="${tr(svc.enabled === false ? 'svc_resume_btn' : 'svc_pause_btn')}" aria-label="${tr(svc.enabled === false ? 'svc_resume_btn' : 'svc_pause_btn')}">${svc.enabled === false ? '▶' : '‖'}</button>
                <button type="button" class="ph-ico danger" ${_da('click', 'svcDelete', svc.id)} title="${tr('svc_btn_remove')}" aria-label="${tr('svc_btn_remove')}">✕</button>`,
    };
}

// A service that fails or is unstable: state, since when, why, history.
function _svcTroubleTile(svc) {
    const st = _svcState(svc), p = _svcTileParts(svc), why = _svcReason(svc), tgt = _svcTargetText(svc);
    return `<div class="svc-tile big ${st}" ${p.open}>
        <div class="svc-b-id"><div class="svc-t-name" title="${_esc(svc.name)}">${_esc(svc.name)}</div>
            <div class="svc-t-tgt" title="${_esc(tgt)}">${_esc(tgt)}</div>
            <div class="svc-b-tags">${_svcTypeBadge(svc.type)}${p.ssl}</div></div>
        <div class="svc-b-state"><div class="svc-t-state ${st}">${_svcStateText(st)}</div>
            <div class="svc-b-since">${_esc(_svcSince(svc))}</div>
            ${why ? `<div class="svc-b-why" title="${_esc(why)}">${_esc(why)}</div>` : ''}</div>
        <div class="svc-b-num"><b>${_svcPct(svc.uptime_30d)}</b><span>${tr('svc_for_30d')}</span></div>
        <div class="svc-bars">${_svcDots(svc.spark)}</div>
        <div class="svc-t-acts" data-stop><button type="button" class="btn" ${_da('click', 'svcShowDetail', svc.id)}>${tr('svc_details')}</button>${p.acts}</div>
    </div>`;
}

function _svcTile(svc) {
    const st = _svcState(svc), p = _svcTileParts(svc), tgt = _svcTargetText(svc);
    return `<div class="svc-tile ${st}" ${p.open} title="${_esc(tgt)}">
        <span class="svc-t-dot ${st}" role="img" aria-label="${_esc(_svcStateText(st).slice(2))}">${_svcStateText(st)[0]}</span>
        <span class="svc-t-name" title="${_esc(svc.name)}">${_esc(svc.name)}</span>
        <span class="svc-t-tags">${_svcTypeBadge(svc.type)}${p.ssl}</span>
        <span class="svc-t-num" title="${tr('svc_uptime_30d')}">${_svcPct(svc.uptime_30d)}</span>
        <span class="svc-t-num" title="${tr('svc_response')}">${_svcMs(svc)}</span>
        <span class="svc-t-acts" data-stop>${p.acts}</span>
    </div>`;
}

function svcRender() {
    // The counts, also the filter: a click shows only that state, another click shows all again.
    const cnt = { up: 0, down: 0, flap: 0, pending: 0, paused: 0 };
    for (const s of _svcData) cnt[_svcState(s)]++;
    cnt.cert = _svcData.filter(_svcCertSoon).length;
    if (_svcFilter !== 'all' && !cnt[_svcFilter]) _svcFilter = 'all';     // the last one of the state is gone, and its button with it
    const chip = (f, txt) => `<button type="button" class="svc-chip ${f}${_svcFilter === f ? ' on' : ''}" data-f="${f}" aria-pressed="${_svcFilter === f}">${txt}</button>`;
    $('svc-stats-row').innerHTML = !_svcData.length ? '' : chip('all', `${tr('svc_total')} ${_svcData.length - cnt.paused}`)
        + (cnt.down ? chip('down', '✖ ' + _svcCount('svc_n_down', cnt.down)) : '')
        + (cnt.flap ? chip('flap', '⚠ ' + _svcCount('svc_n_flap', cnt.flap)) : '')
        + (cnt.pending ? chip('pending', '— ' + _svcCount('svc_n_pending', cnt.pending)) : '')
        + (cnt.up ? chip('up', '● ' + _svcCount('svc_n_up', cnt.up)) : '')
        + (cnt.paused ? chip('paused', '‖ ' + _svcCount('svc_n_paused', cnt.paused)) : '')
        + (cnt.cert ? chip('cert', '🔒 ' + _svcCount('svc_n_cert', cnt.cert)) : '');
    $('svc-view-tiles')?.classList.toggle('on', _svcView === 'tiles');
    $('svc-view-table')?.classList.toggle('on', _svcView === 'table');
    const list = _svcData.filter(_svcMatches)
        .sort((a, b) => _SVC_ORDER[_svcState(a)] - _SVC_ORDER[_svcState(b)] || String(a.name).localeCompare(String(b.name)));

    const grid = $('svc-card-grid');
    if (!_svcData.length) {
        grid.innerHTML = `<div style="color:var(--muted);padding:30px;text-align:center;">${tr('svc_empty')}</div>`;
        return;
    }
    if (_svcView === 'tiles') {
        const part = (title, states, cls, tile) => {
            const l = list.filter(s => states.includes(_svcState(s)));
            return l.length ? `<h2 class="svc-h">${title}</h2><div class="svc-tiles ${cls}">${l.map(tile).join('')}</div>` : '';
        };
        grid.innerHTML = part(tr('svc_h_attention'), ['down', 'flap'], 'big', _svcTroubleTile) + part(tr('svc_h_pending'), ['pending'], '', _svcTile)
            + part(tr('svc_h_ok'), ['up'], '', _svcTile) + part(tr('svc_h_paused'), ['paused'], '', _svcTile);
        return;
    }
    grid.innerHTML = `<div class="fsc-table-wrap"><table class="fsc-table svc-table">
        <thead><tr>
            <th style="width:70px;">${tr('svc_th_status')}</th>
            <th style="width:90px;">${tr('svc_th_type')}</th>
            <th>${tr('svc_th_service')}</th>
            <th style="width:70px;">${tr('svc_th_resp')}</th>
            <th style="width:60px;">24H</th>
            <th style="width:60px;">30D</th>
            <th style="width:80px;">SSL</th>
            <th style="width:90px;">${tr('svc_th_last')}</th>
            <th style="width:130px;">${tr('svc_th_history')}</th>
            <th style="width:140px;text-align:right;padding-right:10px;">${tr('svc_th_actions')}</th>
        </tr></thead>
        <tbody>${list.map(_svcRow).join('')}</tbody>
    </table></div>`;
}


document.addEventListener('click', e => {
    const c = e.target.closest('#svc-stats-row .svc-chip');
    if (c) { _svcFilter = (_svcFilter === c.dataset.f) ? 'all' : c.dataset.f; svcRender(); return; }
    const v = e.target.closest('#svc-view-tiles, #svc-view-table');
    if (v) { _svcView = v.id === 'svc-view-tiles' ? 'tiles' : 'table'; UIState.set('svc-view', _svcView); svcRender(); }
});

document.addEventListener('alert:lang', () => {
    if (!_svcInitDone) return;
    svcRender();
    const ov = $('svc-detail-overlay');
    if (ov && ov.style.display !== 'none' && _svcDetailId) svcShowDetail(_svcDetailId);
});
