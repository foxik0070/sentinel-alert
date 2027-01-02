// 11-ux.js — command palette (Ctrl+K), global search, keyboard shortcuts,
// help overlay, skeleton loading. Loaded last — calls functions of all tabs.

// ================================================================
// COMMAND PALETTE + GLOBAL SEARCH
// ================================================================
const _cp = document.createElement('div');
_cp.id = 'cmd-palette';
_cp.className = 'modal hidden';
_cp.innerHTML = `
    <div id="cp-box">
        <input id="cp-input" type="text" data-i18n-placeholder="ux_cp_placeholder" spellcheck="false" autocomplete="off">
        <div id="cp-results"></div>
        <div id="cp-hint" data-i18n="ux_cp_hint"></div>
    </div>`;
document.body.appendChild(_cp);
applyI18n(_cp);
const _cpInput = _cp.querySelector('#cp-input');
const _cpResults = _cp.querySelector('#cp-results');
let _cpItems = [], _cpSel = 0, _cpDevices = [], _cpServices = [];

// Every chart says what it shows: its numbers as the label of the canvas, for screen readers
if (typeof Chart !== 'undefined') Chart.register({
    id: 'spoken',
    afterUpdate(chart) {
        const labels = chart.data.labels || [];
        const text = chart.data.datasets.map(d => `${d.label || ''}: ${(d.data || []).slice(-30).map((v, i) => {
            const n = labels[labels.length - Math.min(30, d.data.length) + i];
            return `${n == null ? '' : n + ' '}${v && typeof v === 'object' ? v.y : v}`;
        }).join(', ')}`).join('; ');
        chart.canvas.setAttribute('role', 'img');
        chart.canvas.setAttribute('aria-label', text.slice(0, 1500));
    },
});

function _cpTab(name) {
    const b = document.querySelector(`.tab-btn[data-tab="${name}"]`);
    if (b) b.click();
}

function _cpStaticActions() {
    // id = stable identity (stored pins/history), label = text in the current language
    const A = (id, key, run, hint) => ({ id, label: tr(key), hint, run });
    return [
        A('GO → THREAT MAP',      'ux_pal_go_threat',   () => _cpTab('threat'), '1'),
        A('GO → PROXY MONITOR',   'ux_pal_go_proxy',    () => _cpTab('proxy'), '4'),
        A('GO → LOCAL NETWORK',   'ux_pal_go_network',  () => _cpTab('network'), '2'),
        A('GO → SERVICES',        'ux_pal_go_services', () => _cpTab('services'), '3'),
        A('GO → PIHOLE',          'ux_pal_go_pihole',   () => _cpTab('pihole'), '5'),
        A('FAIL2BAN JAILS',       'ux_pal_f2b',         () => f2bOpen()),
        A('CHECK ALL SERVICES',   'ux_pal_check',       () => { _cpTab('services'); setTimeout(svcCheckAll, 300); }),
        A('OPEN SETTINGS',        'ux_pal_settings',    () => openSettings()),
        A('DATABASE VIEWER',      'ux_pal_db',          () => dbvOpen()),
        A('GENERATE REPORT',      'ux_pal_report',      () => generateReport()),
        A('TOGGLE GLOBE ROTATION','ux_pal_rotation',    () => _setRotation(_rotationLocked)),
        A('GLOBE VIEW — ARCS / HEAT / POINTS', 'ux_pal_globeview', () => $('globe-view-btn')?.click()),
        A('DEVICE SEARCH (NETWORK)', 'ux_pal_devsearch', () => { _cpTab('network'); $('net-search-btn')?.click(); }),
        ...THEME_ORDER.map(id => A('THEME — ' + id.toUpperCase(), THEME_LABEL[id], () => setPreset(id))),
        A('ATTACK TRENDS — 7 / 30 DNÍ', 'ux_pal_trends', () => trendsOpen(30)),
        A('ANALYTICS — heatmapa/korelace/predikce', 'ux_pal_analytics', () => analyticsOpen()),
        A('RESPONSE PLAYBOOKS — pravidla', 'ux_pal_playbooks', () => playbooksOpen()),
        A('ATTACK NETWORK GRAF',  'ux_pal_netgraph',    () => netGraphOpen()),
        A('DAILY REPORTS',        'ux_pal_reports',     () => reportsOpen()),
        A('REPLAY 24H NA GLOBUSU','ux_pal_replay',      () => { _cpTab('threat'); replayStart(); }),
        A('KIOSK MÓD — AUTO-CYKLENÍ TABŮ', 'ux_pal_kiosk', () => kioskToggle()),
        A('BACKUP DATABÁZE',      'ux_pal_backup',      () => downloadBackup()),
        A('ULOŽIT POHLED',        'ux_pal_saveview',    () => viewSave()),
        ...(_views().map(v => ({ id: 'POHLED — ' + v.name, label: tr('ux_pal_view', { name: v.name }), run: () => viewApply(v) }))),
        A('HELP / SHORTCUTS',     'ux_pal_help',        () => helpToggle(true), '?'),
    ];
}

function cpOpen() {
    _cp.classList.remove('hidden');
    _cpInput.value = '';
    _cpSel = 0;
    fetch('/api/devices').then(r => r.ok ? r.json() : []).then(d => { _cpDevices = d || []; cpRender(); }).catch(() => {});
    fetch('/api/services').then(r => r.ok ? r.json() : []).then(s => { _cpServices = Array.isArray(s) ? s : []; }).catch(() => {});
    cpRender();
    setTimeout(() => _cpInput.focus(), 30);
}
function cpClose() { _cp.classList.add('hidden'); }

function cpRender() {
    const q = _cpInput.value.trim().toLowerCase();
    let items = [];

    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(q)) {
        items.push({ group: tr('ux_grp_actions'), label: tr('ux_pal_block', { ip: q }), run: () => {
            _cpTab('network');
            setTimeout(() => {
                const i = $('mt-block-ip');
                if (i) { i.value = q; i.scrollIntoView({ block: 'center' }); i.focus(); }
            }, 250);
        } });
    }

    const allActions = _cpStaticActions();
    if (!q) {
        // Pinned + recent actions on top (only without a query)
        _cpPinned().forEach(id => {
            const a = allActions.find(x => x.id === id);
            if (a) items.push({ group: tr('ux_grp_pinned'), ...a });
        });
        _cpHistory().forEach(id => {
            const a = allActions.find(x => x.id === id);
            if (a && !_cpPinned().includes(id)) items.push({ group: tr('ux_grp_recent'), ...a });
        });
    }
    allActions
        .filter(a => !q || a.label.toLowerCase().includes(q))
        .forEach(a => items.push({ group: tr('ux_grp_actions'), ...a }));

    if (q) {
        _cpDevices
            .filter(d => (d.ip || '').includes(q) || (d.hostname || '').toLowerCase().includes(q) || (d.mac || '').toLowerCase().includes(q))
            .slice(0, 8)
            .forEach(d => items.push({
                group: tr('ux_grp_devices'), entity: true,
                label: `${d.hostname || d.ip} — ${d.ip}`,
                hint: d.is_online ? tr('ux_online') : tr('ux_offline'),
                run: () => { _cpTab('network'); openDeviceModal(d.mac); },
            }));

        const seen = new Set();
        (_attackHistory || [])
            .filter(a => a.src_ip && (a.src_ip.includes(q) || (a.country || '').toLowerCase().includes(q)))
            .filter(a => !seen.has(a.src_ip) && seen.add(a.src_ip))
            .slice(0, 6)
            .forEach(a => items.push({
                group: tr('ux_grp_attackers'), entity: true,
                label: `${a.src_ip} — ${a.country || '?'}`,
                hint: (_ipCounts.get(a.src_ip) || 1) + '×',
                run: () => { _cpTab('threat'); centerGlobeOn(a.lat, a.lon); },
            }));

        _cpServices
            .filter(s => JSON.stringify([s.name, s.url, s.host, s.dns_query]).toLowerCase().includes(q))
            .slice(0, 6)
            .forEach(s => items.push({
                group: tr('ux_grp_services'), entity: true,
                label: `${s.name || s.url || s.host} [${(s.type || '?').toUpperCase()}]`,
                hint: s.status || '',
                run: () => { _cpTab('services'); setTimeout(() => svcShowDetail(s.id), 400); },
            }));
    }

    _cpItems = items.slice(0, 18);
    if (_cpSel >= _cpItems.length) _cpSel = Math.max(0, _cpItems.length - 1);

    let lastGroup = null;
    _cpResults.innerHTML = _cpItems.map((it, i) => {
        const head = it.group !== lastGroup ? `<div class="cp-group">${it.group}</div>` : '';
        lastGroup = it.group;
        return `${head}<div class="cp-item${i === _cpSel ? ' sel' : ''}" data-i="${i}">
            <span class="cp-label"></span><span class="cp-hint-r"></span></div>`;
    }).join('') || `<div class="cp-group">${tr('ux_grp_none')}</div>`;
    // labels via textContent — they contain data from the DB/API
    _cpResults.querySelectorAll('.cp-item').forEach(el => {
        const it = _cpItems[+el.dataset.i];
        el.querySelector('.cp-label').textContent = it.label;
        // pin toggle only for actions (they are in allActions)
        if (!it.entity) {
            const pin = document.createElement('span');
            pin.className = 'cp-pin';
            pin.textContent = _cpPinned().includes(it.id || it.label) ? '★' : '☆';
            pin.title = tr('ux_pin');
            pin.addEventListener('click', e => { e.stopPropagation(); cpTogglePin(it.id || it.label); });
            el.querySelector('.cp-hint-r').replaceWith(pin);
        } else {
            el.querySelector('.cp-hint-r').textContent = it.hint || '';
        }
        el.addEventListener('click', () => { cpClose(); _cpPushHistory(it.id || it.label); it.run(); });
        el.addEventListener('mousemove', () => {
            if (_cpSel !== +el.dataset.i) { _cpSel = +el.dataset.i; _cpHighlight(); }
        });
    });
}

function _cpHighlight() {
    _cpResults.querySelectorAll('.cp-item').forEach(el =>
        el.classList.toggle('sel', +el.dataset.i === _cpSel));
}

_cpInput.addEventListener('input', () => { _cpSel = 0; cpRender(); });
_cpInput.addEventListener('keydown', e => {
    if (e.key === 'ArrowDown') { e.preventDefault(); if (_cpSel < _cpItems.length - 1) _cpSel++; _cpHighlight(); _scrollSel(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); if (_cpSel > 0) _cpSel--; _cpHighlight(); _scrollSel(); }
    else if (e.key === 'Enter') { const it = _cpItems[_cpSel]; if (it) { cpClose(); _cpPushHistory(it.id || it.label); it.run(); } }
    else if (e.key === 'Escape') cpClose();
});
function _scrollSel() {
    _cpResults.querySelector('.cp-item.sel')?.scrollIntoView({ block: 'nearest' });
}
_cp.addEventListener('click', e => { if (e.target === _cp) cpClose(); });

// ================================================================
// HELP OVERLAY — shortcuts + panel guide
// ================================================================
const _help = document.createElement('div');
_help.id = 'help-overlay';
_help.className = 'modal hidden';
_help.innerHTML = `
    <div class="modal-box" style="width:640px;max-height:85vh;overflow-y:auto;">
        <div class="ph"><span data-i18n="ux_help_title"></span>
            <button class="btn ghost" ${_da('click', 'helpToggle', false)}>✕</button></div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:16px;padding:10px 0;font-size:12px;">
            <div>
                <div class="cp-group" style="padding-left:0;" data-i18n="ux_help_shortcuts"></div>
                <table style="width:100%;border-collapse:collapse;line-height:2;">
                    <tr><td><b>Ctrl+K</b> / <b>/</b></td><td data-i18n="ux_help_k_palette"></td></tr>
                    <tr><td><b>1 – 5</b></td><td data-i18n="ux_help_k_tabs"></td></tr>
                    <tr><td><b>?</b></td><td data-i18n="ux_help_k_help"></td></tr>
                    <tr><td><b>ESC</b></td><td data-i18n="ux_help_k_esc"></td></tr>
                </table>
            </div>
            <div>
                <div class="cp-group" style="padding-left:0;" data-i18n="ux_help_flows"></div>
                <table style="width:100%;border-collapse:collapse;line-height:1.8;">
                    <tr><td><b data-i18n="ux_help_n_threat"></b></td><td data-i18n="ux_help_d_threat"></td></tr>
                    <tr><td><b data-i18n="ux_help_n_security"></b></td><td data-i18n="ux_help_d_security"></td></tr>
                    <tr><td><b data-i18n="ux_help_n_proxy"></b></td><td data-i18n="ux_help_d_proxy"></td></tr>
                    <tr><td><b data-i18n="ux_help_n_net"></b></td><td data-i18n="ux_help_d_net"></td></tr>
                    <tr><td><b data-i18n="ux_help_n_services"></b></td><td data-i18n="ux_help_d_services"></td></tr>
                    <tr><td><b>PIHOLE</b></td><td data-i18n="ux_help_d_pihole"></td></tr>
                </table>
            </div>
        </div>
        <div style="border-top:1px solid var(--border);padding-top:8px;font-size:12px;color:var(--muted);">
            <span data-i18n="ux_help_colors"></span> <span style="color:${PROTO_COLOR.ssh};">SSH</span> ·
            <span style="color:${PROTO_COLOR.http};">HTTP</span> ·
            <span style="color:${PROTO_COLOR.https};">HTTPS</span> ·
            <span style="color:${PROTO_COLOR.fail2ban};">FAIL2BAN</span> ·
            <span style="color:#00c8c8;" data-i18n="ux_help_c_session"></span>
        </div>
    </div>`;
document.body.appendChild(_help);
applyI18n(_help);

function helpToggle(show) {
    const on = show !== undefined ? show : _help.classList.contains('hidden');
    _help.classList.toggle('hidden', !on);
}
_help.addEventListener('click', e => { if (e.target === _help) helpToggle(false); });

// ================================================================
// GLOBAL KEYBOARD SHORTCUTS
// ================================================================
document.addEventListener('keydown', e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        _cp.classList.contains('hidden') ? cpOpen() : cpClose();
        return;
    }
    const t = e.target;
    if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === '/') { e.preventDefault(); cpOpen(); }
    else if (e.key === '?') helpToggle();
    else if (e.key >= '1' && e.key <= '6') {
        const btns = [...document.querySelectorAll('.tab-btn')].filter(b => b.offsetParent !== null);
        const b = btns[+e.key - 1];
        if (b) b.click();
    } else if (e.key === 'Escape') { cpClose(); helpToggle(false); }
});

// ================================================================
// SKELETON LOADING — shimmer instead of empty panels at startup
// ================================================================
['net-list', 'attack-hist', 'country-list', 'users-list', 'ast-top-ips'].forEach(id => {
    const el = $(id);
    if (el && !el.children.length)
        el.innerHTML = '<div class="skel"></div>'.repeat(5);
});

// ================================================================
// PANEL DRAG & DROP — swapping positions in the Threat Map grid (by dragging the header)
// ================================================================
(function panelDnd() {
    const panels = [...document.querySelectorAll('#tab-threat > .panel')].filter(p => p.id !== 'globe-panel');
    if (!panels.length) return;

    const saved = UIState.get('threat-areas', null);
    if (saved) panels.forEach(p => { if (saved[p.id]) p.style.gridArea = saved[p.id]; });

    let src = null;
    function _dndTitle(ph) {
        const base = ph.dataset.i18nTitle ? tr(ph.dataset.i18nTitle) : (ph.dataset.uxBase || '');
        ph.title = (base ? base + ' · ' : '') + tr('ux_dnd_hint');
    }
    document.addEventListener('alert:lang', () => panels.forEach(p => {
        const ph = p.querySelector('.ph');
        if (ph && ph.getAttribute('draggable')) _dndTitle(ph);
    }));
    panels.forEach(p => {
        const ph = p.querySelector('.ph');
        if (!ph || !p.id) return;
        ph.setAttribute('draggable', 'true');
        ph.dataset.uxBase = ph.title || '';
        _dndTitle(ph);
        ph.addEventListener('dragstart', e => {
            src = p;
            e.dataTransfer.effectAllowed = 'move';
            p.classList.add('dnd-src');
        });
        ph.addEventListener('dragend', () => {
            p.classList.remove('dnd-src');
            panels.forEach(x => x.classList.remove('dnd-over'));
        });
        p.addEventListener('dragover', e => {
            if (src && src !== p) { e.preventDefault(); p.classList.add('dnd-over'); }
        });
        p.addEventListener('dragleave', () => p.classList.remove('dnd-over'));
        p.addEventListener('drop', e => {
            e.preventDefault();
            p.classList.remove('dnd-over');
            if (!src || src === p) return;
            // computed grid-row-start = name of the named area
            const aSrc = getComputedStyle(src).gridRowStart;
            const aDst = getComputedStyle(p).gridRowStart;
            src.style.gridArea = aDst;
            p.style.gridArea = aSrc;
            const map = {};
            panels.forEach(x => { if (x.style.gridArea) map[x.id] = x.style.gridArea; });
            UIState.set('threat-areas', map);
        });
    });
})();

// ================================================================
// IP INTELLIGENCE CARD — click on an IP anywhere → detail + actions
// ================================================================
const _ipm = document.createElement('div');
_ipm.id = 'ipintel-modal';
_ipm.className = 'modal hidden';
_ipm.innerHTML = `
    <div class="modal-box" style="width:480px;max-height:85vh;display:flex;flex-direction:column;">
        <div class="ph"><span id="ipm-title">◤ IP INTEL</span>
            <button class="btn ghost" ${_da('click', 'hide', 'ipintel-modal')}>✕</button></div>
        <div id="ipm-body" style="flex:1;min-height:0;overflow-y:auto;padding:6px 0;font-size:12px;"></div>
        <div id="ipm-actions" class="modal-actions" style="flex-shrink:0;border-top:1px solid var(--border);padding-top:8px;flex-wrap:wrap;"></div>
    </div>`;
document.body.appendChild(_ipm);
_ipm.addEventListener('click', e => { if (e.target === _ipm) _ipm.classList.add('hidden'); });

let _ipmCurrent = null;
async function ipIntelOpen(ip) {
    if (!ip || !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return;
    _ipmCurrent = ip;
    $('ipm-title').textContent = tr('ux_ip_title', { ip });
    $('ipm-body').innerHTML = '<div class="skel"></div>'.repeat(4);
    $('ipm-actions').innerHTML = '';
    _ipm.classList.remove('hidden');

    let d;
    try { d = await fetch(`/api/ip/${encodeURIComponent(ip)}/intel`).then(r => r.json()); }
    catch { $('ipm-body').innerHTML = `<div class="empty">${tr('ux_lookup_failed')}</div>`; return; }

    const esc = s => String(s ?? '—').replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
    const protoRows = (d.protocols || []).map(p =>
        `<tr><td style="color:${PROTO_COLOR[p.protocol] || 'var(--fg)'};font-weight:700;">${esc(p.protocol.toUpperCase())}</td>
         <td style="text-align:right;">${p.n}×</td>
         <td style="text-align:right;color:var(--muted);" title="${esc(p.first_ts)} → ${esc(p.last_ts)}">${timeAgo(p.last_ts)}</td></tr>`).join('');
    const portChips = (d.ports || []).map(p =>
        `<span class="port">:${p.dst_port} ×${p.n}</span>`).join(' ');
    const recentRows = (d.recent || []).map(r =>
        `<tr><td style="color:var(--muted);white-space:nowrap;" title="${esc(r.ts)}">${timeAgo(r.ts)}</td>
         <td style="color:${PROTO_COLOR[r.protocol] || 'var(--fg)'};">${esc((r.protocol || '?').toUpperCase())}:${r.dst_port}</td>
         <td style="color:var(--muted);overflow:hidden;text-overflow:ellipsis;max-width:180px;white-space:nowrap;">${esc(r.payload)}</td></tr>`).join('');

    const repColor = d.reputation >= 70 ? 'var(--red)' : d.reputation >= 40 ? 'var(--yellow)' : 'var(--green)';
    $('ipm-body').innerHTML = `
        <div style="display:flex;align-items:center;gap:10px;padding:4px 0 8px;">
            <span style="font-size:12px;letter-spacing:1px;color:var(--muted);">${tr('ux_ipi_reputation')}</span>
            <div style="flex:1;height:10px;background:var(--bg-1);border:1px solid var(--border);">
                <div style="height:100%;width:${d.reputation ?? 0}%;background:${repColor};"></div></div>
            <span style="font-weight:800;color:${repColor};">${d.reputation ?? 0}/100</span>
            ${d.known_bad ? `<span style="color:var(--red);" title="${tr('ux_ipi_feed')}">☠</span>` : ''}
        </div>
        <div style="display:grid;grid-template-columns:90px 1fr;gap:3px 10px;padding:4px 0 10px;color:var(--muted);">
            <span>${tr('ux_ipi_country')}</span><span style="color:var(--fg)">${esc(d.country)}</span>
            <span>${tr('ux_ipi_isp')}</span><span style="color:var(--fg)">${esc(d.isp)}</span>
            <span>${tr('ux_ipi_asn')}</span><span style="color:var(--fg)">${esc(d.asn)}</span>
            <span>${tr('ux_ipi_coords')}</span><span style="color:var(--fg)">${(+d.lat).toFixed(3)}, ${(+d.lon).toFixed(3)}</span>
            <span>${tr('ux_ipi_bans')}</span><span style="color:var(--red)">${d.bans?.n || 0}×${d.bans?.last ? tr('ux_ipi_last', { t: timeAgo(d.bans.last) }) : ''}</span>
            <span>${tr('ux_ipi_watchlist')}</span><span id="ipm-watch-state" style="color:${d.watched ? 'var(--yellow)' : 'var(--muted)'}">${d.watched ? tr('ux_ipi_watched') : '—'}</span>
            ${d.web_maze ? `<span>${tr('ux_ipi_webmaze')}</span><span style="color:var(--fg)">${esc(tr('ux_ipi_webmaze_value', { depth: d.web_maze.depth, requests: d.web_maze.requests, services: d.web_maze.services }))}${d.web_maze.linked ? ' ↔ ' + esc(d.web_maze.linked) : ''}</span>` : ''}
        </div>
        ${protoRows ? `<div class="cp-group" style="padding-left:0;">${tr('ux_ipi_by_vector')}</div>
        <table style="width:100%;border-collapse:collapse;line-height:1.9;">${protoRows}</table>` : `<div class="empty">${tr('ux_ipi_no_attacks')}</div>`}
        ${portChips ? `<div class="cp-group" style="padding-left:0;margin-top:8px;">${tr('ux_ipi_ports')}</div><div style="display:flex;gap:4px;flex-wrap:wrap;">${portChips}</div>` : ''}
        ${recentRows ? `<div class="cp-group" style="padding-left:0;margin-top:8px;">${tr('ux_ipi_recent')}</div>
        <table style="width:100%;border-collapse:collapse;line-height:1.8;">${recentRows}</table>` : ''}
        <div class="cp-group" style="padding-left:0;margin-top:8px;">${tr('ux_ipi_external')}
            <button class="btn" style="font-size:12px;padding:1px 6px;margin-left:6px;" ${_da('click', 'ipEnrich', ip)}>${tr('ux_ipi_load')}</button></div>
        <div id="ipm-enrich" style="font-size:12px;color:var(--muted);"></div>`;

    const watched = d.watched;
    $('ipm-actions').innerHTML = `
        <button class="btn" id="ipm-watch-btn">${watched ? tr('ux_ipi_unwatch') : tr('ux_ipi_watch')}</button>
        <select id="ipm-block-for" class="btn" aria-label="${tr('ux_ipi_block_for')}">${
            [['1h', 'ux_ipi_for_1h'], ['1d', 'ux_ipi_for_1d'], ['1w', 'ux_ipi_for_1w'], ['', 'ux_ipi_for_ever']]
                .map(([v, k]) => `<option value="${v}"${v === '1w' ? ' selected' : ''}>${tr(k)}</option>`).join('')}</select>
        <button class="btn" id="ipm-block-btn" style="color:var(--red);border-color:var(--red);">${tr('ux_ipi_block')}</button>
        <button class="btn" id="ipm-never-btn">${tr('svc_mt_never')}</button>
        <button class="btn" id="ipm-report-btn">${tr('ux_ipi_report')}</button>
        <button class="btn" id="ipm-globe-btn">${tr('ux_ipi_globe')}</button>
        <a class="btn" href="https://www.abuseipdb.com/check/${ip}" target="_blank" style="text-decoration:none;">ABUSEIPDB ⧉</a>
        <a class="btn" href="https://bgp.he.net/ip/${ip}" target="_blank" style="text-decoration:none;">WHOIS ⧉</a>
        <a class="btn" href="/api/export/attacks?fmt=csv&ip=${encodeURIComponent(ip)}" style="text-decoration:none;">⬇ CSV</a>
        <a class="btn" href="/api/export/attacks?fmt=cef&ip=${encodeURIComponent(ip)}" style="text-decoration:none;" title="${tr('ux_ipi_cef_title')}">⬇ CEF</a>
        <button class="btn" id="ipm-copy-btn">${tr('ux_ipi_copy')}</button>`;

    $('ipm-watch-btn').addEventListener('click', async () => {
        const j = await (watched ? wlDel(ip) : wlAdd(ip));
        if (j.error) { showToast({ title: tr('ux_ipi_auth_req'), body: tr('ux_ipi_auth_body'), color: 'var(--red)' }); return; }
        showToast({ title: watched ? tr('ux_ipi_wl_removed') : tr('ux_ipi_wl_added'), body: ip, color: 'var(--yellow)' });
        ipIntelOpen(ip);
    });
    $('ipm-never-btn').addEventListener('click', async () => {
        if (!await uiConfirm(tr('svc_mt_never_confirm', { ip }), { danger: true })) return;
        const j = await fetch('/api/mikrotik/unblock', { method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip, never: true }) }).then(r => r.json()).catch(() => ({ ok: false }));
        showToast({ title: j.ok ? tr('svc_mt_done') : tr('svc_mt_refused'), body: j.ok ? ip : (j.error || '?'),
            color: j.ok ? 'var(--green)' : 'var(--red)' });
    });
    $('ipm-report-btn').addEventListener('click', async () => {
        if (!await uiConfirm(tr('ux_ipi_report_confirm', { ip }))) return;
        const j = await fetch(`/api/ip/${encodeURIComponent(ip)}/report`, { method: 'POST' })
            .then(r => r.json()).catch(() => ({ ok: false, error: tr('ux_ipi_req_failed') }));
        showToast({ title: j.ok ? tr('ux_ipi_reported') : tr('ux_ipi_report_failed'), body: j.ok ? ip : (j.error || '?'),
            color: j.ok ? 'var(--green)' : 'var(--red)' });
    });
    $('ipm-block-btn').addEventListener('click', async () => {
        const length = $('ipm-block-for'), label = length.options[length.selectedIndex].text;
        const j = await fetch('/api/mikrotik/block', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ ip, comment: 'sentinel-intel', timeout: length.value }),
        }).then(r => r.json()).catch(() => ({ ok: false, error: tr('ux_ipi_req_failed') }));
        showToast({
            title: j.ok ? tr('ux_ipi_blocked') : tr('ux_ipi_block_failed'),
            body: j.ok ? `${ip} · ${label}` : (j.error || '?'),
            color: j.ok ? 'var(--green)' : 'var(--red)',
        });
    });
    $('ipm-globe-btn').addEventListener('click', () => {
        _ipm.classList.add('hidden');
        _cpTab('threat');
        if (d.lat || d.lon) centerGlobeOn(d.lat, d.lon);
    });
    $('ipm-copy-btn').addEventListener('click', function () {
        navigator.clipboard?.writeText(ip);
        this.textContent = tr('ux_ipi_copied');
    });
}

// Hook: click on an IP in the attack card (threat map)
$('ac-ip')?.addEventListener('click', () => {
    const ip = $('ac-ip').textContent;
    if (ip && !ip.includes('-')) ipIntelOpen(ip);
});
if ($('ac-ip')) { $('ac-ip').style.cursor = 'pointer'; $('ac-ip').dataset.i18nTitle = 'ux_ipi_ac_title'; $('ac-ip').title = tr('ux_ipi_ac_title'); }

// ================================================================
// TRENDS 7/30 DAYS — long-term charts from alerts.db
// ================================================================
const _trm = document.createElement('div');
_trm.id = 'trends-modal';
_trm.className = 'modal hidden';
_trm.innerHTML = `
    <div class="modal-box" style="width:720px;max-width:96vw;display:flex;flex-direction:column;max-height:85vh;">
        <div class="ph"><span data-i18n="ux_tr_title"></span>
            <div style="display:flex;gap:6px;align-items:center;">
                <button class="chip" id="tr-7"  style="cursor:pointer;">7D</button>
                <button class="chip" id="tr-30" style="cursor:pointer;">30D</button>
                <button class="btn ghost" ${_da('click', 'hide', 'trends-modal')}>✕</button>
            </div></div>
        <div id="tr-delta" style="padding:6px 0;font-size:12px;color:var(--muted);"></div>
        <div style="height:260px;"><canvas id="tr-chart"></canvas></div>
        <div class="cp-group" style="padding-left:0;margin-top:10px;"><span data-i18n="ux_tr_asn_title"></span> <span style="color:var(--muted);font-weight:400;" data-i18n="ux_tr_asn_sub"></span></div>
        <div id="tr-asn" style="max-height:200px;overflow-y:auto;"></div>
    </div>`;
document.body.appendChild(_trm);
applyI18n(_trm);
_trm.addEventListener('click', e => { if (e.target === _trm) _trm.classList.add('hidden'); });
let _trChart = null, _trDays = 30;

async function trendsOpen(days = 30) {
    _trDays = days;
    _trm.classList.remove('hidden');
    $('tr-7').style.background  = days === 7  ? 'var(--accent)' : '';
    $('tr-7').style.color       = days === 7  ? '#0a1a1e' : '';
    $('tr-30').style.background = days === 30 ? 'var(--accent)' : '';
    $('tr-30').style.color      = days === 30 ? '#0a1a1e' : '';
    let d;
    try { d = await fetch(`/api/stats/trends?days=${days}`).then(r => r.json()); }
    catch { $('tr-delta').textContent = tr('ux_load_failed'); return; }

    const dayList = [];
    for (let i = days - 1; i >= 0; i--) {
        const dt = new Date();                 // local days, as the server stores them
        dt.setDate(dt.getDate() - i);
        dayList.push(`${dt.getFullYear()}-${String(dt.getMonth() + 1).padStart(2, '0')}-${String(dt.getDate()).padStart(2, '0')}`);
    }
    const protos = ['ssh', 'http', 'https'];
    const byProto = {};
    protos.forEach(p => byProto[p] = Object.fromEntries(dayList.map(x => [x, 0])));
    const other = Object.fromEntries(dayList.map(x => [x, 0]));
    (d.rows || []).forEach(r => {
        const bucket = byProto[r.protocol] || other;
        if (r.day in bucket) bucket[r.day] += r.n;
    });
    const bansMap = Object.fromEntries(dayList.map(x => [x, 0]));
    (d.bans || []).forEach(r => { if (r.day in bansMap) bansMap[r.day] += r.n; });

    const delta = d.total_previous > 0
        ? Math.round((d.total_current - d.total_previous) / d.total_previous * 100)
        : null;
    $('tr-delta').innerHTML =
        tr('ux_tr_last', { days, n: `<b style="color:var(--fg)">${d.total_current}</b>` }) +
        (delta !== null
            ? tr('ux_tr_vs', { d: `<b style="color:${delta > 0 ? 'var(--red)' : 'var(--green)'}">${delta > 0 ? '+' : ''}${delta}&nbsp;%&nbsp;${delta > 0 ? '↑' : '↓'}</b>` })
            : tr('ux_tr_no_cmp'));

    const labels = dayList.map(x => x.slice(5));
    const ds = [
        { label: 'SSH',      data: dayList.map(x => byProto.ssh[x]),   backgroundColor: PROTO_COLOR.ssh },
        { label: 'HTTP',     data: dayList.map(x => byProto.http[x]),  backgroundColor: PROTO_COLOR.http },
        { label: 'HTTPS',    data: dayList.map(x => byProto.https[x]), backgroundColor: PROTO_COLOR.https },
        { label: tr('ux_tr_other'),    data: dayList.map(x => other[x]),         backgroundColor: '#8c9ba1' },
        { label: tr('ux_tr_bans'), data: dayList.map(x => bansMap[x]), type: 'line',
          borderColor: PROTO_COLOR.fail2ban, backgroundColor: 'transparent', tension: 0.3, pointRadius: 2 },
    ];
    if (_trChart) _trChart.destroy();
    _trChart = new Chart($('tr-chart'), {
        type: 'bar',
        data: { labels, datasets: ds },
        options: {
            responsive: true, maintainAspectRatio: false,
            scales: {
                x: { stacked: true, ticks: { color: '#7f9fa5', font: { size: 11 } }, grid: { color: 'rgba(20,51,58,0.4)' } },
                y: { stacked: true, ticks: { color: '#7f9fa5', font: { size: 11 } }, grid: { color: 'rgba(20,51,58,0.4)' } },
            },
            plugins: {
                legend: { labels: { color: '#cfe7ec', font: { size: 11 }, boxWidth: 10 } },
                datalabels: { display: false },
            },
        },
    });

    // ASN / ISP breakdown pod grafem
    try {
        const asn = await fetch(`/api/stats/asn?days=${days}`).then(r => r.json());
        const rows = asn.rows || [];
        const max = rows.length ? rows[0].n : 1;
        $('tr-asn').innerHTML = rows.map(r => {
            const pct = Math.round(r.n / max * 100);
            return `<div style="display:flex;align-items:center;gap:8px;padding:3px 2px;font-size:12px;">
                <span class="tr-asn-name" style="flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;"></span>
                <div style="width:120px;height:10px;background:var(--bg-1);border:1px solid var(--border);flex-shrink:0;">
                    <div style="height:100%;width:${pct}%;background:var(--accent);opacity:0.8;"></div></div>
                <span style="width:52px;text-align:right;font-weight:700;color:var(--accent);flex-shrink:0;">${r.n.toLocaleString()}</span>
                <span style="width:44px;text-align:right;color:var(--muted);flex-shrink:0;" title="${tr('ux_tr_uniq')}">${r.ips} IP</span>
            </div>`;
        }).join('') || `<div class="empty">${tr('ux_no_data')}</div>`;
        // ISP names via textContent (data from GeoIP)
        const names = [...$('tr-asn').querySelectorAll('.tr-asn-name')];
        rows.forEach((r, i) => { if (names[i]) { names[i].textContent = r.isp; names[i].title = r.isp; } });
    } catch { $('tr-asn').innerHTML = `<div class="empty">${tr('ux_load_failed')}</div>`; }
}
$('tr-7').addEventListener('click', () => trendsOpen(7));
$('tr-30').addEventListener('click', () => trendsOpen(30));

// ================================================================
// SCHEDULED REPORTS — list of daily reports
// ================================================================
const _rpm = document.createElement('div');
_rpm.id = 'reports-modal';
_rpm.className = 'modal hidden';
_rpm.innerHTML = `
    <div class="modal-box" style="width:380px;max-height:70vh;display:flex;flex-direction:column;">
        <div class="ph"><span data-i18n="ux_rp_title"></span>
            <button class="btn ghost" ${_da('click', 'hide', 'reports-modal')}>✕</button></div>
        <div id="rp-list" style="flex:1;overflow-y:auto;display:flex;flex-direction:column;gap:4px;padding:6px 0;"></div>
        <div style="border-top:1px solid var(--border);padding-top:8px;display:flex;gap:6px;">
            <button class="btn primary" id="rp-gen" style="flex:1;">⚡ HTML</button>
            <button class="btn" id="rp-gen-pdf" style="flex:1;">⬇ PDF</button>
        </div>
    </div>`;
document.body.appendChild(_rpm);
applyI18n(_rpm);
_rpm.addEventListener('click', e => { if (e.target === _rpm) _rpm.classList.add('hidden'); });

async function reportsOpen() {
    _rpm.classList.remove('hidden');
    const list = await fetch('/api/reports').then(r => r.json()).catch(() => []);
    $('rp-list').innerHTML = (Array.isArray(list) && list.length)
        ? list.map(n => `
            <a href="/api/reports/${encodeURIComponent(n)}" target="_blank"
               style="display:block;padding:6px 10px;background:var(--input-bg);border:1px solid var(--border);
                      color:var(--fg);text-decoration:none;font-size:12px;">▤ ${n}</a>`).join('')
        : `<div class="empty">${tr('ux_rp_empty')}</div>`;
}
$('rp-gen').addEventListener('click', async () => {
    const j = await fetch('/api/reports/generate?lang=' + currentLang, { method: 'POST' }).then(r => r.json()).catch(() => ({}));
    if (j.ok) { showToast({ title: tr('ux_rp_generated'), body: j.name, color: 'var(--green)' }); reportsOpen(); }
    else showToast({ title: tr('ux_rp_failed'), body: j.error || tr('ux_rp_auth'), color: 'var(--red)' });
});
$('rp-gen-pdf').addEventListener('click', async () => {
    showToast({ title: 'PDF', body: tr('ux_rp_pdf_busy'), color: 'var(--muted)' });
    const j = await fetch('/api/reports/generate-pdf?lang=' + currentLang, { method: 'POST' }).then(r => r.json()).catch(() => ({}));
    if (j.ok) { showToast({ title: tr('ux_rp_pdf_ok'), body: j.name, color: 'var(--green)' }); reportsOpen(); }
    else showToast({ title: tr('ux_rp_pdf_fail'), body: j.error || tr('ux_rp_pdf_auth'), color: 'var(--red)' });
});

// ================================================================
// DASHBOARD SUMMARY BAR — overview above the Threat Map (today vs. yesterday…)
// ================================================================
const _PROTO_LABEL_SUM = { ssh: 'SSH', http: 'HTTP', https: 'HTTPS', fail2ban: 'F2B' };

function _pct(a, b) { return b > 0 ? Math.round((a - b) / b * 100) : null; }
function _deltaText(el, d, keyCmp) {
    if (d == null) { el.textContent = ''; el.className = 'sum-delta'; return; }
    el.textContent = `${d > 0 ? '↑ +' : d < 0 ? '↓ ' : '= '}${d} % ${tr(keyCmp)}`;
    // more attacks = worse → red; fewer = green
    el.className = 'sum-delta ' + (d > 10 ? 'up' : d < -10 ? 'down' : '');
}
let _sumLast = null;

async function summaryUpdate() {
    const bar = $('summary-bar');
    if (!bar || bar.classList.contains('hidden')) return;
    let s;
    try { s = await fetch('/api/stats/summary').then(r => r.json()); }
    catch { return; }
    if (!s || s.error) return;
    _sumLast = s;

    countUp($('sum-today'), s.attacks_today ?? 0);
    _deltaText($('sum-delta'), _pct(s.attacks_today, s.attacks_yesterday_same_time), 'ux_vs_yesterday_same');
    const sp = s.spark_24h || [], mx = Math.max(1, ...sp);
    $('sum-spark').innerHTML = sp.length
        ? `<polyline fill="none" stroke="var(--accent)" stroke-width="1.5" vector-effect="non-scaling-stroke" points="${
            sp.map((n, i) => `${(i * 96 / 23).toFixed(1)},${(22 - n / mx * 20).toFixed(1)}`).join(' ')}"/>` : '';

    countUp($('sum-1h'), s.attacks_last_hour ?? 0);
    _deltaText($('sum-1h-delta'), _pct(s.attacks_last_hour, s.attacks_prev_hour), 'ux_vs_prev_hour');

    $('sum-vec').textContent = s.top_vector ? (_PROTO_LABEL_SUM[s.top_vector] || s.top_vector.toUpperCase()) : '—';
    $('sum-vec').style.color = s.top_vector ? (PROTO_COLOR[s.top_vector] || 'var(--fg)') : 'var(--muted)';
    $('sum-vec-sub').textContent = s.top_vector ? tr('ux_sum_in_24h', { n: s.top_vector_n }) : tr('ux_sum_none_24h');
    $('sum-hot').textContent = s.hot_country || '—';
    $('sum-hot-sub').textContent = s.hot_country ? tr('ux_sum_in_1h', { n: s.hot_country_n }) : tr('ux_sum_quiet_1h');
    $('sum-dev').textContent = `${s.devices_online ?? 0}/${s.devices_total ?? 0}`;
    $('sum-dev-sub').textContent = s.devices_total ? tr('ux_sum_online') : '';

    const phCell = $('sum-ph-cell');
    if (s.pihole_block_pct != null) { phCell.style.display = ''; $('sum-ph').textContent = Math.round(s.pihole_block_pct) + ' %'; }
    else phCell.style.display = 'none';
}

// Click on a tile = go where the number comes from.
function _sumAct(act) {
    const tab = t => document.querySelector(`.tab-btn[data-tab="${t}"]`)?.click();
    switch (act) {
        case 'trends':  if (typeof trendsOpen === 'function') trendsOpen(30); break;
        case 'hour':    if (typeof setGlobeWindow === 'function') setGlobeWindow(1); break;
        case 'vector':  if (_sumLast?.top_vector && typeof setProtoFilter === 'function') setProtoFilter(_sumLast.top_vector); break;
        case 'hot': {
            const c = _sumLast?.hot_country;
            if (!c || typeof _windowGroups !== 'function') break;
            if (typeof setGlobeWindow === 'function') setGlobeWindow(1);
            const g = [..._windowGroups('all').entries()].filter(([, v]) => v.latest.country === c).sort((a, b) => b[1].n - a[1].n)[0];
            if (g) { centerGlobeOn(g[1].latest.startLat, g[1].latest.startLng); openPlacePanel(g[0]); }
            break;
        }
        case 'devices': tab('network'); break;
        case 'pihole':  tab('pihole'); break;
    }
}
$('summary-bar')?.addEventListener('click', e => { const c = e.target.closest('.sum-cell[data-act]'); if (c) _sumAct(c.dataset.act); });
$('summary-bar')?.addEventListener('keydown', e => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const c = e.target.closest('.sum-cell[data-act]'); if (c) { e.preventDefault(); _sumAct(c.dataset.act); }
});

// The bar belongs only on the Threat Map — sync with the active tab
function summarySyncVisibility() {
    const bar = $('summary-bar');
    if (!bar) return;
    // For a logged-out user the summary carries no data (401) and would show only zeros.
    const show = ((typeof _activeTab === 'undefined') || _activeTab === 'threat')
        && (typeof _isAuthenticated === 'undefined' || _isAuthenticated);
    bar.classList.toggle('hidden', !show);
    if (show) summaryUpdate();
}
document.querySelectorAll('.tab-btn').forEach(b => b.addEventListener('click', summarySyncVisibility));
summarySyncVisibility();
setInterval(() => { if (!document.hidden) summarySyncVisibility(); }, 30000);

// ================================================================
// KIOSK MODE — auto-cycling tabs for a wall display (?kiosk or palette)
// ================================================================
const _kiosk = { active: false, timer: null, wakeLock: null, idx: 0, intervalS: 20 };

// Wall display: bigger numbers, no controls, tabs rotate on a timer. The progress bar at the top
// shows when the next view comes; a small exit button appears for a few seconds after any
// movement or touch (a TV browser has no Esc key).
function _kioskUi() {
    if (document.getElementById('kiosk-bar')) return;
    const bar = document.createElement('div'); bar.id = 'kiosk-bar'; bar.innerHTML = '<i></i>';
    const lbl = document.createElement('div'); lbl.id = 'kiosk-label';
    const ex = document.createElement('button'); ex.id = 'kiosk-exit'; ex.type = 'button';
    ex.textContent = tr('kiosk_exit'); ex.addEventListener('click', kioskStop);
    document.body.append(bar, lbl, ex);
    let hideT = null;
    const wake = () => {
        if (!_kiosk.active) return;
        ex.classList.add('show'); document.body.classList.add('kiosk-awake');
        clearTimeout(hideT);
        hideT = setTimeout(() => { ex.classList.remove('show'); document.body.classList.remove('kiosk-awake'); }, 4000);
    };
    ['mousemove', 'touchstart', 'keydown'].forEach(ev => document.addEventListener(ev, wake, {passive: true}));
}
function _kioskTick() {
    const tabs = [...document.querySelectorAll('.tab-btn')].filter(b => b.offsetParent !== null);
    const cur = tabs.find(b => b.classList.contains('active'));
    const lbl = document.getElementById('kiosk-label');
    if (lbl && cur) lbl.textContent = cur.textContent.trim();
    const i = document.querySelector('#kiosk-bar i');
    if (i) { i.style.transition = 'none'; i.style.width = '0'; void i.offsetWidth;
             i.style.transition = `width ${_kiosk.intervalS}s linear`; i.style.width = '100%'; }
}

async function kioskStart(intervalS = 20) {
    if (_kiosk.active) return;
    _kiosk.active = true;
    _kiosk.intervalS = intervalS;
    document.body.classList.add('kiosk-mode');
    _kioskUi(); _kioskTick();
    // Full screen only when started by a click (the browser refuses it otherwise)
    try { if (navigator.userActivation?.isActive && !document.fullscreenElement) await document.documentElement.requestFullscreen(); } catch {}
    // Wake lock — the display does not sleep (supported only in a secure context)
    try { _kiosk.wakeLock = await navigator.wakeLock?.request('screen'); } catch {}

    const tabs = () => [...document.querySelectorAll('.tab-btn')].filter(b => b.offsetParent !== null);
    _kiosk.idx = Math.max(0, tabs().findIndex(b => b.classList.contains('active')));
    _kiosk.timer = setInterval(() => {
        const t = tabs();
        if (!t.length) return;
        _kiosk.idx = (_kiosk.idx + 1) % t.length;
        t[_kiosk.idx].click();
        _kioskTick();
    }, intervalS * 1000);

    showToast({ title: tr('ux_kiosk_title'), body: tr('ux_kiosk_body', { s: intervalS }), color: 'var(--accent)' });
}

function kioskStop() {
    if (!_kiosk.active) return;
    _kiosk.active = false;
    clearInterval(_kiosk.timer);
    document.body.classList.remove('kiosk-mode', 'kiosk-awake');
    try { if (document.fullscreenElement) document.exitFullscreen(); } catch {}
    _kiosk.wakeLock?.release?.().catch(() => {});
    _kiosk.wakeLock = null;
}

function kioskToggle() { _kiosk.active ? kioskStop() : kioskStart(); }

// Re-acquire the wake lock after returning to the tab (the browser releases it when hidden)
document.addEventListener('visibilitychange', async () => {
    if (_kiosk.active && !document.hidden && !_kiosk.wakeLock) {
        try { _kiosk.wakeLock = await navigator.wakeLock?.request('screen'); } catch {}
    }
});
document.addEventListener('keydown', e => { if (e.key === 'Escape' && _kiosk.active) kioskStop(); });

// Deep link from Sentinel: `#ip/<address>` opens the IP intel window and, for an attacker seen on the
// globe, centres it and opens the place panel. The hash is removed so a reload does not repeat it.
function _ipDeepLink() {
    const m = location.hash.match(/^#ip\/([0-9A-Fa-f:.]{3,45})$/);
    if (!m) return;
    const ip = m[1];
    if (!/^(\d{1,3}\.){3}\d{1,3}$/.test(ip) && !/^[0-9A-Fa-f:]*:[0-9A-Fa-f:]*$/.test(ip)) return;
    history.replaceState(null, '', location.pathname + location.search);
    _cpTab('threat');
    setTimeout(() => {
        const a = (typeof _attackHistory !== 'undefined' ? _attackHistory : []).find(x => x.src_ip === ip);
        if (a && a.lat != null) {
            centerGlobeOn(a.lat, a.lon);
            if (typeof openPlacePanel === 'function') openPlacePanel(_flowKey(a.lat, a.lon));
        }
        ipIntelOpen(ip);
    }, 1200);
}
window.addEventListener('load', () => setTimeout(_ipDeepLink, 600));
window.addEventListener('hashchange', _ipDeepLink);

// Auto-start via ?kiosk or ?kiosk=30
{
    const kp = new URLSearchParams(location.search).get('kiosk');
    if (kp !== null) window.addEventListener('load', () => kioskStart(parseInt(kp) || 20));
}

// ================================================================
// FAIL2BAN JAIL MANAGEMENT — overview of jails across hosts + unban
// ================================================================
const _f2b = document.createElement('div');
_f2b.id = 'f2b-modal';
_f2b.className = 'modal hidden';
_f2b.innerHTML = `
    <div class="modal-box" style="width:640px;max-width:96vw;max-height:85vh;display:flex;flex-direction:column;">
        <div class="ph"><span data-i18n="ux_f2b_title"></span>
            <div style="display:flex;gap:6px;align-items:center;">
                <span class="chip" id="f2b-total">—</span>
                <button class="btn" id="f2b-refresh" style="font-size:12px;">↺</button>
                <button class="btn ghost" ${_da('click', 'hide', 'f2b-modal')}>✕</button>
            </div></div>
        <div id="f2b-body" style="flex:1;min-height:0;overflow-y:auto;padding:6px 0;font-size:12px;"></div>
    </div>`;
document.body.appendChild(_f2b);
applyI18n(_f2b);
_f2b.addEventListener('click', e => { if (e.target === _f2b) _f2b.classList.add('hidden'); });
$('f2b-refresh').addEventListener('click', f2bOpen);

async function f2bOpen() {
    _f2b.classList.remove('hidden');
    $('f2b-body').innerHTML = '<div class="skel"></div>'.repeat(4);
    let d;
    try { d = await fetch('/api/fail2ban/jails').then(r => r.json()); }
    catch { $('f2b-body').innerHTML = `<div class="empty">${tr('ux_load_failed')}</div>`; return; }
    if (d.error) { $('f2b-body').innerHTML = `<div class="empty">${tr('ux_login_required')}</div>`; return; }
    $('f2b-total').textContent = tr('ux_f2b_banned_n', { n: d.total_banned ?? 0 });

    const esc = s => String(s ?? '').replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
    // only hosts with at least one ban or an error; OK ones without bans go into the summary
    const withBans = d.hosts.filter(h => h.ok && h.jails.some(j => j.banned_count > 0));
    const errored = d.hosts.filter(h => !h.ok);
    const clean = d.hosts.filter(h => h.ok && !h.jails.some(j => j.banned_count > 0)).length;

    $('f2b-body').innerHTML = (withBans.map(h => `
        <div style="margin:0 0 10px;border:1px solid var(--border);">
            <div style="padding:5px 10px;background:var(--panel-2);font-weight:700;color:var(--accent);">${esc(h.host)}</div>
            ${h.jails.filter(j => j.banned_count > 0).map(j => `
                <div style="padding:6px 10px;border-top:1px solid var(--border);">
                    <div style="color:var(--muted);margin-bottom:4px;">${tr('ux_f2b_jail', { name: `<b style="color:var(--fg)">${esc(j.name)}</b>`, n: j.banned_count })}</div>
                    <div style="display:flex;flex-wrap:wrap;gap:4px;">
                        ${j.banned.map(ip => `<span class="f2b-ip" data-host="${esc(h.host)}" data-jail="${esc(j.name)}" data-ip="${esc(ip)}"
                            title="${tr('ux_f2b_unban_title')}">${esc(ip)} ✕</span>`).join('')}
                    </div>
                </div>`).join('')}
        </div>`).join('') || `<div class="empty">${tr('ux_f2b_none')}</div>`)
        + `<div style="padding:6px 10px;color:var(--muted);font-size:12px;border-top:1px dashed var(--border);">
            ${tr('ux_f2b_clean', { n: clean })}${errored.length ? tr('ux_f2b_down', { n: errored.length, list: errored.slice(0,3).map(h=>esc(h.host)).join(', ') + (errored.length>3?'…':'') }) : ''}</div>`;

    $('f2b-body').querySelectorAll('.f2b-ip').forEach(el => {
        el.addEventListener('click', async () => {
            if (!await uiConfirm(tr('ux_f2b_confirm', { ip: el.dataset.ip, jail: el.dataset.jail, host: el.dataset.host }))) return;
            el.style.opacity = '0.5';
            const r = await fetch('/api/fail2ban/unban', {
                method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ host: el.dataset.host, jail: el.dataset.jail, ip: el.dataset.ip }),
            }).then(x => x.json()).catch(() => ({ ok: false }));
            if (r.ok) { el.remove(); showToast({ title: tr('ux_f2b_unbanned'), body: el.dataset.ip, color: 'var(--green)' }); }
            else { el.style.opacity = '1'; showToast({ title: tr('ux_f2b_unban_failed'), body: r.error || '?', color: 'var(--red)' }); }
        });
    });
}

// ================================================================
// DASHBOARD TOOLS — hiding panels (Threat Map) + fullscreen/PNG of charts
// ================================================================
(function dashboardTools() {
    // 1) Hiding panels in the Threat Map grid (persisted)
    const hidden = new Set(UIState.get('threat-hidden', []));
    const panels = [...document.querySelectorAll('#tab-threat > .panel')].filter(p => p.id && p.id !== 'globe-panel');
    panels.forEach(p => {
        if (hidden.has(p.id)) p.classList.add('panel-collapsed');
        const ph = p.querySelector('.ph');
        if (!ph || ph.querySelector('.panel-hide')) return;
        const btn = document.createElement('button');
        btn.className = 'panel-hide';
        btn.dataset.i18nTitle = 'ux_hide_panel';
        btn.title = tr('ux_hide_panel');
        btn.textContent = '–';
        btn.addEventListener('click', e => {
            e.stopPropagation();
            p.classList.toggle('panel-collapsed');
            const h = p.classList.contains('panel-collapsed');
            if (h) hidden.add(p.id); else hidden.delete(p.id);
            UIState.set('threat-hidden', [...hidden]);
            _syncPanelMenu();
        });
        ph.appendChild(btn);
    });

    // Menu for restoring hidden panels (in the summary bar)
    function _syncPanelMenu() {
        let menu = document.getElementById('panel-restore');
        const collapsed = panels.filter(p => p.classList.contains('panel-collapsed'));
        if (!collapsed.length) { menu?.remove(); return; }
        if (!menu) {
            menu = document.createElement('div');
            menu.id = 'panel-restore';
            document.getElementById('summary-bar')?.appendChild(menu);
        }
        menu.innerHTML = '';
        const lbl = document.createElement('span');
        lbl.className = 'sum-lbl'; lbl.dataset.i18n = 'ux_hidden'; lbl.textContent = tr('ux_hidden');
        menu.appendChild(lbl);
        collapsed.forEach(p => {
            const name = p.querySelector('.ph span')?.textContent?.replace(/^◤\s*/, '') || p.id;
            const b = document.createElement('button');
            b.className = 'geo-chip'; b.textContent = '+ ' + name;
            b.addEventListener('click', () => {
                p.classList.remove('panel-collapsed');
                hidden.delete(p.id); UIState.set('threat-hidden', [...hidden]); _syncPanelMenu();
            });
            menu.appendChild(b);
        });
    }
    _syncPanelMenu();
    window._uxSyncPanelMenu = _syncPanelMenu;

    // 2) Chart panely — fullscreen + PNG export
    document.querySelectorAll('.fsc-chart-panel .ph, .panel > .ph').forEach(ph => {
        const canvas = ph.parentElement.querySelector('canvas');
        if (!canvas || ph.querySelector('.chart-tools')) return;
        const tools = document.createElement('span');
        tools.className = 'chart-tools';
        const png = document.createElement('button');
        png.textContent = '⇩'; png.dataset.i18nTitle = 'ux_chart_png'; png.title = tr('ux_chart_png');
        png.addEventListener('click', e => {
            e.stopPropagation();
            const a = document.createElement('a');
            a.href = canvas.toDataURL('image/png');
            a.download = (canvas.id || 'chart') + '.png';
            a.click();
        });
        const fs = document.createElement('button');
        fs.textContent = '⛶'; fs.dataset.i18nTitle = 'ux_chart_fs'; fs.title = tr('ux_chart_fs');
        fs.addEventListener('click', e => {
            e.stopPropagation();
            const wrap = canvas.closest('.fsc-chart-wrap') || canvas.parentElement;
            wrap.classList.toggle('chart-fullscreen');
            document.body.classList.toggle('has-fullscreen', wrap.classList.contains('chart-fullscreen'));
        });
        tools.append(png, fs);
        ph.appendChild(tools);
    });
})();

// ESC closes the chart fullscreen
document.addEventListener('keydown', e => {
    if (e.key === 'Escape') {
        const f = document.querySelector('.chart-fullscreen');
        if (f) { f.classList.remove('chart-fullscreen'); document.body.classList.remove('has-fullscreen'); }
    }
});

// ================================================================
// CONTEXT MENU ON IP — right click anywhere on an IP address
// ================================================================
const _ctxMenu = document.createElement('div');
_ctxMenu.id = 'ip-ctx-menu';
_ctxMenu.className = 'hidden';
document.body.appendChild(_ctxMenu);

const _IP_RE = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/;

function _extractIP(el) {
    // find the IP in the element text or its data attributes
    const cand = el.dataset?.ip || el.textContent || '';
    const m = cand.match(_IP_RE);
    return m ? m[0] : null;
}

document.addEventListener('contextmenu', e => {
    const el = e.target.closest('[data-ip], .ip, .cp-item, td');
    if (!el) return;
    const ip = _extractIP(el);
    if (!ip) return;
    e.preventDefault();
    _ctxShow(e.clientX, e.clientY, ip);
});

// One menu for an address, wherever it appears: right click, long press on a phone, or the ⋯ button.
function _ctxShow(x, y, ip) {
    const watched = typeof _isWatched === 'function' && _isWatched(ip);
    const blocked = typeof Blocked !== 'undefined' && !!Blocked.info(ip);
    const canBlock = !_workMode && _lastCfg?.mikrotik_enabled && _isAuthenticated;
    const items = [
        [tr('ux_ctx_intel'), () => ipIntelOpen(ip)],
    ];
    if (canBlock) {
        items.push(blocked
            ? [tr('ux_ctx_unblock'), async () => {
                if (!await uiConfirm(tr('ux_ctx_unblock_confirm', { ip }))) return;
                await mtUnblockIP(ip);
                setTimeout(() => Blocked.refresh(), 1800);
            }]
            : [tr('ux_ctx_block_now'), async () => {
                if (!await uiConfirm(tr('pp_block_confirm', { ip }))) return;
                await mtBlockFromList(ip);
                setTimeout(() => Blocked.refresh(), 1800);
            }]);
    } else if (_isAuthenticated) {
        items.push([tr('ux_ctx_block'), () => {
            _cpTab('network');
            setTimeout(() => { const i = $('mt-block-ip'); if (i) { i.value = ip; i.focus(); } }, 250);
        }]);
    }
    items.push(
        [watched ? tr('ux_ctx_unwatch') : tr('ux_ctx_watch'), async () => {
            const j = await (watched ? wlDel(ip) : wlAdd(ip));
            if (j.error) showToast({ title: tr('ux_ipi_auth_req'), color: 'var(--red)' });
            else showToast({ title: watched ? tr('ux_ctx_unwatched') : tr('ux_ctx_watched'), body: ip, color: 'var(--yellow)' });
        }],
        [tr('ux_ctx_globe'), () => {
            const a = (_attackHistory || []).find(x => x.src_ip === ip);
            _cpTab('threat');
            if (a) { centerGlobeOn(a.lat, a.lon); if (typeof openPlacePanel === 'function') openPlacePanel(_flowKey(a.lat, a.lon)); }
        }],
        ...((typeof _lastCfg !== 'undefined' && _lastCfg && _lastCfg.sentinel_web_url)
            ? [[tr('ux_ctx_sentinel'), () => window.open(`${_lastCfg.sentinel_web_url}/#find/${encodeURIComponent(ip)}`, '_blank', 'noopener')]] : []),
        [tr('ux_ctx_copy'), () => navigator.clipboard?.writeText(ip)],
        [tr('ux_ctx_export'), () => { window.location.href = `/api/export/attacks?fmt=csv&ip=${encodeURIComponent(ip)}`; }],
    );
    _ctxMenu.innerHTML = `<div class="ctx-head">${_escHtml(ip)}${blocked ? ` <span class="ctx-tag">${tr('pp_blocked')}</span>` : ''}</div>`;
    items.forEach(([label, fn]) => {
        const b = document.createElement('button');
        b.textContent = label;
        b.addEventListener('click', () => { _ctxHide(); fn(); });
        _ctxMenu.appendChild(b);
    });
    _ctxMenu.classList.remove('hidden');
    const w = _ctxMenu.offsetWidth, h = _ctxMenu.offsetHeight;
    _ctxMenu.style.left = Math.max(4, Math.min(x, innerWidth - w - 8)) + 'px';
    _ctxMenu.style.top = Math.max(4, Math.min(y, innerHeight - h - 8)) + 'px';
}

// ⋯ button next to an address
document.addEventListener('click', e => {
    const b = e.target.closest('.ip-more');
    if (!b) return;
    e.preventDefault(); e.stopPropagation();
    const r = b.getBoundingClientRect();
    _ctxShow(r.left, r.bottom + 2, b.dataset.ip);
}, true);

// Long press on a phone (there is no right button)
(function () {
    let timer = null, sx = 0, sy = 0, fired = false;
    const target = e => e.target.closest('[data-ip], .ta-row, .hist-row');
    document.addEventListener('touchstart', e => {
        const el = target(e);
        if (!el || e.touches.length !== 1) return;
        const ip = _extractIP(el);
        if (!ip) return;
        sx = e.touches[0].clientX; sy = e.touches[0].clientY; fired = false;
        timer = setTimeout(() => { fired = true; _ctxShow(sx, sy, ip); if (navigator.vibrate) navigator.vibrate(15); }, 550);
    }, { passive: true });
    const cancel = () => clearTimeout(timer);
    document.addEventListener('touchmove', e => { if (Math.hypot(e.touches[0].clientX - sx, e.touches[0].clientY - sy) > 10) cancel(); }, { passive: true });
    document.addEventListener('touchend', e => { cancel(); if (fired) { e.preventDefault(); fired = false; } });
    document.addEventListener('touchcancel', cancel);
})();
function _ctxHide() { _ctxMenu.classList.add('hidden'); }
document.addEventListener('click', _ctxHide);
document.addEventListener('scroll', _ctxHide, true);

// ================================================================
// PALETTE — history and pinned actions
// ================================================================
function _cpHistory() { return UIState.get('cp-history', []); }
function _cpPushHistory(label) {
    let h = _cpHistory().filter(l => l !== label);
    h.unshift(label);
    UIState.set('cp-history', h.slice(0, 8));
}
function _cpPinned() { return UIState.get('cp-pinned', []); }
function cpTogglePin(label) {
    let p = _cpPinned();
    p = p.includes(label) ? p.filter(l => l !== label) : [...p, label];
    UIState.set('cp-pinned', p);
    cpRender();
}

// ================================================================
// ONBOARDING TOUR — simple guide on first launch
// ================================================================
// The guide opens by itself on the first visit and any time from the user menu.
const _GUIDE = [
    { t: 'gd_1_t', b: 'gd_1_b', art: () => `<svg viewBox="0 0 260 46" class="gd-art" aria-hidden="true">
        <g stroke="var(--accent)" fill="none" stroke-linecap="round"><path d="M10 12h120" stroke-width="1.5" stroke-dasharray="14 10"/><path d="M10 34h120" stroke-width="4" stroke-dasharray="7 6"/></g>
        <g fill="var(--fg)" font-size="11"><text x="142" y="16">${tr('gd_1_few')}</text><text x="142" y="38">${tr('gd_1_many')}</text></g></svg>` },
    { t: 'gd_2_t', b: 'gd_2_b', art: () => `<div class="gd-art gd-row"><span>198.51.100.7</span><span class="gd-mute">×5 · 7 h</span><button type="button" class="ip-more" tabindex="-1" aria-hidden="true">⋯</button></div>` },
    { t: 'gd_3_t', b: 'gd_3_b', art: () => `<div class="gd-art gd-hud"><span class="gd-dot on"></span><span class="gd-dot"></span><span class="gd-bell"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9a6 6 0 0 1 12 0c0 6 2.5 7.5 2.5 7.5h-17S6 15 6 9z"/><path d="M10 20a2 2 0 0 0 4 0"/></svg><i class="gd-red"></i></span></div>` },
    { t: 'gd_4_t', b: 'gd_4_b', bt: 'gd_4_b_touch', art: () => (matchMedia('(pointer: coarse)').matches
        ? `<div class="gd-art gd-kbd"><span>${tr('gd_4_nav')}</span></div>`
        : `<div class="gd-art gd-kbd"><kbd>Ctrl</kbd>+<kbd>K</kbd> <kbd>?</kbd> <kbd>1</kbd>–<kbd>6</kbd></div>`) },
];

function openGuide() {
    document.getElementById('onboard-overlay')?.remove();
    let n = 0;
    const ov = document.createElement('div');
    ov.id = 'onboard-overlay';
    ov.className = 'modal';
    ov.setAttribute('role', 'dialog'); ov.setAttribute('aria-modal', 'true');
    document.body.appendChild(ov);
    const finish = () => { UIState.set('onboarded', true); ov.remove(); document.removeEventListener('keydown', onKey); };
    function render() {
        const st = _GUIDE[n], last = n === _GUIDE.length - 1;
        const touch = matchMedia('(pointer: coarse)').matches;
        ov.innerHTML = `<div class="modal-box gd-box">
            <div class="ph"><span>${tr('gd_title')}</span><span class="gd-step">${tr('gd_step', { n: n + 1, t: _GUIDE.length })}</span></div>
            <h3 class="gd-h">${tr(st.t)}</h3>
            ${st.art()}
            <p class="gd-p">${tr(touch && st.bt ? st.bt : st.b)}</p>
            <div class="gd-dots">${_GUIDE.map((_, i) => `<i class="${i === n ? 'on' : ''}"></i>`).join('')}</div>
            <div class="modal-actions gd-actions">
                ${last ? '' : `<button type="button" class="btn ghost" data-g="skip">${tr('gd_skip')}</button>`}
                ${n ? `<button type="button" class="btn" data-g="back">${tr('gd_back')}</button>` : ''}
                <button type="button" class="btn primary" id="onboard-done" data-g="${last ? 'done' : 'next'}">${tr(last ? 'gd_done' : 'gd_next')}</button>
            </div></div>`;
        ov.querySelector('[data-g="next"], [data-g="done"]').focus();
    }
    ov.addEventListener('click', e => {
        const g = e.target.closest('[data-g]')?.dataset.g;
        if (g === 'next') { n++; render(); }
        else if (g === 'back') { n--; render(); }
        else if (g === 'skip' || g === 'done') finish();
    });
    const onKey = e => {
        if (e.key === 'Escape') finish();
        else if (e.key === 'ArrowRight' && n < _GUIDE.length - 1) { n++; render(); }
        else if (e.key === 'ArrowLeft' && n > 0) { n--; render(); }
    };
    document.addEventListener('keydown', onKey);
    document.addEventListener('alert:lang', () => { if (document.body.contains(ov)) render(); });
    render();
}

(function onboarding() {
    $('guide-btn')?.addEventListener('click', openGuide);
    $('kiosk-btn')?.addEventListener('click', () => { $('user-menu')?.classList.add('hidden'); kioskStart(); });
    if (UIState.get('onboarded', false)) return;
    if (new URLSearchParams(location.search).get('solo') || new URLSearchParams(location.search).get('kiosk')) return;
    setTimeout(() => { if (!UIState.get('onboarded', false)) openGuide(); }, 1500);
})();

// ================================================================
// HOME/WORK indicator in the HUD — click opens mode settings
// ================================================================
(function modeIndicator() {
    const el = $('hud-home');
    if (!el) return;
    el.style.cursor = 'pointer';
    el.dataset.i18nTitle = 'ux_hud_home_title';
    el.title = tr('ux_hud_home_title');
    el.addEventListener('click', () => {
        if (typeof openSettings === 'function' && document.querySelector('.auth-only')?.offsetParent !== null)
            openSettings();
    });
})();

// ================================================================
// SAVED VIEWS — snapshot of tab + filter + scheme
// ================================================================
function _views() { return UIState.get('saved-views', []); }
async function viewSave() {
    const name = await uiPrompt(tr('ux_view_prompt'));
    if (!name) return;
    const v = {
        name,
        tab: (typeof _activeTab !== 'undefined') ? _activeTab : 'threat',
        filter: (typeof _attackHistFilter !== 'undefined') ? _attackHistFilter : 'all',
        preset: _lookState().preset,
    };
    UIState.set('saved-views', [..._views().filter(x => x.name !== name), v]);
    showToast({ title: tr('ux_view_saved'), body: name, color: 'var(--green)' });
}
function viewApply(v) {
    if (v.preset) setPreset(v.preset);
    else if (v.scheme) setPreset(({ matrix: 'terminal' })[v.scheme] || 'dark');          // views saved before the shared themes
    const tb = document.querySelector(`.tab-btn[data-tab="${v.tab}"]`);
    if (tb) tb.click();
    if (v.filter) {
        if (typeof setProtoFilter === 'function') setProtoFilter(v.filter);
    }
}

// ================================================================
// KEYBOARD TABLE NAVIGATION — DB viewer (j/k + Enter)
// ================================================================
let _dbvKbRow = -1;
document.addEventListener('keydown', e => {
    const dbv = $('db-viewer');
    if (!dbv || dbv.classList.contains('hidden')) return;
    const t = e.target;
    if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA')) return;
    const rows = [...dbv.querySelectorAll('#dbv-tbody tr')];
    if (!rows.length) return;
    if (e.key === 'j' || e.key === 'ArrowDown') { e.preventDefault(); _dbvKbRow = Math.min(rows.length - 1, _dbvKbRow + 1); }
    else if (e.key === 'k' || e.key === 'ArrowUp') { e.preventDefault(); _dbvKbRow = Math.max(0, _dbvKbRow - 1); }
    else return;
    rows.forEach((r, i) => r.classList.toggle('kb-row', i === _dbvKbRow));
    rows[_dbvKbRow]?.scrollIntoView({ block: 'nearest' });
});

// ================================================================
// ANALYTICS MODAL — heatmap, correlation, ports, subnets, prediction
// ================================================================
const _anm = document.createElement('div');
_anm.id = 'analytics-modal';
_anm.className = 'modal hidden';
_anm.innerHTML = `
    <div class="modal-box" style="width:760px;max-width:96vw;max-height:88vh;display:flex;flex-direction:column;overflow-y:auto;">
        <div class="ph"><span data-i18n="ux_an_title"></span>
            <button class="btn ghost" ${_da('click', 'hide', 'analytics-modal')}>✕</button></div>
        <div id="an-body" style="padding:8px 0;font-size:12px;"></div>
    </div>`;
document.body.appendChild(_anm);
applyI18n(_anm);
_anm.addEventListener('click', e => { if (e.target === _anm) _anm.classList.add('hidden'); });

async function analyticsOpen() {
    _anm.classList.remove('hidden');
    $('an-body').innerHTML = '<div class="skel"></div>'.repeat(6);
    const esc = s => String(s ?? '').replace(/[<>&"]/g, c => ({ '<': '&lt;', '>': '&gt;', '&': '&amp;', '"': '&quot;' }[c]));
    let hm, ports, corr, subs, otd, pred;
    try {
        [hm, ports, corr, subs, otd, pred] = await Promise.all([
            fetch('/api/analytics/heatmap?days=30').then(r => r.json()),
            fetch('/api/analytics/ports').then(r => r.json()),
            fetch('/api/analytics/correlation').then(r => r.json()),
            fetch('/api/analytics/subnets').then(r => r.json()),
            fetch('/api/analytics/onthisday').then(r => r.json()),
            fetch('/api/analytics/prediction').then(r => r.json()),
        ]);
    } catch { $('an-body').innerHTML = `<div class="empty">${tr('ux_load_failed')}</div>`; return; }

    // Heatmapa hodina × den
    const DOW = tr('ux_an_dow').split(',');
    const maxCell = Math.max(1, ...hm.grid.flat());
    let heat = '<table class="an-heat"><tr><th></th>' +
        Array.from({ length: 24 }, (_, h) => `<th>${h}</th>`).join('') + '</tr>';
    hm.grid.forEach((row, d) => {
        heat += `<tr><th>${DOW[d]}</th>` + row.map(v => {
            const a = (v / maxCell).toFixed(2);
            return `<td style="background:rgba(var(--accent-rgb),${a})" title="${v}"></td>`;
        }).join('') + '</tr>';
    });
    heat += '</table>';

    const portRows = (ports.rows || []).map(p => {
        const col = PROTO_COLOR[p.protocol] || 'var(--accent)';
        return `<span class="port" style="border-color:${col}44;color:${col}">:${p.dst_port} ×${p.n}</span>`;
    }).join(' ');

    const corrRows = (corr.rows || []).slice(0, 10).map(r =>
        `<tr><td style="font-family:monospace;color:var(--accent)">${esc(r.src_ip)}</td>
         <td style="color:var(--muted)">${esc(r.country)}</td>
         <td style="text-align:right;color:var(--red)">${tr('ux_an_vectors', { n: r.vectors })}</td>
         <td style="text-align:right;color:var(--yellow)">${tr('ux_an_ports', { n: r.ports })}</td>
         <td style="text-align:right">${r.n}×</td></tr>`).join('');

    const subRows = (subs.rows || []).slice(0, 10).map(r =>
        `<tr><td style="font-family:monospace;color:var(--accent)">${esc(r.subnet)}</td>
         <td style="color:var(--muted);overflow:hidden;text-overflow:ellipsis;max-width:180px">${esc(r.isp)}</td>
         <td style="text-align:right;color:var(--red)">${r.unique_ips} IP</td>
         <td style="text-align:right">${r.n}×</td></tr>`).join('');

    const predBars = [...pred.history.slice(-14), ...pred.forecast].map((v, i) => {
        const isF = i >= Math.min(14, pred.history.length);
        const mx = Math.max(1, ...pred.history, ...pred.forecast);
        return `<div style="flex:1;display:flex;flex-direction:column;justify-content:flex-end;height:60px;">
            <div style="background:${isF ? 'var(--yellow)' : 'var(--accent)'};opacity:${isF ? 0.6 : 0.85};height:${(v / mx * 100).toFixed(0)}%;" title="${v}${isF ? tr('ux_an_forecast') : ''}"></div></div>`;
    }).join('');

    $('an-body').innerHTML = `
        <div class="cp-group" style="padding-left:0;">${tr('ux_an_h_when')}</div>
        <div style="overflow-x:auto;">${heat}</div>

        <div class="cp-group" style="padding-left:0;margin-top:12px;">${tr('ux_an_h_ports')}</div>
        <div style="display:flex;gap:4px;flex-wrap:wrap;">${portRows || '—'}</div>

        <div class="cp-group" style="padding-left:0;margin-top:12px;">${tr('ux_an_h_pred', { t: (pred.trend > 0 ? '+' : '') + (pred.trend ?? 0) })}</div>
        <div style="display:flex;gap:2px;align-items:flex-end;">${predBars}</div>

        <div class="cp-group" style="padding-left:0;margin-top:12px;">${tr('ux_an_h_otd')}</div>
        <div style="display:flex;gap:16px;">
            <span>${tr('ux_an_today')} <b style="color:var(--accent)">${otd.today}</b></span>
            <span style="color:var(--muted)">${tr('ux_an_week')} <b>${otd.last_week}</b></span>
            <span style="color:var(--muted)">${tr('ux_an_month')} <b>${otd.last_month}</b></span>
        </div>

        <div class="cp-group" style="padding-left:0;margin-top:12px;">${tr('ux_an_h_coord')}</div>
        <table style="width:100%;border-collapse:collapse;line-height:1.8;">${corrRows || '<tr><td>—</td></tr>'}</table>

        <div class="cp-group" style="padding-left:0;margin-top:12px;">${tr('ux_an_h_botnet')}</div>
        <table style="width:100%;border-collapse:collapse;line-height:1.8;">${subRows || '<tr><td>—</td></tr>'}</table>`;
}

// External IP lookup (AbuseIPDB/VirusTotal/Shodan/GreyNoise) — on demand
async function ipEnrich(ip) {
    const box = $('ipm-enrich');
    if (!box) return;
    box.innerHTML = '<div class="skel"></div>';
    let d;
    try { d = await fetch(`/api/ip/${encodeURIComponent(ip)}/enrich`).then(r => r.json()); }
    catch { box.textContent = tr('ux_load_failed'); return; }
    const rows = [];
    const A = d.abuseipdb || {}, V = d.virustotal || {}, S = d.shodan || {}, G = d.greynoise || {};
    if (A.configured) rows.push(tr('ux_an_abuse', { score: `<b style="color:var(--red)">${A.score ?? '?'}</b>`, n: A.reports ?? 0 }));
    if (V.configured) rows.push(tr('ux_an_vt', { m: `<b style="color:var(--red)">${V.malicious ?? 0}</b>`, h: V.harmless ?? 0 }));
    if (S.configured) rows.push(tr('ux_an_shodan', { ports: _escHtml((S.ports || []).join(', ') || '—'), org: _escHtml(S.org || '?') }));
    if (G.configured) rows.push(`GreyNoise: <b>${_escHtml(G.classification || '?')}</b>${G.name ? ' · ' + _escHtml(G.name) : ''}`);
    for (const [name, x] of [['AbuseIPDB', A], ['VirusTotal', V], ['Shodan', S], ['GreyNoise', G]])
        if (x.quota) rows.push(`<span style="color:var(--yellow)">${_escHtml(tr('ux_an_quota', {name}))}</span>`);
    const none = ![A, V, S, G].some(x => x.configured);
    box.innerHTML = none
        ? tr('ux_an_none')
        : rows.map(r => `<div style="padding:2px 0;">${r}</div>`).join('');
}

// ================================================================
// RESPONSE PLAYBOOKS — editor pravidel (JSON) + anomaly skóre
// ================================================================
const _pbm = document.createElement('div');
_pbm.id = 'playbooks-modal';
_pbm.className = 'modal hidden';
_pbm.innerHTML = `
    <div class="modal-box" style="width:640px;max-width:96vw;max-height:85vh;display:flex;flex-direction:column;">
        <div class="ph"><span data-i18n="ux_pb_title"></span>
            <button class="btn ghost" ${_da('click', 'hide', 'playbooks-modal')}>✕</button></div>
        <div style="font-size:12px;color:var(--muted);padding:6px 0;" data-i18n="ux_pb_desc"></div>
        <div style="overflow-y:auto;min-height:0;">
        <div id="pb-list"></div>
        <fieldset id="pb-form" style="border:1px solid var(--border);padding:8px;margin:8px 0;font-size:12px;display:flex;flex-direction:column;gap:6px;">
            <legend data-i18n="ux_pb_new"></legend>
            <input id="pbf-name" type="text" maxlength="80" data-i18n-placeholder="ux_pb_name" data-i18n-aria-label="ux_pb_name" class="btn" style="text-align:left;">
            <div><span data-i18n="ux_pb_when"></span>
                <label><input type="checkbox" id="pbf-known_bad"> <span data-i18n="ux_pb_known_bad"></span></label>
                <label><input type="checkbox" id="pbf-watchlist"> <span data-i18n="ux_pb_watched"></span></label></div>
            <div><span data-i18n="ux_pb_protocols"></span> ${['ssh', 'http', 'ftp', 'telnet', 'smtp', 'rdp', 'smb', 'vnc', 'mysql', 'redis', 'minecraft']
                .map(p => `<label><input type="checkbox" class="pbf-proto" value="${p}"> ${p}</label>`).join(' ')}</div>
            <label><span data-i18n="ux_pb_countries"></span> <select id="pbf-country" multiple size="4" class="btn"></select></label>
            <label><span data-i18n="ux_pb_min_hits"></span> <input id="pbf-min_hits" type="number" min="1" class="btn" style="width:90px;"></label>
            <div><span data-i18n="ux_pb_then"></span>
                <label><input type="checkbox" class="pbf-act" value="block"> <span data-i18n="ux_pb_act_block"></span></label>
                <label><input type="checkbox" class="pbf-act" value="notify"> <span data-i18n="ux_pb_act_notify"></span></label>
                <label><input type="checkbox" class="pbf-act" value="tag"> <span data-i18n="ux_pb_act_tag"></span></label></div>
            <div><button class="btn" ${_da('click', 'pbAddRule')} data-i18n="ux_pb_add"></button></div>
        </fieldset>
        <details><summary data-i18n="ux_pb_advanced" style="cursor:pointer;font-size:12px;"></summary>
        <textarea id="pb-json" spellcheck="false" style="width:100%;min-height:260px;background:var(--input-bg);border:1px solid var(--border-2);color:var(--fg);font-family:monospace;font-size:12px;padding:8px;outline:none;resize:vertical;"></textarea>
        </details>
        </div>
        <div id="pb-err" style="font-size:12px;color:var(--red);min-height:14px;padding:4px 0;"></div>
        <div class="modal-actions">
            <button class="btn" ${_da('click', 'pbAddExample')} data-i18n="ux_pb_example"></button>
            <button class="btn" ${_da('click', 'pbTest')} data-i18n="ux_pb_test"></button>
            <button class="btn primary" ${_da('click', 'pbSave')} data-i18n="ux_pb_save"></button>
        </div>
    </div>`;
document.body.appendChild(_pbm);
applyI18n(_pbm);
_pbm.addEventListener('click', e => { if (e.target === _pbm) _pbm.classList.add('hidden'); });

async function playbooksOpen() {
    _pbm.classList.remove('hidden');
    $('pb-err').textContent = '';
    const r = await fetch('/api/playbooks').then(x => x.json()).catch(() => null);
    if (r && r.error) { $('pb-err').textContent = tr('ux_login_required'); $('pb-json').value = '[]'; return; }
    _pbSet(Array.isArray(r) ? r : []);
    // countries are matched by their name: the ones seen so far are offered
    const seen = await fetch('/api/stats/countries').then(x => x.ok ? x.json() : []).catch(() => []);
    $('pbf-country').innerHTML = seen.map(c => `<option>${_escHtml(c.country)}</option>`).join('');
}
// The rules in words, each can be switched off or removed; the JSON stays the source of what is saved
function _pbRules() {
    try { const a = JSON.parse($('pb-json').value || '[]'); return Array.isArray(a) ? a : null; } catch { return null; }
}
function _pbList() {
    const rules = _pbRules();
    if (!rules) return;
    $('pb-list').innerHTML = rules.map((r, i) => `<div style="display:flex;gap:8px;align-items:center;font-size:12px;padding:2px 0;">
        <input type="checkbox" data-pb="${i}" aria-label="${tr('ux_pb_enabled')}"${r.enabled === false ? '' : ' checked'}>
        <b>${_escHtml(r.name || '#' + (i + 1))}</b>
        <span style="flex:1;color:var(--muted);">${_escHtml(JSON.stringify(r.match || {}))} → ${_escHtml([].concat(r.actions || []).join(', '))}</span>
        <button class="btn" data-pbdel="${i}" aria-label="${tr('ux_pb_remove')}">✕</button></div>`).join('');
}
function _pbSet(rules) {
    $('pb-json').value = JSON.stringify(rules, null, 1);
    _pbList();
}
function pbAddRule() {
    const rules = _pbRules();
    const actions = [..._pbm.querySelectorAll('.pbf-act:checked')].map(e => e.value);
    if (!rules || !actions.length) { $('pb-err').textContent = tr(rules ? 'ux_pb_need_action' : 'ux_pb_need_json'); return; }
    const match = {};
    for (const k of ['known_bad', 'watchlist']) if ($('pbf-' + k).checked) match[k] = true;
    const protocols = [..._pbm.querySelectorAll('.pbf-proto:checked')].map(e => e.value);
    if (protocols.length) match.protocol = protocols;
    const countries = [...$('pbf-country').selectedOptions].map(o => o.value);
    if (countries.length) match.country = countries;
    if (+$('pbf-min_hits').value >= 1) match.min_hits = Math.floor(+$('pbf-min_hits').value);
    // without a condition the rule fits every attack
    if (!Object.keys(match).length && actions.includes('block')) { $('pb-err').textContent = tr('ux_pb_need_condition'); return; }
    $('pb-err').textContent = '';
    _pbSet([...rules, { name: $('pbf-name').value.trim() || 'rule-' + (rules.length + 1), enabled: true, match, actions }]);
}
_pbm.addEventListener('input', e => { if (e.target.id === 'pb-json') _pbList(); });
_pbm.addEventListener('change', e => {
    if (e.target.dataset.pb === undefined) return;
    const rules = _pbRules();
    rules[+e.target.dataset.pb].enabled = e.target.checked;
    _pbSet(rules);
});
_pbm.addEventListener('click', e => {
    const b = e.target.closest('[data-pbdel]');
    if (!b) return;
    const rules = _pbRules();
    rules.splice(+b.dataset.pbdel, 1);
    _pbSet(rules);
});

function pbAddExample() {
    let arr = [];
    try { arr = JSON.parse($('pb-json').value || '[]'); } catch {}
    arr.push({ name: 'block-known-bad', enabled: true,
               match: { known_bad: true }, actions: ['block', 'notify'] });
    _pbSet(arr);
}
async function pbTest() {
    let data;
    try { data = JSON.parse($('pb-json').value); }
    catch (e) { $('pb-err').textContent = tr('ux_pb_invalid', { msg: e.message }); return; }
    const r = await fetch('/api/playbooks/test', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data),
    }).then(x => x.json()).catch(() => ({ ok: false }));
    if (!r.ok) { $('pb-err').textContent = r.code ? tr(`ux_pb_err_${r.code}`, { rule: r.rule, field: r.field }) : r.error || tr('ux_pb_save_failed'); return; }
    $('pb-err').textContent = '';
    showToast({ title: tr('ux_pb_test_title', { n: r.events }),
        body: r.rules.map(x => tr('ux_pb_test_rule', { name: x.name, n: x.events, ips: x.addresses })).join(' · ') || '—',
        color: 'var(--accent)', ttl: 12000 });
}

async function pbSave() {
    let data;
    try { data = JSON.parse($('pb-json').value); }
    catch (e) { $('pb-err').textContent = tr('ux_pb_invalid', { msg: e.message }); return; }
    const r = await fetch('/api/playbooks', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
    }).then(x => x.json()).catch(() => ({ ok: false }));
    if (r.ok) { showToast({ title: tr('ux_pb_saved'), body: tr('ux_pb_rules', { n: r.count }), color: 'var(--green)' }); _pbm.classList.add('hidden'); }
    else { $('pb-err').textContent = r.code ? tr(`ux_pb_err_${r.code}`, { rule: r.rule, field: r.field }) : r.error || tr('ux_pb_save_failed'); }
}

// ================================================================
// ATTACK NETWORK GRAPH — D3 force graph of attacker relations (IP→ISP→country)
// ================================================================
const _ngm = document.createElement('div');
_ngm.id = 'netgraph-modal';
_ngm.className = 'modal hidden';
_ngm.innerHTML = `
    <div class="modal-box" style="width:min(94vw,900px);height:82vh;display:flex;flex-direction:column;">
        <div class="ph"><span data-i18n="ux_ng_title"></span>
            <div style="display:flex;gap:6px;align-items:center;">
                <span style="font-size:12px;color:var(--muted);" data-i18n="ux_ng_legend"></span>
                <button class="btn ghost" ${_da('click', 'hide', 'netgraph-modal')}>✕</button>
            </div></div>
        <svg id="ng-svg" style="flex:1;width:100%;border:1px solid var(--border);"></svg>
    </div>`;
document.body.appendChild(_ngm);
applyI18n(_ngm);
_ngm.addEventListener('click', e => { if (e.target === _ngm) _ngm.classList.add('hidden'); });

async function netGraphOpen() {
    _ngm.classList.remove('hidden');
    let d;
    try { d = await fetch('/api/analytics/graph?days=7').then(r => r.json()); }
    catch { return; }
    const svg = d3.select('#ng-svg');
    svg.selectAll('*').remove();
    const box = document.getElementById('ng-svg').getBoundingClientRect();
    const W = box.width, H = box.height;
    const COL = { ip: '#ffbe00', isp: '#38bdf8', country: '#2effa1' };

    const links = d.links.map(l => ({ ...l }));
    const nodes = d.nodes.map(n => ({ ...n }));
    const sim = d3.forceSimulation(nodes)
        .force('link', d3.forceLink(links).id(x => x.id).distance(50))
        .force('charge', d3.forceManyBody().strength(-90))
        .force('center', d3.forceCenter(W / 2, H / 2))
        .force('collide', d3.forceCollide(12));

    const link = svg.append('g').attr('stroke', 'rgba(120,160,168,0.35)')
        .selectAll('line').data(links).join('line').attr('stroke-width', 1);
    const node = svg.append('g').selectAll('circle').data(nodes).join('circle')
        .attr('r', n => n.group === 'country' ? 9 : n.group === 'isp' ? 6 : 3 + Math.min(6, Math.log2((n.val || 1) + 1)))
        .attr('fill', n => COL[n.group] || '#888')
        .call(d3.drag()
            .on('start', (e, n) => { if (!e.active) sim.alphaTarget(0.3).restart(); n.fx = n.x; n.fy = n.y; })
            .on('drag', (e, n) => { n.fx = e.x; n.fy = e.y; })
            .on('end', (e, n) => { if (!e.active) sim.alphaTarget(0); n.fx = null; n.fy = null; }));
    node.append('title').text(n => `${n.label} (${n.val})`);
    const label = svg.append('g').selectAll('text').data(nodes.filter(n => n.group !== 'ip')).join('text')
        .text(n => n.label).attr('font-size', 9).attr('fill', 'var(--fg)').attr('dx', 8).attr('dy', 3);

    sim.on('tick', () => {
        link.attr('x1', l => l.source.x).attr('y1', l => l.source.y)
            .attr('x2', l => l.target.x).attr('y2', l => l.target.y);
        node.attr('cx', n => n.x).attr('cy', n => n.y);
        label.attr('x', n => n.x).attr('y', n => n.y);
    });
}

// ================================================================
// LANGUAGE SWITCH — re-render texts built in JS
// ================================================================
document.addEventListener('alert:lang', () => {
    if (!_cp.classList.contains('hidden')) cpRender();
    if (!_ipm.classList.contains('hidden') && _ipmCurrent) ipIntelOpen(_ipmCurrent);
    if (!_trm.classList.contains('hidden')) trendsOpen(_trDays);
    if (!_rpm.classList.contains('hidden')) reportsOpen();
    if (!_f2b.classList.contains('hidden')) f2bOpen();
    if (!_anm.classList.contains('hidden')) analyticsOpen();
    summaryUpdate();
    window._uxSyncPanelMenu?.();
});

// ================================================================
// EVENT CENTER — bell in the header: history of toasts, unread dot, mute by type
// ================================================================
(function eventCenter() {
    const btn = $('ev-btn'), panel = $('ev-panel'), dot = $('ev-dot');
    if (!btn || !panel) return;
    document.body.appendChild(panel);   // the header is its own stacking layer; outside it the panel sits above the map controls
    const TYPES = [['alert', 'var(--red)', 'ev_t_alert'], ['warn', 'var(--yellow)', 'ev_t_warn'], ['info', 'var(--accent)', 'ev_t_info']];
    const open = () => !panel.classList.contains('hidden');
    const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
    function paintDot() {
        const loud = EventLog.list.slice(0, EventLog.unread).some(e => e.type === 'alert');
        dot.classList.toggle('hidden', !EventLog.unread);
        dot.classList.toggle('alert', loud);
    }
    function render() {
        const muted = UIState.get('ev-mute', []) || [];
        const rows = EventLog.list.map(e => {
            const col = TYPES.find(t => t[0] === e.type)[1];
            return `<div class="ev-item" style="border-left-color:${col}"><div class="ev-t"><b>${esc(e.title)}</b>${e.n > 1 ? ` <span class="ev-n">×${e.n}</span>` : ''}<span class="ev-when">${timeAgo(new Date(e.ts).toISOString())}</span></div>${e.body ? `<div class="ev-b">${esc(e.body)}</div>` : ''}</div>`;
        }).join('') || `<div class="ev-empty">${tr('ev_empty')}</div>`;
        panel.innerHTML = `<div class="ev-head"><b>${tr('ev_title')}</b><button type="button" class="ev-clear" ${EventLog.list.length ? '' : 'disabled'}>${tr('ev_clear')}</button></div>
            <div class="ev-mute"><span>${tr('ev_popups')}</span>${TYPES.map(([t, c, k]) => `<label><input type="checkbox" data-t="${t}" ${muted.includes(t) ? '' : 'checked'}><span style="color:${c}">${tr(k)}</span></label>`).join('')}</div>
            <div class="ev-list">${rows}</div>`;
    }
    function show() {
        render();
        const r = btn.getBoundingClientRect();
        panel.classList.remove('hidden');
        panel.style.top = (r.bottom + 6) + 'px';
        panel.style.left = Math.max(6, Math.min(r.right - panel.offsetWidth, window.innerWidth - panel.offsetWidth - 6)) + 'px';
        btn.setAttribute('aria-expanded', 'true');
        EventLog.unread = 0; paintDot();
    }
    const hide = () => { panel.classList.add('hidden'); btn.setAttribute('aria-expanded', 'false'); };
    btn.addEventListener('click', e => { e.stopPropagation(); open() ? hide() : show(); });
    panel.addEventListener('click', e => {
        e.stopPropagation();
        if (e.target.closest('.ev-clear')) { EventLog.clear(); render(); }
    });
    panel.addEventListener('change', e => {
        const c = e.target.closest('input[data-t]'); if (!c) return;
        let m = (UIState.get('ev-mute', []) || []).filter(t => t !== c.dataset.t);
        if (!c.checked) m.push(c.dataset.t);
        UIState.set('ev-mute', m);
    });
    document.addEventListener('click', e => { if (open() && !panel.contains(e.target)) hide(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && open()) { hide(); btn.focus(); } });
    document.addEventListener('alert:events', () => { if (open()) { EventLog.unread = 0; render(); } paintDot(); });
    document.addEventListener('alert:lang', () => { if (open()) render(); });
    paintDot();
})();

// ================================================================
// MOBILE NAVIGATION — bottom bar with icons; the tabs that do not fit go under "More"
// The desktop tab bar stays in the page (hidden on a phone) and does the actual switching.
// ================================================================
(function mobileNav() {
    const svg = d => `<svg viewBox="0 0 24 24" aria-hidden="true">${d}</svg>`;
    const ICONS = {
        threat:   svg('<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>'),
        security: svg('<path d="M12 3l8 3v6c0 4.5-3.2 8-8 9-4.8-1-8-4.5-8-9V6z"/><path d="M9 12l2 2 4-4"/>'),
        proxy:    svg('<path d="M4 8h13l-3-3M20 16H7l3 3"/>'),
        network:  svg('<rect x="9" y="3" width="6" height="5"/><rect x="3" y="16" width="6" height="5"/><rect x="15" y="16" width="6" height="5"/><path d="M12 8v4M6 16v-4h12v4"/>'),
        services: svg('<path d="M3 12h4l3-8 4 16 3-8h4"/>'),
        pihole:   svg('<circle cx="12" cy="12" r="9"/><path d="M12 7v10M8 10l4-3 4 3"/>'),
    };
    const MORE_ICON = svg('<circle cx="5" cy="12" r="1.4"/><circle cx="12" cy="12" r="1.4"/><circle cx="19" cy="12" r="1.4"/>');
    const PRIMARY = ['threat', 'services', 'network'];   // always on the bar, the rest go under More
    const bar = document.createElement('nav');
    bar.id = 'mnav';
    const sheet = document.createElement('div');
    sheet.id = 'mnav-more'; sheet.className = 'hidden'; sheet.setAttribute('role', 'menu');
    document.body.append(bar, sheet);

    const tabs = () => [...document.querySelectorAll('.tab-bar .tab-btn[data-tab]')].filter(b => getComputedStyle(b).display !== 'none');
    const item = (b, extra = '') => `<button type="button" role="menuitem" data-go="${b.dataset.tab}" class="${b.classList.contains('active') ? 'on' : ''}${extra}">${ICONS[b.dataset.tab] || ''}<span>${b.dataset.short || b.textContent}</span></button>`;

    function build() {
        const all = tabs();
        const main = all.length <= 5 ? all : [...PRIMARY.map(t => all.find(b => b.dataset.tab === t)).filter(Boolean)];
        const rest = all.filter(b => !main.includes(b));
        const restActive = rest.some(b => b.classList.contains('active'));
        bar.setAttribute('aria-label', tr('mnav_label'));
        bar.innerHTML = main.map(b => item(b)).join('')
            + (rest.length ? `<button type="button" data-more="1" aria-haspopup="menu" aria-expanded="false" class="${restActive ? 'on' : ''}">${MORE_ICON}<span>${tr('mnav_more')}</span></button>` : '');
        sheet.innerHTML = rest.map(b => item(b)).join('');
    }
    const closeSheet = () => { sheet.classList.add('hidden'); bar.querySelector('[data-more]')?.setAttribute('aria-expanded', 'false'); };
    bar.addEventListener('click', e => {
        const b = e.target.closest('button'); if (!b) return;
        if (b.dataset.more) {
            const open = sheet.classList.toggle('hidden') === false;
            b.setAttribute('aria-expanded', String(open));
            return;
        }
        closeSheet();
        document.querySelector(`.tab-bar .tab-btn[data-tab="${b.dataset.go}"]`)?.click();
    });
    sheet.addEventListener('click', e => {
        const b = e.target.closest('button[data-go]'); if (!b) return;
        closeSheet();
        document.querySelector(`.tab-bar .tab-btn[data-tab="${b.dataset.go}"]`)?.click();
    });
    document.addEventListener('click', e => { if (!sheet.classList.contains('hidden') && !sheet.contains(e.target) && !bar.contains(e.target)) closeSheet(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') closeSheet(); });

    // Keep it in step with the real tab bar (active tab, tabs hidden for logged-out users, language)
    let t = null;
    const later = () => { clearTimeout(t); t = setTimeout(build, 30); };
    new MutationObserver(later).observe(document.querySelector('.tab-bar'), { attributes: true, subtree: true, attributeFilter: ['class', 'style', 'data-short'] });
    new MutationObserver(later).observe(document.body, { attributes: true, attributeFilter: ['class'] });
    document.addEventListener('alert:lang', later);
    build();
})();
