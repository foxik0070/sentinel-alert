// 03-core.js — loadStatic, WebSocket, report, settings modal, auth, theme
async function loadStatic() {
    let cfg = {};
    try {
        // A logged-out user gets only the home location (without it the globe was black:
        // pointOfView with undefined sent the camera to NaN).
        cfg = await fetch(_isAuthenticated ? '/api/config' : '/api/public/config').then(r => r.json());
        _lastCfg = cfg;
        $('globe-credit').hidden = !cfg.geo_dbip;
        if (Array.isArray(cfg.cluster_order))
            CLUSTER_ORDER = cfg.cluster_order.slice(0, CLUSTER_COLORS.length);
        HOME = { lat: cfg.home_lat, lon: cfg.home_lon,
                 ip: cfg.home_ip, country: cfg.home_country, isp: cfg.home_isp };
        hudHome.textContent = cfg.home_ip
            ? `${cfg.home_ip} · ${cfg.home_country || '?'}`
            : (cfg.home_country || '—');
        if (!cfg.sentinel_configured) {
            hudSentinel.textContent = 'OFF';
            hudSentinel.classList.remove('live', 'warn');
        } else if (cfg.sentinel_enabled) {
            hudSentinel.textContent = 'LINKED';
            hudSentinel.classList.remove('warn');
            hudSentinel.classList.add('live');
        } else {
            hudSentinel.textContent = 'DISCONNECTED';
            hudSentinel.classList.remove('live');
            hudSentinel.classList.add('warn');
        }
        installHomeMarker();
        if (!_globeInitialized) {
            globe.pointOfView({ lat: HOME.lat, lng: HOME.lon, altitude: 2.2 }, 0);
            _globeInitialized = true;
        }

        // Tab visibility based on config flags
        applyTabVisibility(cfg);

        // Load blocklist / work IPS onto globe
        if (cfg.blocklist_enabled) loadBlocklist();
        // Load active users from DB
        if (_isAuthenticated) fetchActiveUsers();
    } catch {}
    // The rest is for logged-in users only (logged-out users see the globe from the websocket).
    if (!_isAuthenticated) { loadCountryPolygons(); return; }
    refreshWatchlist();
    const fetches = [
        fetch('/api/bans').then(r => r.json()),
        fetch('/api/stats/countries').then(r => r.json()),
    ];
    // Only fetch devices and network settings in home mode
    if (!_workMode) {
        fetches.push(fetch('/api/devices').then(r => r.json()));
        fetches.push(fetch('/api/network/settings').then(r => r.json()).catch(() => ({})));
    }
    const results = await Promise.all(fetches);
    const [bans, ctys] = results;
    if (!_workMode) {
        const [, , devs, netCfgInit] = results;
        _netSettings = netCfgInit || {};
        renderDevices(devs || []);
    }
    pushNewBans(bans);
    // In work mode the attacks table is empty; derive countries from ban_history instead.
    const effectiveCts = (_workMode && !ctys.length) ? _computeCountriesFromHistory() : ctys;
    renderCountries(effectiveCts);
    loadCountryPolygons();
}

function applyTabVisibility(cfg) {
    _workMode = cfg.work_mode === true;

    const btnProxy    = $('tab-btn-proxy');
    const btnNetwork  = $('tab-btn-network');
    const settingsBtn = $('settings-btn');
    const lanPanel    = $('lan-panel');
    const usersPanel  = $('users-panel');
    const logPanel    = $('log-panel');
    const mainGrid    = document.querySelector('.grid');

    // Panels that use CSS `display:none` as default must be shown with explicit 'flex',
    // not '' (empty string), because '' just removes inline style and CSS default wins.
    const SHOW = 'flex';

    if (_workMode) {
        // Work mode: hide home-only tabs entirely
        if (btnProxy)    btnProxy.style.display    = 'none';
        if (btnNetwork)  btnNetwork.style.display  = 'none';
        if (settingsBtn) settingsBtn.style.display  = "none";
        const btnPihole = $("tab-btn-pihole");
        if (btnPihole)   btnPihole.style.display   = "none";
        const btnMikrotik = $("tab-btn-mikrotik");
        if (btnMikrotik) btnMikrotik.style.display = "none";
        const btnBlockAll = document.querySelector('button[onclick="bulkBlockVisible()"]');
        if (btnBlockAll) btnBlockAll.style.display = "none";
        // In work mode attacks table is empty — hide the tab, ban_history is the default
        const dbvTabAttacks = $('dbv-tab-attacks');
        if (dbvTabAttacks) dbvTabAttacks.style.display = 'none';
        // lan-panel is inside tab-network which is hidden in work mode — no explicit action needed
        // Auth-gated panels
        if (usersPanel)  usersPanel.style.display  = _isAuthenticated ? SHOW : 'none';
        if (logPanel)    logPanel.style.display    = _isAuthenticated ? SHOW : 'none';
        // Grid: swap countries to left, users to right.
        // Remove no-auth FIRST — it may have been applied by applyAuthState() before
        // _workMode was known (checkAuth runs before loadStatic sets _workMode).
        // Leaving no-auth+work-layout together creates a 2-column grid with 3-column
        // area names, which collapses the globe to 280px and auto-places countries.
        if (mainGrid) {
            mainGrid.classList.remove('no-auth');
            mainGrid.classList.add('work-layout');
        }
        document.body.classList.add('work-mode');
        // Sync globe canvas to new container size after layout change.
        requestAnimationFrame(() => globe.width(globeEl.clientWidth).height(globeEl.clientHeight));
    } else {
        // Home mode: auth + config flags
        if (btnProxy)    btnProxy.style.display    = (_isAuthenticated && cfg.sniproxy_enabled)      ? '' : 'none';
        if (btnNetwork)  btnNetwork.style.display  = (_isAuthenticated && (cfg.scanner_enabled || cfg.mikrotik_enabled)) ? '' : 'none';
        const btnPihole = $('tab-btn-pihole');
        if (btnPihole) btnPihole.style.display = (_isAuthenticated && cfg.pihole_enabled) ? '' : 'none';
        if (settingsBtn) settingsBtn.style.display  = _isAuthenticated ? '' : 'none';
        // lan-panel is now inside tab-network — show/hide based on scanner_enabled
        if (lanPanel) lanPanel.style.display = cfg.scanner_enabled ? '' : 'none';
        const mtSection = $('mikrotik-section');
        if (mtSection) mtSection.classList.toggle('hidden', !(_isAuthenticated && cfg.mikrotik_enabled));
        // Aegis is optional: legend row and count tile only when it is configured.
        document.querySelectorAll('.aegis-only').forEach(el => el.classList.toggle('hidden', !cfg.aegis_enabled));
        if (usersPanel)  usersPanel.style.display  = _isAuthenticated ? SHOW : 'none';
        if (logPanel)    logPanel.style.display    = _isAuthenticated ? SHOW : 'none';
        if (mainGrid) {
            mainGrid.classList.remove('work-layout');
        }
        document.body.classList.remove('work-mode');
    }
}

async function loadBlocklist() {
    try {
        const data = await fetch('/api/blocklist').then(r => r.json());
        const ts48h = new Date(Date.now() - 48 * 3600 * 1000).toISOString();
        (data.entries || []).forEach(e => pushAttack({
            ...e, src_ip: e.ip || e.src_ip,
            protocol: e.protocol || 'fail2ban',
            dst_port: e.dst_port || (e.protocol === 'https' ? 443 : 22),
            ts: ts48h,
        }, false));
    } catch {}
}

// Age of the data of the open tab, so that old data does not look live
const _freshAt = {};
const _FRESH_BY_URL = [['/api/sniproxy', 'proxy'], ['/api/services', 'services'], ['/api/pihole', 'pihole'],
    ['/api/devices', 'network'], ['/api/network', 'network'], ['/api/topo-data', 'network']];
const _plainFetch = window.fetch.bind(window);
window.fetch = async (url, opts) => {
    const r = await _plainFetch(url, opts);
    const hit = r.ok && (!opts || !opts.method) && _FRESH_BY_URL.find(([p]) => String(url).startsWith(p));
    if (hit) _freshAt[hit[1]] = Date.now();
    return r;
};
function _showDataAge() {
    const box = $('data-age');
    if (!box) return;
    const at = _freshAt[document.querySelector('.tab-btn.active')?.dataset.tab];
    const s = at ? Math.max(0, Math.round((Date.now() - at) / 1000)) : null;
    const age = s === null ? '' : s < 120 ? `${s} s` : `${Math.round(s / 60)} min`;
    const lost = document.body.classList.contains('sys-offline');
    box.classList.toggle('lost', lost);
    box.textContent = lost ? tr(age ? 'core_data_lost_age' : 'core_data_lost', { age }) : age ? tr('core_data_age', { age }) : '';
}
setInterval(_showDataAge, 5000);
document.addEventListener('click', e => { if (e.target.closest?.('.tab-btn')) setTimeout(_showDataAge, 300); });

let _wsRetries = 0;
let _wsReconnectTimer = null;

function connectWS() {
    clearTimeout(_wsReconnectTimer);
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${location.host}/ws/live`);
    ws.onopen = () => {
        if (wsStatusEl.textContent === 'OFFLINE')
            showToast({ title: tr('core_toast_link_restored'), color: 'var(--green)', ttl: 4000 });
        _wsRetries = 0;
        document.body.classList.remove('sys-offline');
        wsStatusEl.textContent = 'ONLINE'; wsStatusEl.classList.add('live');
        _showDataAge();
    };
    ws.onclose = () => {
        if (wsStatusEl.textContent === 'ONLINE') {
            showToast({ title: tr('core_toast_link_lost'), body: tr('core_reconnecting'), color: 'var(--red)', ttl: 4000, dedupKey: 'ws-lost' });
            playBeep('alarm');
        }
        document.body.classList.add('sys-offline');
        wsStatusEl.textContent = 'OFFLINE'; wsStatusEl.classList.remove('live');
        _showDataAge();
        // Exponential backoff 1→30 s + jitter; the server sends a fresh snapshot after connecting
        const base = Math.min(30000, 1000 * 2 ** Math.min(_wsRetries, 5));
        const delay = base + Math.random() * 1000;
        _wsRetries++;
        _wsReconnectTimer = setTimeout(connectWS, delay);
    };
    ws.onerror = () => ws.close();
    ws.onmessage = (ev) => {
        const m = JSON.parse(ev.data);
        _freshAt.threat = Date.now();
        if (m.type === 'device') _freshAt.network = Date.now();
        if (m.type === 'snapshot') {
            _globePaused = true; _histPaused = true;
            // Re-sync: clear state so the snapshot after reconnect does not duplicate data
            arcs.length = 0; arcTimestamps.length = 0; points.length = 0; labels.length = 0;
            _attackHistory = []; _ipCounts.clear();
            // Per-type quota: each type gets MAX_ARCS/3 slots so all are visible
            const _q = Math.floor(MAX_ARCS / 3);
            (m.bans          || []).slice(-_q).forEach(b => { pushAttack(b, false); pushAttackHistory(b); });
            (m.attacks       || []).slice(-_q).forEach(a => { pushAttack(a, false); pushAttackHistory(a); });
            (m.proxy_attacks || []).slice(-_q).forEach(a => { pushAttack(a, false); pushAttackHistory(a); });
            _globePaused = false; _histPaused = false;
            _dataReady = true;
            _globeFlush(); renderAttackHistory();
            refreshCountryPolygons();
            attackStatsUpdate();
            if (typeof updateHotZones === 'function') updateHotZones();
            // In work mode the attacks table is empty; recompute countries from ban data.
            // A logged-out user has no /api/stats/countries — countries are counted from the attacks
            // that came over the websocket (otherwise the panel stayed empty).
            if (_workMode || !_isAuthenticated) renderCountries(_computeCountriesFromHistory());
            (m.logs          || []).forEach(l => pushLog(l, false));
        } else if (m.type === 'attack' || m.type === 'ban') {
            pushAttack(m, true);
            if (m.type === 'ban' || m.type === 'attack' || m.source === 'proxy') pushAttackHistory(m);
            refreshCountryPolygons();
            const _blk = (typeof Blocked !== 'undefined') && Blocked.info(m.src_ip);
            pushLog({ level: 'attack',
                      source: m.type === 'ban' ? 'fail2ban' : m.source || 'honeypot',
                      proto: m.protocol || (m.type === 'ban' ? 'fail2ban' : 'ssh'),
                      ts: m.ts, key: `${m.src_ip}|${m.protocol}`,
                      msg: `${(m.protocol||'?').toUpperCase()} :${m.dst_port} ← ${m.src_ip} (${m.country})`
                           + (_blk ? ' 🚫 ' + tr('core_log_blocked') : '') });
            // refresh stats every few attacks
            if (attackCount % 3 === 0) fetch('/api/stats/countries').then(r => r.json()).then(renderCountries);
        } else if (m.type === 'device') {
            fetch('/api/devices').then(r => r.json()).then(renderDevices);
        } else if (m.type === 'log') {
            pushLog(m, true);
            // Alerting engine + watchlist — prominent toast, alarm, browser notification
            if (m.source === 'watchlist') {
                showToast({ title: tr('core_toast_watchlist'), body: trMsg(m), color: 'var(--yellow)', ttl: 10000 });
                playBeep('alarm');
                browserNotify(tr('core_toast_watchlist'), trMsg(m));
            } else if (m.source === 'alerts') {
                showToast({ title: tr('core_toast_alert'), body: trMsg(m), color: 'var(--red)', ttl: 10000, dedupKey: 'al:' + trMsg(m) });
                playBeep('alarm');
                browserNotify(tr('core_toast_alert'), trMsg(m));
            } else if (m.source === 'selftest' && m.level === 'warn') {
                showToast({ title: tr('core_toast_selftest'), body: trMsg(m), color: 'var(--yellow)', ttl: 8000, dedupKey: 'st:' + trMsg(m) });
            } else if (m.source === 'anomaly') {
                showToast({ title: tr('core_toast_spike'), body: trMsg(m), color: 'var(--red)', ttl: 12000, dedupKey: 'anom:' + trMsg(m) });
                playBeep('alarm');
                browserNotify(tr('core_toast_spike'), trMsg(m));
            } else if (m.source && m.source.startsWith('wh:')) {
                showToast({ title: tr('core_toast_webhook') + ' — ' + m.source.slice(3).toUpperCase(), body: trMsg(m), color: 'var(--accent)', ttl: 8000 });
            }
        }
    };
}

$('report-btn').addEventListener('click', generateReport);

async function generateReport() {
    const btn = $('report-btn');
    const lbl = btn?.querySelector('span') || btn;
    if (btn) { lbl.textContent = tr('core_report_generating'); btn.disabled = true; }
    try {
        const d = await fetch('/api/report/data').then(r => r.json());
        const now = new Date();
        const lines = [
            `# SENTINEL-ALERT ${tr('core_rep_title')}`,
            `**${tr('core_rep_generated')}:** ${now.toLocaleString()}`,
            '',
            '---',
            '',
            '## ' + tr('core_rep_summary'),
            `- ${tr('core_rep_attacks')}: ${(d.attacks_24h||[]).length}`,
            `- ${tr('core_rep_bans')}: ${(d.bans_24h||[]).length}`,
            `- ${tr('core_rep_proxy_attacks')}: ${(d.proxy_attacks_24h||[]).length}`,
            '',
            ...(d.countries||[]).length ? ['### ' + tr('core_rep_origins'), '', ...(d.countries||[]).map(c=>`- ${c.country}: ${c.hits} ${tr('core_rep_hits')}`), ''] : [],
            '---',
            '',
            '## ' + tr('core_rep_h_attacks'),
            '',
            '| ' + [tr('core_rep_ts'),'IP',tr('core_rep_proto'),tr('core_rep_port'),tr('core_rep_country'),'ISP'].join(' | ') + ' |',
            '|-----------|----|---------:|-----:|---------|-----|',
            ...(d.attacks_24h||[]).map(a=>`| ${(a.ts||'').substring(0,19)} | \`${a.src_ip}\` | ${a.protocol||'?'} | :${a.dst_port} | ${a.country||'?'} | ${a.isp||'—'} |`),
            '',
            '## ' + tr('core_rep_h_bans'),
            '',
            '| ' + [tr('core_rep_ts'), 'IP', tr('core_rep_country')].join(' | ') + ' |',
            '|-----------|----|---------:|',
            ...(d.bans_24h||[]).map(b=>`| ${(b.ts||'').substring(0,19)} | \`${b.src_ip}\` | ${b.country||'?'} |`),
            '',
            '## ' + tr('core_rep_h_proxy'),
            '',
            '| ' + [tr('core_rep_ts'), 'IP', tr('core_rep_proto'), tr('core_rep_domain'), tr('core_rep_country')].join(' | ') + ' |',
            '|-----------|----|---------:|--------|---------|',
            ...(d.proxy_attacks_24h||[]).map(a=>`| ${(a.ts||'').substring(0,19)} | \`${a.src_ip}\` | ${a.protocol||'?'} | ${a.domain||'—'} | ${a.country||'?'} |`),
            '',
            '## ' + tr('core_rep_h_devices'),
            '',
            '| ' + [tr('core_rep_hostname'), 'IP', tr('core_rep_status'), tr('core_rep_lastseen')].join(' | ') + ' |',
            '|----------|----|--------|-----------|',
            ...(d.devices||[]).map(dv=>`| ${dv.hostname||'?'} | ${dv.ip} | ${dv.is_online?'ONLINE':'OFFLINE'} | ${(dv.last_seen||'—').substring(0,16)} |`),
            '',
            '---',
            '',
            '## ' + tr('core_rep_h_logs'),
            '',
            ...(d.logs||[]).map(l=>`- \`${(l.ts||'').substring(11,19)}\` [${l.level||'info'}] ${l.source||'sys'}: ${trMsg(l)}`),
            '',
            '---',
            '_Sentinel-Alert — ' + tr('core_rep_footer') + '_',
        ];
        const md = lines.join('\n');
        const blob = new Blob([md], { type: 'text/markdown' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url; a.download = `sentinel-${now.toISOString().substring(0,10)}.md`;
        a.click();
        URL.revokeObjectURL(url);
    } catch (e) { await uiAlert(tr('core_report_failed') + e.message); }
    if (btn) { lbl.textContent = tr('core_hm_report'); btn.disabled = false; }
}

// --- Settings modal ---
const _settingsModal = $('settings-modal');

function showResult(ok, msg) {
    const el = $('cfg-result');
    el.textContent = msg;
    el.className = 'cfg-result ' + (ok ? 'ok' : 'err');
}

function _statusDot(ok, labelOn, labelOff) {
    const color = ok ? 'var(--green)' : 'var(--red)';
    const label = ok ? labelOn : labelOff;
    return `<span style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:${color};">
        <span style="width:7px;height:7px;border-radius:50%;background:${color};display:inline-block;"></span>${label}</span>`;
}

// Choices in the appearance block (they used to be inline handlers with a lot of code in the attribute).
function _cfgPickAccent(name, el) {
    applyAccent(name);
    document.querySelectorAll('.accent-swatch').forEach(x => { x.style.outline = ''; });
    el.style.outline = '2px solid #fff';
    el.style.outlineOffset = '2px';
}

function _cfgResetAccent() {
    setAccentColor(null);
    document.querySelectorAll('.accent-swatch').forEach(x => { x.style.outline = ''; });
}

function _cfgPickPreset(id) {
    setPreset(id);
    document.querySelectorAll('.theme-seg button').forEach(b => {
        const on = b.dataset.theme === id;
        b.classList.toggle('on', on);
        b.setAttribute('aria-pressed', on);
    });
}

function _cfgBrowserNotify(el) {
    setBrowserNotify(el.checked).then(ok => { if (!ok) el.checked = false; });
}

function _cfgThemeBlock() {
    const look = _lookState();
    const curAccent = look.accent;
    const swatches = ACCENT_PALETTE.map(c => {
        const sel = c.hex === curAccent ? `outline:2px solid #fff;outline-offset:2px;` : '';
        return `<div ${_da('click', '_cfgPickAccent', c.name, '$el')}
                     class="accent-swatch" title="${c.name}"
                     style="width:24px;height:24px;border-radius:3px;background:${c.hex};cursor:pointer;border:1px solid rgba(255,255,255,0.3);${sel}"></div>`;
    }).join('');
    return `
    <div class="cfg-field-group">
        <div class="cfg-field-group-title">${tr('core_cfg_appearance')}</div>
        <div style="margin-bottom:4px;font-size:12px;letter-spacing:1px;color:var(--muted);">${tr('core_cfg_theme')}</div>
        <div class="theme-seg wrap" role="group" aria-label="${tr('core_cfg_theme')}" style="margin-bottom:10px;">${
            THEME_ORDER.map(id =>
                `<button type="button" data-theme="${id}" class="${id === look.preset ? 'on' : ''}" aria-pressed="${id === look.preset}"
                     ${_da('click', '_cfgPickPreset', id)}>${tr(THEME_LABEL[id])}</button>`
            ).join('')}</div>
        <div style="margin:-4px 0 10px;font-size:12px;color:var(--muted);">${tr('core_theme_hint')}</div>
        <div class="cfg-toggle-row" style="margin-bottom:10px;">
            <span class="cfg-toggle-label">${tr('core_cfg_fx')} <span style="color:var(--muted);font-weight:400;">${tr('core_cfg_fx_hint')}</span></span>
            <label class="cfg-toggle">
                <input type="checkbox"${document.body.classList.contains('fx-on')?' checked':''}
                       ${_da('change', 'applyFx', '$checked')}>
                <span class="cfg-toggle-slider"></span>
            </label>
        </div>
        <div class="cfg-toggle-row" style="margin-bottom:10px;">
            <span class="cfg-toggle-label">${tr('core_cfg_sound')} <span style="color:var(--muted);font-weight:400;">${tr('core_cfg_sound_hint')}</span></span>
            <label class="cfg-toggle">
                <input type="checkbox"${UIState.get('sound', false)?' checked':''}
                       ${_da('change', 'setSound', '$checked')}>
                <span class="cfg-toggle-slider"></span>
            </label>
        </div>
        <div class="cfg-toggle-row" style="margin-bottom:10px;">
            <span class="cfg-toggle-label">${tr('core_cfg_bnotify')} <span style="color:var(--muted);font-weight:400;">${tr('core_cfg_bnotify_hint')}</span></span>
            <label class="cfg-toggle">
                <input type="checkbox"${UIState.get('browser-notify', false)?' checked':''}
                       ${_da('change', '_cfgBrowserNotify', '$el')}>
                <span class="cfg-toggle-slider"></span>
            </label>
        </div>
        <div style="margin-bottom:4px;font-size:12px;letter-spacing:1px;color:var(--muted);">${tr('core_cfg_accent')}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;padding:4px 0 8px;">${swatches}
            <button type="button" class="theme-reset" ${_da('click', '_cfgResetAccent')}>${tr('core_accent_default')}</button></div>
    </div>`;
}

function _cfgSecurityBlock() {
    setTimeout(_cfgSecRender, 50);
    setTimeout(_cfgSessions, 50);
    return `
    <div class="cfg-field-group">
        <div class="cfg-field-group-title">${tr('core_cfg_sec_title')}</div>
        <div id="cfg-2fa-box" style="padding:4px 0 8px;font-size:12px;color:var(--muted);">${tr('core_loading')}</div>
        <div id="cfg-token-box" style="padding:4px 0 8px;font-size:12px;color:var(--muted);border-top:1px dashed var(--border);margin-top:6px;"></div>
        <div id="cfg-sessions-box" style="padding:4px 0 8px;font-size:12px;color:var(--muted);border-top:1px dashed var(--border);"></div>
    </div>`;
}

// Who is signed in, and ending one of them (administrators only: others get nothing)
async function _cfgSessions() {
    const box = $('cfg-sessions-box');
    if (!box) return;
    const d = await fetch('/api/sessions').then(r => r.ok ? r.json() : null).catch(() => null);
    if (!d) { box.textContent = ''; return; }
    const when = s => new Date(s * 1000).toLocaleString();
    box.innerHTML = `<div style="margin:4px 0;">${_escHtml(tr('core_sess_title'))}</div>` + d.sessions.map(s =>
        `<div style="display:flex;gap:8px;align-items:center;padding:2px 0;">
            <span style="flex:1;color:var(--fg);">${_escHtml(s.user)} · ${_escHtml(s.role)} · ${_escHtml(s.ip)} · ${_escHtml(when(s.created))}</span>
            ${s.current ? `<span>${_escHtml(tr('core_sess_this'))}</span>`
                : `<button class="btn ghost" style="font-size:12px;color:var(--red);" ${_da('click', '_cfgSessionEnd', s.id)}>${_escHtml(tr('core_sess_end'))}</button>`}
        </div>`).join('');
}

async function _cfgSessionEnd(id) {
    await fetch('/api/sessions/' + encodeURIComponent(id), { method: 'DELETE' });
    _cfgSessions();
}

async function _cfgSecRender() {
    const box = $('cfg-2fa-box'), tbox = $('cfg-token-box');
    if (!box) return;
    const st = await fetch('/api/2fa/status').then(r => r.json()).catch(() => ({}));
    if (st.enabled) {
        box.innerHTML = `<div style="display:flex;align-items:center;justify-content:space-between;">
            <span style="color:var(--green);">✓ ${tr('core_2fa_active')}</span>
            <button class="btn ghost" style="color:var(--red);font-size:12px;" ${_da('click', '_cfg2faDisable')}>${tr('core_2fa_disable_btn')}</button></div>
            <div style="margin-top:4px;">${tr(st.ldap === false ? 'core_2fa_scope_local' : st.ldap ? 'core_2fa_scope_ldap' : 'core_2fa_scope')}</div>`;
    } else {
        box.innerHTML = `<div style="display:flex;align-items:center;justify-content:space-between;">
            <span>${tr('core_2fa_off')}</span>
            <button class="btn" style="font-size:12px;" ${_da('click', '_cfg2faSetup')}>${tr('core_2fa_setup_btn')}</button></div>
            ${st.ldap === false ? `<div style="margin-top:4px;">${tr('core_2fa_scope_ldap')}</div>` : ''}
            <div id="cfg-2fa-setup"></div>`;
    }
    const tk = await fetch('/api/token').then(r => r.json()).catch(() => ({}));
    tbox.innerHTML = `<div style="font-size:12px;letter-spacing:1px;color:var(--muted);margin-bottom:4px;">${tr('core_cfg_tk_title')} <span style="color:var(--muted);">${tr('core_cfg_tk_hint')}</span></div>`
        + (tk.token
            ? `<div style="display:flex;gap:6px;align-items:center;">
                 <input readonly value="${escape(tk.token)}" style="flex:1;background:var(--input-bg);border:1px solid var(--border);color:var(--fg);padding:4px 8px;font-family:monospace;font-size:12px;">
                 <button class="btn" style="font-size:12px;" ${_da('click', 'copy', tk.token, '$el', '⎘')}>⎘</button>
                 <button class="btn ghost" style="color:var(--red);font-size:12px;" ${_da('click', '_cfgTokenRevoke')}>${tr('core_revoke')}</button></div>`
            : `<button class="btn" style="font-size:12px;" ${_da('click', '_cfgTokenGen')}>${tr('core_tk_gen')}</button>`);
}

async function _cfg2faSetup() {
    const d = await fetch('/api/2fa/setup', { method: 'POST' }).then(r => r.json());
    const el = $('cfg-2fa-setup');
    if (!el || !d.secret) return;
    el.innerHTML = `<div style="margin-top:8px;padding:8px;background:var(--input-bg);border:1px solid var(--border-2);">
        <div style="font-size:12px;color:var(--muted);margin-bottom:4px;">${tr('core_2fa_step1')}</div>
        <div style="font-family:monospace;font-size:12px;color:var(--yellow);word-break:break-all;margin-bottom:6px;">${escape(d.secret)}</div>
        <div style="font-size:12px;color:var(--muted);word-break:break-all;margin-bottom:8px;">${escape(d.uri)}</div>
        <div style="font-size:12px;color:var(--muted);margin-bottom:4px;">${tr('core_2fa_step2')}</div>
        <div style="display:flex;gap:6px;">
            <input id="cfg-2fa-code" type="text" inputmode="numeric" maxlength="6" placeholder="000000"
                style="flex:1;background:var(--bg);border:1px solid var(--border);color:var(--fg);padding:5px 8px;font-family:monospace;font-size:14px;letter-spacing:0.5px;text-align:center;">
            <button class="btn primary" style="font-size:12px;" ${_da('click', '_cfg2faEnable')}>${tr('core_2fa_confirm_btn')}</button>
        </div>
        <div id="cfg-2fa-err" style="font-size:12px;color:var(--red);min-height:14px;margin-top:4px;"></div>
    </div>`;
    $('cfg-2fa-code')?.focus();
}

async function _cfg2faEnable() {
    const code = $('cfg-2fa-code')?.value || '';
    const r = await fetch('/api/2fa/enable', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code }),
    }).then(x => x.json()).catch(() => ({}));
    if (r.ok) { showToast({ title: tr('core_2fa_enabled_toast'), color: 'var(--green)' }); _cfgSecRender(); }
    else { const e = $('cfg-2fa-err'); if (e) e.textContent = r.error || tr('core_err_generic'); }
}

async function _cfg2faDisable() {
    const code = ((await uiPrompt(tr('core_2fa_disable_q'))) || '').trim();
    if (!code) return;
    const r = await fetch('/api/2fa/disable', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }),
    }).then(x => x.json()).catch(() => ({}));
    if (!r.ok) { showToast({ title: r.error || tr('core_err_generic'), color: 'var(--red)' }); return; }
    showToast({ title: tr('core_2fa_disabled_toast'), color: 'var(--yellow)' });
    _cfgSecRender();
}

async function _cfgTokenGen() {
    await fetch('/api/token/generate', { method: 'POST' });
    _cfgSecRender();
}
async function _cfgTokenRevoke() {
    await fetch('/api/token/revoke', { method: 'POST' });
    _cfgSecRender();
}

// What is still missing after the installation, each with a way to its field
function _cfgSetupBlock(setup) {
    const missing = (setup?.items || []).filter(i => !i.ok);
    if (!missing.length) return '';
    return `<div class="cfg-field-group">
        <div class="cfg-field-group-title">${tr('core_setup_title')}</div>
        ${missing.map(i => `<div style="display:flex;gap:10px;align-items:center;font-size:13px;padding:3px 0;">
            <span style="color:var(--yellow);">○</span>
            <span style="flex:1;">${tr(`core_setup_${i.id === 'password' ? 'pwd' : i.id}`)}${i.detail ? ` (${escape(i.detail)})` : ''}</span>
            ${i.section ? `<button class="btn cfg-setup-go" data-field="${i.section}.${i.key}">${tr('core_setup_go')}</button>` : ''}
        </div>`).join('')}
    </div>`;
}

function _cfgJump(field) {
    const [section, key] = field.split('.');
    const el = $('cfg-body').querySelector(`[data-section="${section}"]` + (key ? `[data-key="${key}"]` : ''));
    if (!el) return;
    $('cfg-body').querySelector(`.cfg-tab-btn[data-tab="${el.closest('.cfg-tab-pane').id.slice(9)}"]`).click();
    el.scrollIntoView({ block: 'center' });
    el.focus();
}

// Settings made here (playbooks, watchlist, services, devices) as one file without secrets
function _cfgTransferBlock() {
    setTimeout(() => $('cfg-import')?.addEventListener('change', _cfgImport), 50);
    return `
    <div class="cfg-field-group">
        <div class="cfg-field-group-title">${tr('core_tr_title')}</div>
        <a class="btn" href="/api/settings/export" style="text-decoration:none;">⬇ ${tr('core_tr_export')}</a>
        <label style="font-size:12px;color:var(--muted);margin-left:10px;">${tr('core_tr_import')}
            <input type="file" id="cfg-import" accept="application/json,.json"></label>
    </div>`;
}

async function _cfgImport(e) {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file || !await uiConfirm(tr('core_tr_confirm'), {danger: true})) return;
    const r = await fetch('/api/settings/import', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: await file.text() }).then(x => x.json()).catch(err => ({ error: err.message }));
    showResult(!!r.ok, r.ok ? tr('core_tr_done') : r.error || tr('core_unknown'));
}

function _cfgWatchlistBlock() {
    // the list is filled async after rendering (see _cfgWlRender)
    setTimeout(_cfgWlRender, 50);
    return `
    <div class="cfg-field-group">
        <div class="cfg-field-group-title">${tr('core_wl_title')} <span style="color:var(--muted);font-weight:400;">${tr('core_wl_hint')}</span></div>
        <div style="display:flex;gap:6px;padding:4px 0 8px;">
            <input id="cfg-wl-input" type="text" placeholder="1.2.3.4"
                style="flex:1;background:var(--input-bg);border:1px solid var(--border-2);color:var(--fg);padding:5px 8px;font-family:inherit;font-size:12px;outline:none;">
            <button class="btn" ${_da('click', '_cfgWlAdd')}>${tr('core_wl_add')}</button>
        </div>
        <div id="cfg-wl-list" style="display:flex;flex-direction:column;gap:3px;max-height:140px;overflow-y:auto;"></div>
    </div>`;
}

async function _cfgWlRender() {
    const box = $('cfg-wl-list');
    if (!box) return;
    await refreshWatchlist();
    box.innerHTML = [...WATCHLIST].map(w => `
        <div style="display:flex;align-items:center;gap:8px;padding:3px 8px;background:var(--input-bg);border:1px solid var(--border);">
            <span style="flex:1;font-family:monospace;font-size:12px;color:var(--yellow);">⭐ ${escape(w)}</span>
            <button class="btn ghost" style="font-size:12px;padding:1px 6px;color:var(--red);" ${_da('click', '_cfgWlDel', w)}>✕</button>
        </div>`).join('') || '<div style="color:var(--muted);font-size:12px;padding:2px 0;">' + tr('core_wl_empty') + '</div>';
}

async function _cfgWlAdd() {
    const inp = $('cfg-wl-input');
    const v = (inp?.value || '').trim();
    if (!v) return;
    const j = await wlAdd(v);
    if (j.error && j.ok === false) { showToast({ title: tr('core_wl_bad'), body: v, color: 'var(--red)' }); return; }
    if (j.error) { showToast({ title: tr('core_auth_required'), body: tr('core_wl_login'), color: 'var(--red)' }); return; }
    inp.value = '';
    _cfgWlRender();
    renderAttackHistory();
}

async function _cfgWlDel(entry) {
    await wlDel(entry);
    _cfgWlRender();
    renderAttackHistory();
}

// ── Blocklist recipients: one key per recipient for /feed/* (the key is shown once, only its hash is stored) ──
function _cfgFeedBlock() {
    setTimeout(_cfgFeedRender, 50);
    const inp = 'background:var(--input-bg);border:1px solid var(--border-2);color:var(--fg);padding:5px 8px;font-family:inherit;font-size:12px;outline:none;';
    return `
    <div class="cfg-field-group">
        <div class="cfg-field-group-title">${tr('core_feed_title')} <span style="color:var(--muted);font-weight:400;">${tr('core_feed_hint')}</span></div>
        <div style="display:flex;gap:6px;padding:4px 0 8px;flex-wrap:wrap;">
            <input id="cfg-feed-name" type="text" maxlength="80" placeholder="${tr('core_feed_name')}" style="flex:1;min-width:120px;${inp}">
            <input id="cfg-feed-note" type="text" maxlength="200" placeholder="${tr('core_feed_note')}" style="flex:2;min-width:160px;${inp}">
            <button class="btn" ${_da('click', '_cfgFeedAdd')}>${tr('core_feed_add')}</button>
            <label style="display:flex;align-items:center;gap:4px;font-size:12px;flex:0 0 100%;margin:0;"><input id="cfg-feed-router" type="checkbox" style="width:auto;flex:none;margin:0;">${tr('core_feed_router')}</label>
        </div>
        <div id="cfg-feed-new" style="display:none;padding:4px 0 8px;font-size:12px;color:var(--yellow);"></div>
        <div id="cfg-feed-list" style="display:flex;flex-direction:column;gap:3px;max-height:180px;overflow-y:auto;"></div>
    </div>`;
}

async function _cfgFeedRender() {
    const box = $('cfg-feed-list');
    if (!box) return;
    const r = await fetch('/api/feed/tokens');
    if (!r.ok) { box.innerHTML = '<div style="color:var(--muted);font-size:12px;">' + tr('core_feed_login') + '</div>'; return; }
    const j = await r.json();
    // the two downloads are switched on separately: say which one the existing keys cannot use
    const live = scope => j.tokens.some(t => !t.revoked && t.scope === scope);
    const warn = key => '<div style="color:var(--yellow);font-size:12px;padding:2px 0;">' + tr(key) + '</div>';
    const off = (!j.enabled && (!j.router_enabled || live('list')) ? warn('core_feed_off') : '')
        + (!j.router_enabled && live('router') ? warn('core_feed_router_off') : '');
    box.innerHTML = off + (j.tokens.map(t => `
        <div style="display:flex;align-items:center;gap:8px;padding:3px 8px;background:var(--input-bg);border:1px solid var(--border);${t.revoked ? 'opacity:.5;' : ''}">
            <span style="flex:1;font-size:12px;"><b>${escape(t.name)}</b>${t.scope === 'router' ? ` [${tr('core_feed_router')}${t.ack ? ': ' + escape(t.ack.n + ' @ ' + t.ack.ts) : ''}]` : ''} <span style="color:var(--muted);">${escape(t.note || '')}</span><br>
                <span style="color:var(--muted);">${tr('core_feed_downloads')}: ${t.downloads || 0} · ${tr('core_feed_last')}: ${escape(t.last_used || '—')}${t.revoked ? ' · ' + tr('core_feed_revoked') + ' ' + escape(t.revoked) : ''}</span></span>
            ${t.revoked ? '' : `<button class="btn ghost" style="font-size:12px;padding:1px 6px;color:var(--red);" ${_da('click', '_cfgFeedRevoke', t.id)}>${tr('core_feed_revoke')}</button>`}
        </div>`).join('') || '<div style="color:var(--muted);font-size:12px;padding:2px 0;">' + tr('core_feed_none') + '</div>');
}

async function _cfgFeedAdd() {
    const name = ($('cfg-feed-name')?.value || '').trim();
    if (!name) return;
    const r = await fetch('/api/feed/tokens', { method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name, note: ($('cfg-feed-note')?.value || '').trim(), scope: $('cfg-feed-router')?.checked ? 'router' : 'list' }) });
    if (!r.ok) { showToast({ title: tr('core_auth_required'), body: tr('core_feed_login'), color: 'var(--red)' }); return; }
    const j = await r.json();
    const out = $('cfg-feed-new');
    if (out) {
        out.style.display = 'block';
        out.innerHTML = `${tr('core_feed_new')}<br><input type="text" readonly value="${escape(j.token)}" style="width:75%;background:var(--input-bg);border:1px solid var(--border-2);color:var(--fg);padding:4px 6px;font-family:monospace;font-size:12px;">
            <button class="btn" ${_da('click', 'copy', j.token, '$el')}>⧉</button>`;
    }
    $('cfg-feed-name').value = '';
    $('cfg-feed-note').value = '';
    $('cfg-feed-router').checked = false;
    _cfgFeedRender();
}

async function _cfgFeedRevoke(id) {
    if (!await uiConfirm(tr('core_feed_confirm'))) return;
    await fetch('/api/feed/tokens/' + encodeURIComponent(id), { method: 'DELETE' });
    const out = $('cfg-feed-new');
    if (out) { out.style.display = 'none'; out.innerHTML = ''; }
    _cfgFeedRender();
}

let _cfgTypes = {};        // "section.key" -> "bool" | "number", from the server

function _cfgLabel(section, key) {
    const id = `core_cfgl_${section}_${key}`, text = tr(id);
    return text === id ? key.toUpperCase().replace(/_/g, ' ') : text;
}

function _cfgField(section, key, val) {
    // The server never sends a secret, only that one is set ('__set__'): typing replaces it, the box removes it.
    const SENSITIVE = /^(key|(?!ssh_key|ssl_key)\w*(secret|password|pass|token|webhook|_key))$/i;
    const type = _cfgTypes[`${section}.${key}`];
    const isBool = type === 'bool' && !String(val).startsWith('env:');
    const isNumber = type === 'number' && val !== '' && !isNaN(Number(val));
    const name = `title="[${escape(section)}] ${escape(key)}"`;
    const isPass = SENSITIVE.test(key);
    const isSet = isPass && val === '__set__';
    const checked = ['true', 'yes', 'on', '1'].includes(String(val).toLowerCase());
    if (isBool) return `
        <div class="cfg-toggle-row">
            <span class="cfg-toggle-label" ${name}>${escape(_cfgLabel(section, key))}</span>
            <label class="cfg-toggle">
                <input type="checkbox" data-section="${section}" data-key="${key}" data-bool="1"${checked?' checked':''}>
                <span class="cfg-toggle-slider"></span>
            </label>
        </div>`;
    return `
        <div class="cfg-field">
            <label ${name}>${escape(_cfgLabel(section, key))}</label>
            <input type="${isPass ? 'password' : isNumber ? 'number' : 'text'}"${isNumber ? ' step="any"' : ''} data-section="${section}" data-key="${key}"
                   value="${isSet ? '' : escape(String(val))}"${isSet ? ` autocomplete="new-password" placeholder="${escape(tr('core_cfg_secret_set'))}"` : ''}>
            ${isSet ? `<label style="font-size:12px;color:var(--muted);"><input type="checkbox" data-clear="1"> ${tr('core_cfg_secret_remove')}</label>` : ''}
        </div>`;
}

function _cfgGroup(title, sections, data) {
    const inner = sections.flatMap(sec => {
        const keys = data[sec];
        if (!keys) return [];
        const SEC_LABELS = { server:tr('core_sec_server'), auth:tr('core_sec_auth'), home:tr('core_sec_home'), threat:tr('core_sec_threat'),
            scanner:tr('core_sec_scanner'), mikrotik:tr('core_sec_mikrotik'), pihole:'PIHOLE', honeypot:'HONEYPOT',
            sentinel:tr('core_sec_sentinel'), proxy:tr('core_sec_proxy'), collector:'COLLECTOR', integrations:tr('core_sec_lookup'), alerts:tr('core_sec_alerting'),
            ldap:'LDAP', db:tr('core_sec_db'), feed:tr('core_sec_feed'), geoip:'GEOIP', siem:'SIEM', mqtt:'MQTT' };
        return [`<div class="cfg-field-group">
            <div class="cfg-field-group-title">${SEC_LABELS[sec]||sec.toUpperCase()}</div>
            ${Object.entries(keys).map(([k,v])=>_cfgField(sec,k,v)).join('')}
        </div>`];
    });
    return inner.join('');
}

// Threat-intel feeds: when each one last worked and what failed, and the age of the GeoLite2 files.
// Everything that comes from outside (feed names, error texts) goes through _escHtml.
function _intelSourcesBlock(intel, geoAge) {
    const row = (name, ok, text) => `<div style="display:flex;gap:10px;align-items:baseline;font-size:12px;">
        <span style="color:${ok ? 'var(--green, #3ddc84)' : 'var(--red)'}">●</span>
        <b style="color:var(--fg);min-width:110px;">${_escHtml(name)}</b><span style="color:var(--muted)">${_escHtml(text)}</span></div>`;
    const rows = [];
    for (const [key, label] of [['city', 'GeoLite2 City'], ['asn', 'GeoLite2 ASN']]) {
        const a = (geoAge || {})[key];
        if (!a || (key === 'asn' && a.state === 'missing')) continue;
        rows.push(row(label, a.state === 'ok', a.state === 'missing' ? tr('core_st_intel_missing')
            : tr('core_st_geoip_age', {days: a.age_days})));
    }
    if (!intel || intel.error) return rows.length ? _intelWrap(rows) : '';
    if (!intel.enabled) rows.push(`<div style="font-size:12px;color:var(--muted);">${_escHtml(tr('core_st_intel_off'))}</div>`);
    for (const [name, d] of Object.entries(intel.sources_detail || {})) {
        const when = d.updated ? d.updated.replace('T', ' ') : tr('core_st_intel_never');
        rows.push(row(name, d.ok, d.ok ? tr('core_st_intel_ok', {n: d.count, t: when})
            : tr('core_st_intel_err', {e: d.error, n: d.count, t: when})));
    }
    return _intelWrap(rows);
}
function _intelWrap(rows) {
    return `<div style="border-top:1px solid var(--border);margin-top:10px;padding-top:10px;display:grid;gap:4px;">
        <div style="font-size:12px;color:var(--muted);margin-bottom:2px;">${_escHtml(tr('core_st_intel_title'))}</div>${rows.join('')}</div>`;
}

// Values saved by the program (also a token Sentinel issued) win over the configuration file: say so, let them be dropped
function _bridgeSourceBlock(s) {
    const src = (s && s.source) || {};
    if (src.url !== 'saved' && src.token !== 'saved') return '';
    return `<div style="border-top:1px solid var(--border);margin-top:10px;padding-top:10px;font-size:12px;color:var(--muted);">
        ${_escHtml(tr('core_st_bridge_saved'))}
        <button class="btn"${_da('click', '_cfgBridgeForget')}>${_escHtml(tr('core_st_bridge_forget'))}</button></div>`;
}
async function _cfgBridgeForget() {
    if (!await uiConfirm(tr('core_st_bridge_confirm'), {danger: true})) return;
    const r = await fetch('/api/sentinel/reset', { method: 'POST' }).then(r => r.json()).catch(e => ({error: e.message}));
    if (r.ok) openSettings(); else showResult(false, r.error || tr('core_unknown'));
}

// Push channels: what happened with the last message of each, and a test message through all of them
function _cfgAlertsBlock() {
    setTimeout(_cfgAlertsRender, 50);
    return `
    <div class="cfg-field-group">
        <div class="cfg-field-group-title">${tr('core_al_title')}</div>
        <button class="btn" id="cfg-al-test" ${_da('click', '_cfgAlertTest')}>${tr('core_al_test')}</button>
        <div id="cfg-al-list" style="padding:6px 0;font-size:12px;color:var(--muted);"></div>
    </div>`;
}

async function _cfgAlertsRender() {
    const box = $('cfg-al-list');
    if (!box) return;
    const d = await fetch('/api/alerts/status').then(r => r.ok ? r.json() : null).catch(() => null);
    if (!d) { box.textContent = ''; return; }
    const rows = Object.entries(d.channels).map(([name, last]) => {
        const text = !last ? tr('core_al_never')
            : tr(last.ok ? 'core_al_ok' : 'core_al_failed', {t: new Date(last.ts * 1000).toLocaleString(), e: last.error});
        const colour = !last ? 'var(--muted)' : last.ok ? 'var(--green)' : 'var(--red)';
        return `<div><b style="color:var(--fg)">${_escHtml(name)}</b>: <span style="color:${colour}">${_escHtml(text)}</span></div>`;
    });
    box.innerHTML = (d.enabled ? '' : `<div>${_escHtml(tr('core_al_off'))}</div>`)
        + (rows.join('') || `<div>${_escHtml(tr('core_al_none'))}</div>`);
}

async function _cfgAlertTest() {
    const btn = $('cfg-al-test');
    if (btn) btn.disabled = true;
    const r = await fetch('/api/alerts/test', { method: 'POST' }).then(r => r.json()).catch(e => ({ error: e.message }));
    if (btn) btn.disabled = false;
    if (!r.ok) showResult(false, r.error || tr('core_unknown'));
    _cfgAlertsRender();
}

// Are the backups encrypted, and what the newest one does not hold
function _backupBlock(b) {
    if (!b || !b.encryption) return '';
    const e = b.encryption, n = b.newest || {};
    const list = (rows, key) => !(rows || []).length ? '' : `<details><summary>${_escHtml(tr(key, {n: rows.length}))}</summary>` +
        rows.map(x => `<div><b>${_escHtml(x.path)}</b>: ${_escHtml(tr(`core_bk_why_${x.why}`))}</div>`).join('') + '</details>';
    return `<div style="border-top:1px solid var(--border);margin-top:10px;padding-top:10px;font-size:12px;color:var(--muted);">
        ${_escHtml(e.error ? tr('core_bk_bad_key') : e.on ? tr('core_bk_on', {k: e.key}) : tr('core_bk_off'))}
        ${list(n.missing, 'core_bk_missing')}${list(n.left_out, 'core_bk_left_out')}</div>`;
}

async function openSettings() {
    const cfgBody   = $('cfg-body');
    const cfgResult = $('cfg-result');
    cfgBody.innerHTML = '<div style="padding:16px;color:var(--muted);">' + tr('core_loading') + '</div>';
    cfgResult.textContent = ''; cfgResult.className = 'cfg-result';
    _settingsModal.classList.remove('hidden');

    const [data, status, intel, bk, types, setup] = await Promise.all([
        fetch('/api/config/full').then(r => r.json()).catch(() => null),
        fetch('/api/status').then(r => r.json()).catch(() => null),
        fetch('/api/threatintel/status').then(r => r.json()).catch(() => null),
        fetch('/api/backup/state').then(r => r.json()).catch(() => null),
        fetch('/api/config/types').then(r => r.ok ? r.json() : null).catch(() => null),
        fetch('/api/setup').then(r => r.ok ? r.json() : null).catch(() => null),
    ]);
    _cfgTypes = types || {};
    if (!data) { cfgBody.innerHTML = `<div style="color:var(--red);padding:16px;">${tr('core_cfg_load_failed')}</div>`; return; }

    // STATUS pane
    let statusPane = '<div style="color:var(--muted);font-size:12px;">' + tr('core_cfg_no_status') + '</div>';
    if (status && !status.error) {
        const m = status.modules || {}, g = status.geoip || {}, db = status.database || {}, cf = status.config_file || {};
        statusPane = `
            <div style="display:grid;grid-template-columns:1fr 1fr;gap:6px 20px;margin-bottom:14px;">
                ${_statusDot(g.city_db==='ok',  tr('core_st_city_on'), tr('core_st_city_off'))}
                ${_statusDot(g.asn_db==='ok',   tr('core_st_asn_on'), tr('core_st_asn_off'))}
                ${_statusDot(m.scanner,          tr('core_st_scanner_on'), tr('core_st_scanner_off'))}
                ${_statusDot(m.sniproxy,         tr('core_st_proxy_on'), tr('core_st_proxy_off'))}
                ${_statusDot(m.sentinel,         tr('core_st_sentinel_on'), tr('core_st_sentinel_off'))}
                ${_statusDot(m.blocklist,        tr('core_st_blocklist_on'), tr('core_st_blocklist_off'))}
                ${_statusDot(cf.exists,          tr('core_st_cfgfile_on'), tr('core_st_cfgfile_off'))}
            </div>
            <div style="font-size:12px;color:var(--muted);display:flex;gap:14px;flex-wrap:wrap;border-top:1px solid var(--border);padding-top:10px;">
                <span>DB: <b style="color:var(--fg)">${db.size_kb} KB</b></span>
                <span>${tr('core_st_attacks')}: <b style="color:var(--fg)">${db.attacks}</b></span>
                <span>${tr('core_st_bans')}: <b style="color:var(--fg)">${db.bans}</b></span>
                <span>${tr('core_st_devices')}: <b style="color:var(--fg)">${db.devices}</b></span>
                <span>${tr('core_st_isp_cache')}: <b style="color:var(--fg)">${g.isp_cache}</b></span>
                ${g.unknown_isp_records > 0 ? `<span style="color:#ffb347;">⚠ ${tr('core_st_missing_isp', {n: g.unknown_isp_records})}</span>` : ''}
            </div>` + _bridgeSourceBlock(status.sentinel) + _intelSourcesBlock(intel, g.age) + _backupBlock(bk)
            // the wording and the link are given by the licence of the database, so they are not translated
            + (g.dbip ? '<div style="font-size:12px;margin-top:6px;"><a href="https://db-ip.com" target="_blank" rel="noopener" style="color:var(--muted);">IP Geolocation by DB-IP</a></div>' : '');
    }

    statusPane = _cfgSetupBlock(setup) + statusPane;

    // Tab definitions — network tab hidden in work mode
    const isWork = _workMode;
    const tabs = [
        { id: 'status',      label: tr('core_tab_status'),      html: statusPane },
        { id: 'system',      label: tr('core_tab_system'),      html: _cfgThemeBlock() + _cfgSecurityBlock() + _cfgWatchlistBlock() + _cfgFeedBlock() + _cfgTransferBlock() + _cfgAlertsBlock() + _cfgGroup('SYSTEM', ['server','auth','ldap','db','alerts','integrations'], data) },
        { id: 'network',     label: tr('core_tab_network'),     html: _cfgGroup('NETWORK',     ['home','scanner','mikrotik','pihole'], data), homeOnly: true },
        { id: 'security',    label: tr('core_tab_security'),    html: _cfgGroup('SECURITY',    ['honeypot','threat','feed'], data) },
        { id: 'connectivity',label: tr('core_tab_conn'),html: _cfgGroup('CONNECTIVITY',['sentinel','proxy','collector','geoip','siem','mqtt'], data) },
    ].filter(t => !t.homeOnly || !isWork);

    const tabBtns  = tabs.map((t,i) => `<button class="cfg-tab-btn${i===0?' active':''}" data-tab="${t.id}">${t.label}</button>`).join('');
    const tabPanes = tabs.map((t,i) => `<div class="cfg-tab-pane${i===0?' active':''}" id="cfg-pane-${t.id}">${t.html}</div>`).join('');

    cfgBody.innerHTML = `<div class="cfg-tabs">${tabBtns}</div>${tabPanes}`;

    cfgBody.querySelectorAll('input[data-section]').forEach(inp => { inp.dataset.orig = _cfgValue(inp); });
    cfgBody.querySelectorAll('.cfg-setup-go').forEach(b => b.addEventListener('click', () => _cfgJump(b.dataset.field)));

    cfgBody.querySelectorAll('.cfg-tab-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            cfgBody.querySelectorAll('.cfg-tab-btn').forEach(b => b.classList.remove('active'));
            cfgBody.querySelectorAll('.cfg-tab-pane').forEach(p => p.classList.remove('active'));
            btn.classList.add('active');
            const pane = cfgBody.querySelector(`#cfg-pane-${btn.dataset.tab}`);
            if (pane) pane.classList.add('active');
        });
    });
}

function _cfgValue(inp) { return inp.dataset.bool ? String(inp.checked) : inp.value; }

// The server says in English what a refused value should be (conf.value_problem): the user reads it in their language.
function _cfgProblem(msg) {
    const m = /^(\[.+?\] \S+): (?:a number from (\S+) to (\S+)|true or false)$/.exec(msg);
    if (!m) return msg;
    return m[2] === undefined ? tr('core_cfg_want_switch', {field: m[1]}) : tr('core_cfg_want_number', {field: m[1], low: m[2], high: m[3]});
}

$('settings-btn').addEventListener('click', openSettings);
$('cfg-close').addEventListener('click', () => _settingsModal.classList.add('hidden'));
$('cfg-close2').addEventListener('click', () => _settingsModal.classList.add('hidden'));
_settingsModal.addEventListener('click', (e) => { if (e.target === _settingsModal) _settingsModal.classList.add('hidden'); });

$('cfg-save').addEventListener('click', async () => {
    const payload = {}, sent = [];          // only what was changed
    $('cfg-body').querySelectorAll('input[data-section]').forEach(inp => {
        const s = inp.dataset.section, k = inp.dataset.key;
        const clear = inp.parentElement.querySelector('input[data-clear]')?.checked;
        if (!clear && _cfgValue(inp) === inp.dataset.orig) return;
        if (!payload[s]) payload[s] = {};
        payload[s][k] = clear ? '' : _cfgValue(inp);
        sent.push(inp);
    });
    try {
        const res = await fetch('/api/config/update', {
            method: 'POST', headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        }).then(r => r.json());
        if (res.ok) sent.forEach(inp => { inp.dataset.orig = _cfgValue(inp); });
        const waits = (res.restart || []).join(', ');
        showResult(res.ok, res.ok ? tr(waits ? 'core_cfg_saved_restart' : 'core_cfg_saved_nothing', {keys: waits}) : tr('core_cfg_error', {msg: _cfgProblem(res.error || tr('core_unknown'))}));
    } catch (e) { showResult(false, e.message); }
});

$('cfg-test').addEventListener('click', async () => {
    showResult(true, tr('core_cfg_testing'));
    try {
        const res = await fetch('/api/sentinel/test', { method: 'POST' }).then(r => r.json());
        showResult(res.ok, res.ok ? tr('core_cfg_connected', {status: res.status}) : tr('core_cfg_fail', {detail: res.detail || ''}));
    } catch (e) { showResult(false, e.message); }
});

// Making a backup writes a file on the server, so it is a POST: a link on another page must not start it.
// Fetched, not a form post: with `no-referrer` a form arrives over plain HTTP with `Origin: null` and is refused.
async function downloadBackup() {
    try {
        const r = await fetch('/api/backup', { method: 'POST' });
        if (!r.ok) return showResult(false, (await r.json().catch(() => ({}))).error || `HTTP ${r.status}`);
        const url = URL.createObjectURL(await r.blob());
        const a = document.createElement('a');
        a.href = url;
        a.download = /filename="?([^";]+)/.exec(r.headers.get('content-disposition') || '')?.[1] || 'sentinel-alert.db';
        a.click();
        URL.revokeObjectURL(url);
    } catch (e) { showResult(false, e.message); }
}

$('cfg-export').addEventListener('click', () => { window.location.href = '/api/config/export'; });
$('cfg-ioc')?.addEventListener('click', () => { window.location.href = '/api/ioc?format=csv&days=30'; });
$('cfg-backup')?.addEventListener('click', () => {
    showResult(true, tr('core_cfg_backup_prep'));
    downloadBackup();
});

setInterval(() => { hudClock.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }); }, 1000);
setInterval(() => { if (!document.hidden) loadStatic(); }, 60000);

// ── Auth ─────────────────────────────────────────────────────────────────────
const _loginOverlay = $('login-overlay');
const _loginErr     = $('login-err');
const _loginSubmit  = $('login-submit');

let _isAuthenticated = false;

function applyAuthState(authenticated) {
    _isAuthenticated = authenticated;
    if (typeof summarySyncVisibility === 'function') summarySyncVisibility();

    // Show/hide auth-only header elements
    document.querySelectorAll('.auth-only').forEach(el => {
        el.style.display = authenticated ? '' : 'none';
    });

    // Tab buttons (except Threat Map) require auth
    document.querySelectorAll('.tab-btn:not([data-tab="threat"])').forEach(btn => {
        btn.style.display = authenticated ? '' : 'none';
    });

    const lanPanel        = $('lan-panel');
    const logPanel        = $('log-panel');
    const usersPanel      = $('users-panel');
    const attackStatsPanel = $('attack-stats-panel');
    const SHOW = 'flex';

    if (!authenticated) {
        if (lanPanel)         lanPanel.style.display         = 'none';
        if (logPanel)         logPanel.style.display         = 'none';
        if (usersPanel)       usersPanel.style.display       = 'none';
        if (attackStatsPanel) attackStatsPanel.style.display = 'none';
    } else {
        if (attackStatsPanel) attackStatsPanel.style.display = SHOW;
    }

    if (_workMode) {
        // Work mode overrides: home-only tabs/panels stay hidden regardless of auth
        ['settings-btn', 'tab-btn-proxy', 'tab-btn-network', 'tab-btn-services'].forEach(id => {
            const el = $(id); if (el) el.style.display = 'none';
        });
        if (lanPanel) lanPanel.style.display = 'none';
        // Auth-gated work panels (must use 'flex', not '', to override CSS default none)
        if (authenticated) {
            if (usersPanel) usersPanel.style.display = 'flex';
            if (logPanel)   logPanel.style.display   = 'flex';
            fetchActiveUsers();
        }
    } else if (authenticated) {
        // Home mode: show users panel when authenticated
        if (usersPanel) usersPanel.style.display = 'flex';
        fetchActiveUsers();
    }

    const loginHeaderBtn = $('login-btn');
    if (loginHeaderBtn) loginHeaderBtn.style.display = authenticated ? 'none' : '';
    if (authenticated) _loginOverlay.classList.add('hidden');
    // Adjust grid layout for logged-out state (hides empty left column).
    // In work mode the 3-column work-layout is always active — don't override it.
    const gridEl = document.querySelector('.grid');
    if (gridEl && !_workMode) gridEl.classList.toggle('no-auth', !authenticated);
}

async function checkAuth() {
    const r = await fetch('/api/auth/status').then(x => x.json()).catch(() => ({ authenticated: false }));
    applyAuthState(r.authenticated);
    const roleEl = $('user-role');
    if (roleEl) roleEl.textContent = r.role ? tr(r.role === 'viewer' ? 'core_role_viewer' : 'core_role_admin') : '';
    // Session expiry indicator on the LOGOUT button
    if (r.authenticated && r.expires_in > 0) {
        const d = Math.floor(r.expires_in / 86400), h = Math.floor((r.expires_in % 86400) / 3600);
        const btn = $('logout-btn');
        if (btn) btn.title = tr('core_session_expires', {d: d, h: h});
    }
    return r.authenticated;
}

// Open login modal
$('login-btn').addEventListener('click', () => {
    $('login-user').value = '';
    $('login-pass').value = '';
    _loginErr.textContent = '';
    _loginOverlay.classList.remove('hidden');
    setTimeout(() => $('login-user').focus(), 50);
});
// Without login there is nothing to show, so the login window does not close.
$('login-close').addEventListener('click', () => { if (_isAuthenticated) _loginOverlay.classList.add('hidden'); });
_loginOverlay.addEventListener('click', e => { if (e.target === _loginOverlay && _isAuthenticated) _loginOverlay.classList.add('hidden'); });

_loginSubmit.addEventListener('click', async () => {
    _loginErr.textContent = '';
    _loginSubmit.disabled = true;
    _loginSubmit.textContent = '…';
    const body = { username: $('login-user').value, password: $('login-pass').value };
    const totpEl = $('login-totp');
    if (totpEl && totpEl.value) body.totp = totpEl.value;
    const r = await fetch('/api/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
    }).then(x => x.json()).catch(() => ({ ok: false, error: tr('core_network_error') }));
    _loginSubmit.disabled = false;
    _loginSubmit.textContent = tr('core_login_2');
    if (r.no_role) {
        location.href = '/no-role';
    } else if (r.ok) {
        if (totpEl) totpEl.style.display = 'none';
        // Reload: the websocket determines permissions on connect, so without a new
        // connection a logged-in user would keep getting only the public globe. And data that
        // was loaded before login ended with 401.
        location.reload();
        return;
    } else if (r.totp_required) {
        // Show the 2FA code field
        if (totpEl) { totpEl.style.display = ''; totpEl.focus(); }
        _loginErr.textContent = r.error || tr('core_2fa_code_prompt');
    } else {
        _loginErr.textContent = r.error || tr('core_invalid_credentials');
    }
});
$('login-pass').addEventListener('keydown', e => { if (e.key === 'Enter') _loginSubmit.click(); });
$('login-totp')?.addEventListener('keydown', e => { if (e.key === 'Enter') _loginSubmit.click(); });

$('logout-btn').addEventListener('click', async () => {
    const out = await fetch('/api/logout', { method: 'POST' }).then(r => r.json()).catch(() => ({}));
    if (out.error) await uiAlert(tr('core_logout_not_stored'));
    // Reload: otherwise the websocket, still opened with the login, would keep
    // posilal neverejne udalosti.
    location.reload();
});

// The websocket ALWAYS connects. Previously only after loadStatic() — which for a logged-out user
// failed on 401 from /api/bans and the public globe never got any data.
// Everything is behind login (public globe removed): a logged-out user gets the
// login right away and nothing else is loaded.
checkAuth().then(ok => {
    if (!ok) {
        _loginOverlay.classList.remove('hidden');
        setTimeout(() => $('login-user').focus(), 50);
        return;
    }
    loadStatic().catch(e => console.warn('loadStatic:', e)).finally(connectWS);
});

// Theme, presets and accent: static/js/00-theme.js (shared with Sentinel)
loadThemePrefs();

// Globe rotation toggle
$('globe-rotate-btn').addEventListener('click', () => _setRotation(_rotationLocked));

// Fullscreen button handlers
document.querySelectorAll('.btn-fullscreen').forEach(btn => {
    btn.addEventListener('click', (e) => {
        e.stopPropagation();
        const panelId = btn.dataset.target;
        const panel = document.getElementById(panelId);
        if (!panel) return;
        const isFullscreen = panel.classList.toggle('fullscreen');
        document.body.classList.toggle('has-fullscreen', isFullscreen);
        if (!btn.classList.contains('gt-btn')) btn.textContent = isFullscreen ? '⤢' : '⛶';
        else btn.classList.toggle('on', isFullscreen);
        // Resize globe if needed
        setTimeout(() => {
            if (panelId === 'globe-panel' && globe) {
                globe.width(document.getElementById('globe-viz').clientWidth)
                    .height(document.getElementById('globe-viz').clientHeight);
            }
        }, 50);
    });
});

// ESC to exit fullscreen
document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
        const fullscreen = document.querySelector('.panel.fullscreen');
        if (fullscreen) {
            const btn = fullscreen.querySelector('.btn-fullscreen');
            if (btn) btn.click();
        }
    }
});


// Re-render texts built in JS after a language switch.
document.addEventListener('alert:lang', () => {
    if (!_settingsModal.classList.contains('hidden')) openSettings();
    if (typeof _isAuthenticated !== 'undefined' && _isAuthenticated) checkAuth();
});


// ── Header: status dots and the user menu ─────────────────────────────────────
// The state words (ONLINE, LINKED…) stay in the hidden .val elements written above;
// the dot takes its colour from them and the tooltip says it in the UI language.
function _hudStatusTitles() {
    const st = (id, map) => { const v = $(id); return v ? (map[v.textContent] || v.textContent) : ''; };
    const ws = $('hst-ws'), sn = $('hst-sentinel');
    if (ws) ws.title = `${tr('core_hst_conn')}: ${st('ws-status', { ONLINE: tr('core_hst_online'), OFFLINE: tr('core_hst_offline'), CONNECTING: tr('core_hst_connecting') })}`;
    if (sn) sn.title = `Sentinel: ${st('hud-sentinel', { LINKED: tr('core_hst_linked'), DISCONNECTED: tr('core_hst_disconnected'), OFF: tr('core_hst_off') })}`;
    // The word next to the dot: the state must not be told by the colour alone.
    const say = (el, txt) => { const l = el?.querySelector('.hst-lbl'); if (l && l.textContent !== txt) l.textContent = txt; };
    say(ws, st('ws-status', { ONLINE: tr('core_hst_s_online'), OFFLINE: tr('core_hst_s_offline'), CONNECTING: tr('core_hst_s_connecting') }));
    say(sn, 'Sentinel: ' + st('hud-sentinel', { LINKED: tr('core_hst_s_linked'), DISCONNECTED: tr('core_hst_s_disconnected'), OFF: tr('core_hst_s_off') }));
}
setInterval(_hudStatusTitles, 2000);
_hudStatusTitles();
document.addEventListener('alert:lang', _hudStatusTitles);

(function userMenu() {
    const btn = $('user-menu-btn'), menu = $('user-menu');
    if (!btn || !menu) return;
    const close = () => { menu.classList.add('hidden'); btn.setAttribute('aria-expanded', 'false'); };
    btn.addEventListener('click', e => {
        e.stopPropagation();
        if (!menu.classList.contains('hidden')) { close(); return; }
        // The header clips overflow (scan-line effect), so the menu is placed with fixed coordinates.
        const r = btn.getBoundingClientRect();
        menu.classList.remove('hidden');
        menu.style.top = (r.bottom + 6) + 'px';
        menu.style.left = Math.max(6, Math.min(r.right - menu.offsetWidth, window.innerWidth - menu.offsetWidth - 6)) + 'px';
        btn.setAttribute('aria-expanded', 'true');
        menu.querySelector('.hm-item')?.focus();
    });
    menu.addEventListener('click', e => { if (e.target.closest('.hm-item')) close(); });
    document.addEventListener('click', e => { if (!menu.contains(e.target)) close(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
})();
