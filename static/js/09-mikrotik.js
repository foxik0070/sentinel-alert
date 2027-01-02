// 09-mikrotik.js — MikroTik tab
// ================================================================
// MIKROTIK
// ================================================================
let _mtInterval = null;
let _mtActiveList = null;
let _mtData = null;

let _geoLoaded = false;

async function mtUpdate() {
    const section = $('mikrotik-section');
    if (!section || section.classList.contains('hidden')) return;
    if (!_geoLoaded) { _geoLoaded = true; geoLoadCountries(); }
    mtExceptions();
    try {
        const data = await fetch('/api/mikrotik/data').then(r => r.json());
        _mtData = data;

        $('mt-host').textContent = data.server || tr('svc_mt_not_configured');
        const statusEl = $('mt-status');
        const pull = data.push === false;       // no SSH: the router fetches its list, there are no rules to show
        ['filter', 'nat'].forEach(t => { $('mt-tab-' + t).style.display = pull ? 'none' : ''; });
        if (data.connected) {
            statusEl.textContent = tr(pull ? 'svc_mt_pull' : 'svc_mt_connected'); statusEl.style.color = 'var(--green)';
        } else {
            statusEl.textContent = data.last_error ? tr('svc_mt_error') : tr('svc_mt_connecting');
            statusEl.style.color = 'var(--red)';
        }
        const errCell = $('mt-error-cell');
        if (data.last_error) {
            $('mt-error-msg').textContent = data.last_error;
            errCell.style.display = '';
        } else {
            errCell.style.display = 'none';
        }

        const s = data.summary || {};
        $('mt-blocked-count').textContent  = s['blocked_ips'] || 0;
        const aegisN = (data.lists || []).filter(e => e.list === 'blocked_ips' && Blocked.aegisSource(e.comment)).length;
        $('mt-aegis-count').textContent = aegisN;
        $('mt-portscan-count').textContent = s['Port_Scanner'] || 0;
        $('mt-syn-count').textContent      = s['Syn_Flooder'] || 0;

        // Summary cards
        const sumEl = $('mt-summary');
        const listColors = { 'blocked_ips': 'var(--red)', 'Port_Scanner': 'var(--yellow)',
                             'Syn_Flooder': 'var(--purple)', 'spammers': 'var(--accent)' };
        sumEl.innerHTML = Object.entries(s)
            .sort((a, b) => b[1] - a[1])
            .map(([name, cnt]) => `
            <div class="mt-sum-card">
                <span class="lbl">${escape(name.replace('_',' '))}</span>
                <span class="val" style="color:${listColors[name]||'var(--fg)'}">${cnt}</span>
            </div>`).join('');

        // List tabs
        const lists = [...new Set((data.lists || []).map(e => e.list))];
        if (!_mtActiveList || !lists.includes(_mtActiveList)) _mtActiveList = lists[0] || null;
        $('mt-list-tabs').innerHTML = lists.map(l => `
            <button class="mt-list-tab${l === _mtActiveList ? ' active' : ''}"
                    ${_da('click', 'mtSetList', l)}>${escape(l.replace('_',' '))}</button>`).join('');

        mtRenderTable(data.lists || []);
        if (_mtMainTab === 'filter') mtRenderFilter(data.filter_rules || []);
        if (_mtMainTab === 'nat')    mtRenderNat(data.nat_rules || []);

        if (!_mtInterval) _mtInterval = setInterval(() => { if (tabShown('network')) mtUpdate(); }, 15000);
    } catch (e) {
        console.error('mtUpdate failed:', e);
    }
}

function mtSetList(list) {
    _mtActiveList = list;
    if (_mtData) mtRenderTable(_mtData.lists || []);
    document.querySelectorAll('.mt-list-tab').forEach(b => {
        b.classList.toggle('active', b.textContent.trim() === list.replace('_', ' '));
    });
}

function mtRenderTable(entries) {
    const filtered = _mtActiveList ? entries.filter(e => e.list === _mtActiveList) : entries;
    $('mt-list-tbody').innerHTML = filtered.map(e => `
        <tr>
            <td style="color:${Blocked.aegisSource(e.comment) ? 'var(--blue)' : 'var(--accent)'};font-weight:bold;">${escape(e.address)}</td>
            <td style="color:var(--muted);">${escape(e.list)}</td>
            <td style="color:var(--muted);font-size:12px;">${escape(e.creation_time)}</td>
            <td style="color:${e.timeout ? 'var(--yellow)' : 'var(--muted)'};">${escape(e.timeout || '∞')}</td>
            <td style="color:var(--muted);font-size:12px;">${Blocked.aegisSource(e.comment)
                ? `<span style="color:var(--blue);border:1px solid var(--blue);padding:0 4px;font-size:12px;letter-spacing:1px;"
                         title="${escape(e.comment)}">🛡 AEGIS</span> ${escape(Blocked.aegisSource(e.comment))}`
                : escape(e.comment || '')}</td>
            <td style="text-align:right;">
                ${e.list === 'blocked_ips' && !e.dynamic
                    ? `<button class="btn ghost" style="font-size:12px;padding:2px 6px;"
                               ${_da('click', 'mtUnblockIP', e.address, '$el')}>${tr('svc_mt_unblock')}</button>
                       <button class="btn ghost" style="font-size:12px;padding:2px 6px;"
                               ${_da('click', 'mtUnblockNever', e.address, '$el')}>${tr('svc_mt_never')}</button>`
                    : `<button class="btn ghost" style="font-size:12px;padding:2px 6px;"
                               ${_da('click', 'mtBlockFromList', e.address, '$el')}>${tr('svc_mt_block_plus')}</button>`}
            </td>
        </tr>`).join('') || `<tr><td colspan="6" class="empty">${tr('svc_mt_no_entries')}</td></tr>`;
}

async function mtBlockIP() {
    const ip      = ($('mt-block-ip').value || '').trim();
    const timeout = $('mt-block-timeout').value;
    const res     = $('mt-block-result');
    if (!ip) { res.textContent = tr('svc_mt_enter_ip'); res.style.color = 'var(--red)'; return; }
    res.textContent = tr('svc_mt_blocking'); res.style.color = 'var(--muted)';
    try {
        const r = await fetch('/api/mikrotik/block', {
            method: 'POST', headers: {'Content-Type':'application/json'},
            body: JSON.stringify({ ip, comment: 'sentinel-manual', timeout: timeout || '' })
        }).then(r => r.json());
        if (r.ok) {
            res.textContent = tr('svc_mt_blocked_ok', {ip}); res.style.color = 'var(--green)';
            $('mt-block-ip').value = '';
            setTimeout(mtUpdate, 1500);
        } else {
            res.textContent = `✗ ${r.error}`; res.style.color = 'var(--red)';
        }
    } catch (e) { res.textContent = `✗ ${e}`; res.style.color = 'var(--red)'; }
}

// One state for a block or unblock button: working, done, or refused with the reason
async function _mtAct(btn, url, body, failed) {
    const label = btn?.textContent;
    if (btn) { btn.disabled = true; btn.textContent = tr('svc_mt_working'); }
    const r = await fetch(url, { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(body) })
        .then(r => r.json()).catch(e => ({ ok: false, error: e.message }));
    if (btn) { btn.textContent = r.ok ? '✓' : label; btn.disabled = !!r.ok; }
    showToast({ title: r.ok ? tr('svc_mt_done') : tr('svc_mt_refused'),
                body: r.ok ? body.ip : `${body.ip}: ${failed ? tr(failed, {msg: r.error || '?'}) : r.error || '?'}`,
                color: r.ok ? 'var(--green)' : 'var(--red)', ttl: r.ok ? 6000 : 12000 });
    if (r.ok) setTimeout(mtUpdate, 1500);
    return r;
}

async function mtBlockFromList(ip, btn) {
    await _mtAct(btn instanceof Element ? btn : null, '/api/mikrotik/block', { ip, comment: 'sentinel-from-list', timeout: '1w' });
}

async function mtUnblockIP(ip, btn) {
    if (!await uiConfirm(tr('svc_mt_unblock_confirm', {ip}))) return;
    await _mtAct(btn, '/api/mikrotik/unblock', { ip }, 'svc_mt_unblock_failed');
}

async function mtUnblockNever(ip, btn) {
    if (!await uiConfirm(tr('svc_mt_never_confirm', {ip}))) return;
    await _mtAct(btn, '/api/mikrotik/unblock', { ip, never: true }, 'svc_mt_unblock_failed');
    mtExceptions();
}

// Addresses never blocked: those added here can be removed, those of the configuration are changed there
async function mtExceptions() {
    const box = $('mt-exceptions');
    if (!box) return;
    const d = await fetch('/api/mikrotik/exceptions').then(r => r.ok ? r.json() : null).catch(() => null);
    if (!d) return;
    const chip = 'border:1px solid var(--border);padding:1px 6px;font-family:monospace;';
    box.innerHTML = [
        ...d.added.map(ip => `<span style="${chip}">${escape(ip)} <button class="btn ghost" style="font-size:12px;padding:0 4px;"
            title="${tr('svc_mt_exc_remove')}" aria-label="${tr('svc_mt_exc_remove')}" ${_da('click', 'mtExceptionRemove', ip)}>✕</button></span>`),
        ...d.config.map(n => `<span style="${chip}color:var(--muted);" title="auto_block_ignore">${escape(n)}</span>`),
    ].join(' ') || `<span style="color:var(--muted);">${tr('svc_mt_exc_none')}</span>`;
}

async function mtExceptionRemove(ip) {
    if (!await uiConfirm(tr('svc_mt_exc_confirm', {ip}))) return;
    const r = await fetch('/api/mikrotik/exceptions/' + encodeURIComponent(ip), { method: 'DELETE' })
        .then(r => r.json()).catch(e => ({ error: e.message }));
    if (!r.ok) await uiAlert(r.error || '?');
    mtExceptions();
}

// MikroTik main tab switching (LISTS | FILTER | NAT)
let _mtMainTab = 'lists';

function mtSetMainTab(tab) {
    _mtMainTab = tab;
    ['lists','filter','nat'].forEach(t => {
        const pane = $('mt-pane-' + t);
        const btn  = $('mt-tab-' + t);
        if (pane) pane.style.display = t === tab ? '' : 'none';
        if (btn)  btn.classList.toggle('active', t === tab);
    });
    if (_mtData) {
        if (tab === 'filter') mtRenderFilter(_mtData.filter_rules || []);
        if (tab === 'nat')    mtRenderNat(_mtData.nat_rules || []);
    }
}

function _mtRuleMatch(r) {
    const parts = [];
    if (r.protocol)        parts.push(`proto:${r.protocol}`);
    if (r.src_address)     parts.push(`src:${r.src_address}`);
    if (r.dst_address)     parts.push(`dst:${r.dst_address}`);
    if (r.dst_port)        parts.push(`:${r.dst_port}`);
    if (r.src_port)        parts.push(`src-port:${r.src_port}`);
    if (r.in_interface)    parts.push(`in:${r.in_interface}`);
    if (r.out_interface)   parts.push(`out:${r.out_interface}`);
    if (r.src_address_list) parts.push(`src-list:${r.src_address_list}`);
    if (r.dst_address_list) parts.push(`dst-list:${r.dst_address_list}`);
    if (r.address_list)    parts.push(`list:${r.address_list}`);
    if (r.connection_state) parts.push(`state:${r.connection_state}`);
    return parts.join(' · ') || '—';
}

function _mtRuleTarget(r) {
    const parts = [];
    if (r.to_addresses) parts.push(r.to_addresses);
    if (r.to_ports)     parts.push(`:${r.to_ports}`);
    return parts.join(' ') || '—';
}

function _mtToggleBtn(type, r) {
    if (r.dynamic) return `<span style="font-size:12px;color:var(--muted);">${tr('svc_mt_dynamic')}</span>`;
    const enabled = !r.disabled;
    const color = enabled ? 'var(--green)' : 'var(--muted)';
    const label = enabled ? 'ON' : 'OFF';
    return `<button class="btn ghost" style="font-size:12px;padding:2px 8px;color:${color};border-color:${color};"
                    ${_da('click', 'mtToggleRule', type, r, !enabled)}>${label}</button>`;
}

function mtRenderFilter(rules) {
    const ACTION_COLOR = { accept:'var(--green)', drop:'var(--red)', reject:'var(--red)',
        'add-src-to-address-list':'var(--yellow)', jump:'var(--accent)',
        passthrough:'var(--muted)', fasttrack_connection:'#38bdf8' };
    $('mt-filter-tbody').innerHTML = rules.map(r => {
        const ac = ACTION_COLOR[r.action] || 'var(--fg)';
        const rowStyle = r.disabled ? 'opacity:0.4;' : '';
        return `<tr style="${rowStyle}">
            <td style="color:var(--muted);">${r.index}</td>
            <td style="color:#38bdf8;">${r.chain || '—'}</td>
            <td style="color:${ac};font-weight:bold;">${(r.action||'').replace(/_/g,'-')}</td>
            <td style="font-size:12px;color:var(--muted);">${escape(_mtRuleMatch(r))}</td>
            <td style="font-size:12px;color:var(--muted);font-style:italic;">${escape(r.comment||'')}</td>
            <td style="text-align:right;">${_mtToggleBtn('filter', r)}</td>
        </tr>`;
    }).join('') || `<tr><td colspan="6" class="empty">${tr('svc_mt_no_rules')}</td></tr>`;
}

function mtRenderNat(rules) {
    const ACTION_COLOR = { 'dst-nat':'var(--accent)', masquerade:'var(--yellow)',
        'src-nat':'#38bdf8', redirect:'var(--purple)' };
    $('mt-nat-tbody').innerHTML = rules.map(r => {
        const ac = ACTION_COLOR[r.action] || 'var(--fg)';
        const rowStyle = r.disabled ? 'opacity:0.4;' : '';
        return `<tr style="${rowStyle}">
            <td style="color:var(--muted);">${r.index}</td>
            <td style="color:#38bdf8;">${r.chain || '—'}</td>
            <td style="color:${ac};font-weight:bold;">${r.action || '—'}</td>
            <td style="font-size:12px;color:var(--muted);">${escape(_mtRuleMatch(r))}</td>
            <td style="font-size:12px;color:var(--accent);">${escape(_mtRuleTarget(r))}</td>
            <td style="font-size:12px;color:var(--muted);font-style:italic;">${escape(r.comment||'')}</td>
            <td style="text-align:right;">${_mtToggleBtn('nat', r)}</td>
        </tr>`;
    }).join('') || `<tr><td colspan="7" class="empty">${tr('svc_mt_no_rules')}</td></tr>`;
}

// Sentinel's own reasons come from mikrotik.toggle_rule in English; what the router or ssh says is shown as it is.
const _MT_REASONS = {
    'the rules on the router changed, look at the list again': 'svc_mt_toggle_moved',
    'the router did not change the rule': 'svc_mt_toggle_unchanged',
};

async function mtToggleRule(type, rule, enable) {
    const name = rule.comment || `${rule.chain || ''} ${rule.action || ''} #${rule.index}`;
    if (!await uiConfirm(tr(enable ? 'svc_mt_confirm_enable' : 'svc_mt_confirm_disable', {name}), {danger: true})) return;
    try {
        const r = await fetch('/api/mikrotik/rule/toggle', {
            method: 'POST', headers: {'Content-Type':'application/json'},
            body: JSON.stringify({ type, index: rule.index, enable, rule })
        }).then(r => r.json());
        if (!r.ok) await uiAlert(tr('svc_mt_toggle_failed', {msg: _MT_REASONS[r.error] ? tr(_MT_REASONS[r.error]) : r.error || ''}));
    } catch (e) { await uiAlert(tr('svc_mt_toggle_failed', {msg: e.message})); }
    await mtUpdate();
    if (_mtMainTab === 'filter') mtRenderFilter(_mtData?.filter_rules || []);
    if (_mtMainTab === 'nat')    mtRenderNat(_mtData?.nat_rules || []);
}


// ================================================================
// GEOIP BLOCK — blocking attackers from selected countries
// ================================================================
const _geoSelected = new Set();

async function geoLoadCountries() {
    const box = document.getElementById('geo-country-list');
    if (!box) return;
    let d;
    try { d = await fetch('/api/geoblock/preview?days=7').then(r => r.json()); }
    catch { return; }
    box.innerHTML = (d.top || []).map(c => {
        const on = _geoSelected.has(c.country);
        return `<button class="geo-chip${on ? ' on' : ''}" data-c="${escape(c.country)}"
            title="${tr('svc_geo_title_chip', {n: c.n, ips: c.ips})}">${escape(c.country)} <span style="opacity:.6">${c.ips}</span></button>`;
    }).join('') || `<span style="font-size:12px;color:var(--muted);">${tr('svc_geo_no_data')}</span>`;
    box.querySelectorAll('.geo-chip').forEach(btn => {
        btn.addEventListener('click', () => {
            const c = btn.dataset.c;
            if (_geoSelected.has(c)) { _geoSelected.delete(c); btn.classList.remove('on'); }
            else { _geoSelected.add(c); btn.classList.add('on'); }
            geoPreview();
        });
    });
    geoPreview();
}

async function geoPreview() {
    const el = document.getElementById('geo-preview');
    if (!el) return;
    if (!_geoSelected.size) { el.textContent = tr('svc_geo_pick'); return; }
    const q = encodeURIComponent([..._geoSelected].join(','));
    try {
        const d = await fetch(`/api/geoblock/preview?countries=${q}&days=7`).then(r => r.json());
        el.textContent = tr('svc_geo_preview', {ips: d.ips, attacks: d.attacks})
            + (d.ips > d.limit ? ` — ${tr('svc_geo_limited', {limit: d.limit, ips: d.ips})}` : '');
    } catch {}
}

async function geoApply() {
    if (!_geoSelected.size) return;
    const countries = [..._geoSelected];
    if (!await uiConfirm(tr('svc_geo_confirm', {countries: countries.join(', ')}))) return;
    const btn = document.getElementById('geo-apply-btn');
    if (btn) { btn.disabled = true; btn.textContent = '…'; }
    const r = await fetch('/api/geoblock/apply', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ countries, days: 7, limit: 200 }),
    }).then(x => x.json()).catch(() => ({ ok: false, error: tr('svc_geo_request_failed') }));
    if (btn) { btn.disabled = false; btn.textContent = tr('svc_geo_block_btn'); }
    showToast({
        title: r.ok ? tr('svc_geo_toast_ok') : tr('svc_geo_toast_fail'),
        body: r.ok ? tr(r.total > r.blocked ? 'svc_geo_blocked_of' : 'svc_geo_blocked',
                        {n: r.blocked, total: r.total, countries: countries.join(', ')}) : (r.error || '?'),
        color: r.ok ? 'var(--green)' : 'var(--red)',
    });
    if (r.ok) { _geoSelected.clear(); geoLoadCountries(); mtUpdate(); }
}

document.addEventListener('alert:lang', () => {
    mtUpdate();
    geoLoadCountries();
});
