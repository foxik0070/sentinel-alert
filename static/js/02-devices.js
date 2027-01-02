// 02-devices.js — LAN devices, device/vsw modals, active users, attack history, countries, log, utils
function _ipToNum(ip) {
    return (ip || '').split('.').reduce((n, o) => n * 256 + (parseInt(o) || 0), 0);
}

function renderDevices(list) {
    const now = Date.now();
    const newThreshold = 48 * 3600 * 1000;
    const devSettings = (_netSettings.devices || {});
    const vswitches = (_netSettings.virtual_switches || []);

    // Switch/router first, virtual (lxc/qemu) last, then by IP
    const _TYPE_PRI = { switch: 0, router: 0, ap: 0, lxc: 2, qemu: 2 };
    list = [...list].sort((a, b) => {
        const pa = _TYPE_PRI[(devSettings[a.mac] || {}).type] ?? 1;
        const pb = _TYPE_PRI[(devSettings[b.mac] || {}).type] ?? 1;
        return pa !== pb ? pa - pb : _ipToNum(a.ip) - _ipToNum(b.ip);
    });

    // Group by display name — multi-homed devices (eth+wifi, dual-NIC) appear as one row
    const _nameToGroup = new Map();
    const _groups = [];
    for (const d of list) {
        const name = (devSettings[d.mac] || {}).hostname || d.hostname;
        if (name && _nameToGroup.has(name)) {
            _groups[_nameToGroup.get(name)].push(d);
        } else {
            const idx = _groups.length;
            _groups.push([d]);
            if (name) _nameToGroup.set(name, idx);
        }
    }

    const onlineGroups = _groups.filter(g => g.some(d => d.is_online)).length;
    const totalGroups = _groups.length + vswitches.length;
    netCountEl.textContent = `${onlineGroups} / ${totalGroups}`;
    if (hudLan) hudLan.textContent = `${onlineGroups} / ${totalGroups}`;

    const vswHtml = vswitches.map(sw => `
        <div class="row dev clickable" data-vsw="${escape(sw.id)}" style="border-left:2px solid #38bdf8;">
            <span class="dot" style="background:#38bdf8;box-shadow:0 0 4px #38bdf8;"></span>
            <div style="flex:1;min-width:0;">
                <div style="display:flex;justify-content:space-between;">
                    <span class="name">${escape(sw.hostname)} <span style="color:#38bdf8;font-size:12px;font-weight:700;">[SW]</span></span>
                    <span class="meta">${sw.ports}p</span>
                </div>
                <div class="ip">${tr('globe_dev_vswitch_line', {ports: sw.ports})}</div>
            </div>
        </div>`).join('');

    const _BADGE = { router:'#38bdf8', ap:'#38bdf8', switch:'#38bdf8', lxc:'#a855f7', qemu:'#60a5fa', nas:'#ffe83b', mobile:'#86efac', tv:'#fb923c', printer:'#f97316', server:'#22c55e', rpi:'#ef4444', other:'#ea580c', iot:'#06b6d4', pc:'#94a3b8', network:'#166534' };

    const devHtml = _groups.length ? _groups.map(group => {
        const primary = group.find(d => d.is_online) || group[0];
        const cfg = devSettings[primary.mac] || {};
        const displayName = cfg.hostname || primary.hostname;
        const isOnline = group.some(d => d.is_online);
        const typeBadge = _BADGE[cfg.type] ? ` <span style="color:${_BADGE[cfg.type]};font-size:12px;font-weight:700;">[${cfg.type.toUpperCase()}]</span>` : '';
        const vizDot = cfg.visualize ? ` <span style="color:var(--accent);font-size:12px;" title="${tr('globe_dev_visualize_title')}">◉</span>` : '';
        const ipList = group.length > 1 ? group.map(d => escape(d.ip)).join(' / ') : escape(primary.ip);
        const label = displayName
            ? `${escape(displayName)}${typeBadge}${vizDot} <span style="color:var(--muted);font-size:12px;">[${ipList}]</span>`
            : ipList;
        const seen = group.reduce((best, d) => (!best || (d.last_seen && d.last_seen > best)) ? d.last_seen : best, null);
        const allPorts = [...new Set(group.flatMap(d => (d.ports || '').split(',').filter(Boolean)))].sort((a,b)=>+a-+b);
        const ports = allPorts.map(p => {
            const cls = ({22:'ssh',80:'web',443:'web',8080:'web',3306:'db',5432:'db',6379:'db'}[+p]) || '';
            return `<span class="port ${cls}">${p}</span>`;
        }).join('');
        const notifyNew = cfg.notify_new !== false;
        const known = group.every(d => (devSettings[d.mac] || {}).known);
        const isNew = notifyNew && !known && primary.first_seen &&
                      (now - new Date(primary.first_seen).getTime()) < newThreshold;
        const newBadge = isNew ? ` <span class="badge-new">(${tr('globe_dev_new_badge')})</span>
            <button type="button" class="dev-known-btn" data-macs="${escape(group.map(d => d.mac).join(','))}" title="${tr('globe_dev_known_title')}">${tr('globe_dev_known')}</button>` : '';
        return `
        <div class="row dev clickable ${isOnline ? '' : 'offline'}" data-mac="${escape(primary.mac)}">
            <span class="dot ${isOnline ? 'on' : 'off'}"></span>
            <div style="flex:1;min-width:0;">
                <div style="display:flex;justify-content:space-between;">
                    <span class="name">${label}${newBadge}</span>
                    <span class="meta">${seen ? timeAgo(seen) : '—'}</span>
                </div>
                <div class="ip">${escape(primary.vendor || primary.ip)}</div>
                ${ports ? `<div class="ports">${ports}</div>` : ''}
            </div>
        </div>`;
    }).join('') : emptyState('devices');

    netListEl.innerHTML = devHtml + vswHtml;

    netListEl.querySelectorAll('.dev[data-vsw]').forEach(row => {
        row.addEventListener('click', () => openVswModal(row.dataset.vsw));
    });
    netListEl.querySelectorAll('.dev[data-mac]').forEach(row => {
        row.addEventListener('click', () => openDeviceModal(row.dataset.mac));
    });
    netListEl.querySelectorAll('.dev-known-btn').forEach(btn => {
        btn.addEventListener('click', ev => { ev.stopPropagation(); markDevicesKnown(btn.dataset.macs.split(',')); });
    });
}

// "Known" = the owner confirmed this device; saved on the server, so the NEW badge stays off everywhere.
async function markDevicesKnown(macs) {
    await Promise.all(macs.map(mac => fetch('/api/network/settings', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mac, known: true }),
    })));
    _netSettings = await fetch('/api/network/settings').then(r => r.json()).catch(() => _netSettings);
    const list = await fetch('/api/devices').then(r => r.json()).catch(() => null);
    if (list) renderDevices(list);
    showToast({ title: tr('globe_dev_known_done'), ttl: 2500 });
}

let _allDevices = [];    // cache for parent selector
let _attackHistory = []; // combined fail2ban + proxy attacks, last 24h
let _ipCounts = new Map(); // ip → total attack count across _attackHistory

// A bar of the last 30 days: filled where the device was online
async function _devicePresence(mac) {
    const p = await fetch(`/api/device/${encodeURIComponent(mac)}/presence`).then(r => r.ok ? r.json() : null).catch(() => null);
    const box = document.getElementById('dd-presence');
    if (!p || !box) return;
    const from = Date.parse(p.since), len = Date.parse(p.until) - from;
    let on = 0;
    const bars = p.spans.map(([a, b]) => {
        const x = Date.parse(a) - from, w = Date.parse(b || p.until) - Date.parse(a);
        on += w;
        const title = `${new Date(a).toLocaleString()} – ${b ? new Date(b).toLocaleString() : tr('globe_dev_now')}`;
        return `<span title="${escape(title)}" style="position:absolute;top:0;bottom:0;left:${x / len * 100}%;width:${Math.max(0.3, w / len * 100)}%;background:var(--green);"></span>`;
    }).join('');
    const label = tr('globe_dev_presence', { pct: Math.round(on / len * 100) });
    box.innerHTML = `<div style="margin-bottom:3px;">${escape(label)}</div>
        <div role="img" aria-label="${escape(label)}" style="position:relative;height:10px;background:var(--input-bg);border:1px solid var(--border);">${bars}</div>`;
}

async function openDeviceModal(mac) {
    const [d, netCfg] = await Promise.all([
        fetch(`/api/device/${encodeURIComponent(mac)}`).then(r => r.ok ? r.json() : null),
        fetch('/api/network/settings').then(r => r.json()),
    ]);
    if (!d) return;

    _allDevices = await fetch('/api/devices').then(r => r.json()).catch(() => []);

    const modal  = document.getElementById('detail-modal');
    const cfg    = (netCfg.devices || {})[mac] || {};
    const devType       = cfg.type           || '';
    const parentMac     = cfg.parent_mac     || '';
    const parentPort    = cfg.parent_port    || '';
    const connType      = cfg.connection_type || 'ethernet';
    const visualize     = cfg.visualize      === true;

    const effectiveName = cfg.hostname || d.hostname || d.ip;
    document.getElementById('detail-title').textContent = '◤ ' + effectiveName;

    // Parent selector: real devices + virtual switches
    const parentOpts = [
        ..._allDevices.filter(x => x.mac !== mac).map(x => {
            const n = ((netCfg.devices || {})[x.mac] || {}).hostname || x.hostname || x.ip;
            return `<option value="${escape(x.mac)}" ${x.mac === parentMac ? 'selected' : ''}>${escape(n)} [${escape(x.ip)}]</option>`;
        }),
        ...(_netSettings.virtual_switches || []).map(s =>
            `<option value="vsw:${escape(s.id)}" ${'vsw:'+s.id === parentMac ? 'selected' : ''}>${escape(s.hostname)} [SW]</option>`)
    ].join('');

    document.getElementById('detail-body').innerHTML = `
        <div style="margin-bottom:10px;">
            <div style="font-size:12px;letter-spacing:1px;color:var(--muted);margin-bottom:3px;">${tr('globe_dev_hostname')}</div>
            <input type="text" id="dd-hostname" value="${escape(cfg.hostname || d.hostname || '')}"
                placeholder="${escape(d.ip)}"
                style="width:100%;padding:5px 8px;background:var(--input-bg);color:var(--fg);border:1px solid var(--border-2);font-family:inherit;font-size:12px;outline:none;">
        </div>
        <div style="display:grid;grid-template-columns:90px 1fr;gap:3px 10px;padding:4px 0;font-size:12px;margin-bottom:10px;color:var(--muted);">
            <span>IP</span><span style="color:var(--fg)">${escape(d.ip)}</span>
            <span>MAC</span><span style="color:var(--fg)">${escape(d.mac)}</span>
            <span>${tr('globe_dev_vendor')}</span><span style="color:var(--fg)">${escape(d.vendor||'—')}</span>
            <span>${tr('globe_dev_status')}</span><span style="color:${d.is_online?'var(--green)':'#555'}">${d.is_online?'ONLINE':'OFFLINE'}</span>
            <span>${tr('globe_dev_first_seen')}</span><span style="color:var(--fg)">${escape(d.first_seen||'—')}</span>
            <span>${tr('globe_dev_ports')}</span><span style="color:var(--fg)">${escape(d.ports||tr('globe_dev_none_lc'))}</span>
        </div>

        <div id="dd-presence" style="margin-bottom:10px;font-size:12px;color:var(--muted);"></div>

        <div style="border-top:1px solid var(--border);padding-top:10px;display:flex;flex-direction:column;gap:8px;">
            <div style="font-size:12px;font-weight:800;letter-spacing:0.5px;color:var(--muted);">${tr('globe_dev_type_title')}</div>
            <div id="dd-type-grp" data-value="${devType}"
                style="display:grid;grid-template-columns:repeat(5,1fr);gap:2px;">
                ${[['',tr('globe_dev_type_none'),'#cfe7ec','#0e2228'],['router','ROUTER','#38bdf8','#001830'],['ap','AP','#38bdf8','#001830'],['switch','SWITCH','#38bdf8','#001830'],['lxc','LXC','#a855f7','#1a0030'],['qemu','QEMU','#60a5fa','#00101a'],['nas','NAS','#ffe83b','#1a1500'],['mobile','MOBILE','#86efac','#001a08'],['tv','TV','#fb923c','#1a0800'],['printer',tr('globe_dev_type_print'),'#f97316','#150800'],['server','SERVER','#22c55e','#001508'],['rpi','RPI','#ef4444','#1a0000'],['other',tr('globe_dev_type_other'),'#ea580c','#120400'],['iot','IoT','#06b6d4','#001a1f'],['pc','PC','#94a3b8','#0d1117']].map(([val,lbl,col,bg]) =>
                    `<button data-val="${val}" style="padding:4px 2px;font-size:12px;border:1px solid var(--border);font-family:inherit;cursor:pointer;letter-spacing:0.5px;transition:background .15s,color .15s;background:${devType===val?bg:'var(--input-bg)'};color:${devType===val?col:'var(--muted)'};">${lbl}</button>`
                ).join('')}
            </div>
            <label style="font-size:12px;color:var(--muted);display:flex;flex-direction:column;gap:3px;">${tr('globe_dev_parent')}
                <select id="dd-parent" style="background:var(--input-bg);border:1px solid var(--border);color:var(--fg);padding:4px 6px;font-family:inherit;font-size:12px;">
                    <option value="">${tr('globe_dev_parent_none')}</option>
                    ${parentOpts}
                </select>
            </label>
            <label style="font-size:12px;color:var(--muted);display:flex;flex-direction:column;gap:3px;">${tr('globe_dev_parent_port')}
                <input type="text" id="dd-port" value="${escape(String(parentPort))}"
                    style="background:var(--input-bg);border:1px solid var(--border);color:var(--fg);padding:4px 6px;font-family:inherit;font-size:12px;width:80px;">
            </label>

            <div style="font-size:12px;font-weight:800;letter-spacing:0.5px;color:var(--muted);margin-top:4px;">${tr('globe_dev_conn_title')}</div>
            <div id="dd-conn-grp" data-value="${connType}" style="display:flex;gap:2px;">
                <button data-val="ethernet" style="flex:1;padding:4px;font-size:12px;border:1px solid var(--border);font-family:inherit;cursor:pointer;letter-spacing:1px;transition:background .15s,color .15s;background:${connType==='ethernet'?'#0a1418':'var(--input-bg)'};color:${connType==='ethernet'?'#2dffa1':'var(--muted)'};">ETHERNET</button>
                <button data-val="wifi" style="flex:1;padding:4px;font-size:12px;border:1px solid var(--border);font-family:inherit;cursor:pointer;letter-spacing:1px;transition:background .15s,color .15s;background:${connType==='wifi'?'#00183a':'var(--input-bg)'};color:${connType==='wifi'?'#38bdf8':'var(--muted)'};">WiFi</button>
                <button data-val="virtual" style="flex:1;padding:4px;font-size:12px;border:1px solid var(--border);font-family:inherit;cursor:pointer;letter-spacing:1px;transition:background .15s,color .15s;background:${connType==='virtual'?'#1a0d00':'var(--input-bg)'};color:${connType==='virtual'?'#fb923c':'var(--muted)'};">${tr('globe_dev_conn_virt')}</button>
            </div>

            <div id="dd-isp-row" style="display:${devType==='router'?'flex':'none'};align-items:center;justify-content:space-between;font-size:12px;margin-top:6px;">
                <span style="color:#ffe83b;font-weight:700;">&#9733; ${tr('globe_dev_isp_gw')}</span>
                <label class="fsc-toggle"><input type="checkbox" id="dd-isp" ${cfg.is_isp?'checked':''}><span class="fsc-toggle-slider"></span></label>
            </div>

            <div style="font-size:12px;font-weight:800;letter-spacing:0.5px;color:var(--muted);margin-top:4px;">${tr('globe_dev_display')}</div>
            <div style="display:flex;align-items:center;justify-content:space-between;font-size:12px;">
                <span>${tr('globe_dev_visualize_title')}</span>
                <label class="fsc-toggle"><input type="checkbox" id="dd-viz" ${visualize?'checked':''}><span class="fsc-toggle-slider"></span></label>
            </div>

            <div style="font-size:12px;font-weight:800;letter-spacing:0.5px;color:var(--muted);margin-top:4px;">${tr('globe_dev_alerts')}</div>
            <div style="display:flex;align-items:center;justify-content:space-between;font-size:12px;">
                <span>${tr('globe_dev_connected')}</span>
                <label class="fsc-toggle"><input type="checkbox" id="dd-nc" ${cfg.notify_connect!==false?'checked':''}><span class="fsc-toggle-slider"></span></label>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;font-size:12px;">
                <span>${tr('globe_dev_disconnected')}</span>
                <label class="fsc-toggle"><input type="checkbox" id="dd-nd" ${cfg.notify_disconnect!==false?'checked':''}><span class="fsc-toggle-slider"></span></label>
            </div>
            <div style="display:flex;align-items:center;justify-content:space-between;font-size:12px;">
                <span>${tr('globe_dev_new_device')}</span>
                <label class="fsc-toggle"><input type="checkbox" id="dd-nn" ${cfg.notify_new!==false?'checked':''}><span class="fsc-toggle-slider"></span></label>
            </div>
        </div>`;

    _devicePresence(mac);

    // Type button selection handler (generalized)
    const _TYPE_COLORS = { '':['#0e2228','#cfe7ec'], router:['#001830','#38bdf8'], ap:['#001830','#38bdf8'], switch:['#001830','#38bdf8'], lxc:['#1a0030','#a855f7'], qemu:['#00101a','#60a5fa'], nas:['#1a1500','#ffe83b'], mobile:['#001a08','#86efac'], tv:['#1a0800','#fb923c'], printer:['#150800','#f97316'], server:['#001508','#22c55e'], rpi:['#1a0000','#ef4444'], other:['#120400','#ea580c'], iot:['#001a1f','#06b6d4'], pc:['#0d1117','#94a3b8'], network:['#001a0a','#166534'] };
    const typeGrp = document.getElementById('dd-type-grp');
    typeGrp.querySelectorAll('button').forEach(btn => {
        btn.addEventListener('click', () => {
            const val = btn.dataset.val;
            typeGrp.dataset.value = val;
            typeGrp.querySelectorAll('button').forEach(b => {
                const sel = b.dataset.val === val;
                const [bg, col] = _TYPE_COLORS[b.dataset.val] || ['var(--input-bg)','var(--muted)'];
                b.style.background = sel ? bg : 'var(--input-bg)';
                b.style.color = sel ? col : 'var(--muted)';
            });
            const ispRow = document.getElementById('dd-isp-row');
            if (ispRow) ispRow.style.display = val === 'router' ? 'flex' : 'none';
        });
    });

    // Connection type toggle (ethernet / wifi / virtual)
    const _CONN_STYLE = { ethernet: ['#0a1418','#2dffa1'], wifi: ['#00183a','#38bdf8'], virtual: ['#1a0d00','#fb923c'] };
    const connGrp = document.getElementById('dd-conn-grp');
    if (connGrp) {
        // The AP is found by device type (net settings), not by a hardcoded IP
        const _dev = _netSettings.devices || {};
        const wifiApMac = (Object.keys(_dev).find(mac => (_dev[mac] || {}).type === 'ap')) || '';
        connGrp.querySelectorAll('button').forEach(btn => {
            btn.addEventListener('click', () => {
                const val = btn.dataset.val;
                connGrp.dataset.value = val;
                connGrp.querySelectorAll('button').forEach(b => {
                    const sel = b.dataset.val === val;
                    const [bg, col] = _CONN_STYLE[b.dataset.val] || ['var(--input-bg)','var(--muted)'];
                    b.style.background = sel ? bg : 'var(--input-bg)';
                    b.style.color = sel ? col : 'var(--muted)';
                });
                if (val === 'wifi' && wifiApMac) {
                    const parentSel = document.getElementById('dd-parent');
                    if (parentSel && !parentSel.value) parentSel.value = wifiApMac;
                }
            });
        });
    }

    const actionsDiv = document.getElementById('detail-actions');
    actionsDiv.innerHTML = '';

    const saveBtn = document.createElement('button');
    saveBtn.className = 'btn primary';
    saveBtn.textContent = tr('globe_dev_save');
    saveBtn.addEventListener('click', async () => {
        await fetch('/api/network/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                mac,
                hostname:          document.getElementById('dd-hostname').value.trim(),
                type:              document.getElementById('dd-type-grp').dataset.value,
                parent_mac:        document.getElementById('dd-parent').value,
                parent_port:       document.getElementById('dd-port').value,
                connection_type:   document.getElementById('dd-conn-grp')?.dataset.value || 'ethernet',
                visualize:         document.getElementById('dd-viz').checked,
                notify_connect:    document.getElementById('dd-nc').checked,
                notify_disconnect: document.getElementById('dd-nd').checked,
                notify_new:        document.getElementById('dd-nn').checked,
                is_isp:            !!(document.getElementById('dd-isp')?.checked),
            })
        });
        _netSettings = await fetch('/api/network/settings').then(r => r.json()).catch(() => _netSettings);
        saveBtn.textContent = tr('globe_dev_saved');
        setTimeout(() => { saveBtn.textContent = tr('globe_dev_save'); }, 1500);
        fetch('/api/devices').then(r => r.json()).then(renderDevices);
        if (_netInitDone) { _netSyncNodeTypes(); _netSyncIspCloud(); netRender(); }
    });

    const deleteBtn = document.createElement('button');
    deleteBtn.className = 'btn danger';
    deleteBtn.textContent = tr('globe_dev_delete');
    deleteBtn.style.cssText = 'color:var(--red);border-color:var(--red);margin-right:auto;';
    deleteBtn.addEventListener('click', async () => {
        if (!await uiConfirm(tr('globe_dev_delete_confirm', {ip: d.ip, mac}))) return;
        await fetch(`/api/device/${encodeURIComponent(mac)}`, { method: 'DELETE' });
        // Remove from topo
        _netData.nodes = _netData.nodes.filter(n => n.mac !== mac);
        _netData.links = _netData.links.filter(l => {
            const s = typeof l.source === 'object' ? l.source.id : l.source;
            const t = typeof l.target === 'object' ? l.target.id : l.target;
            return s !== `h-${mac}` && t !== `h-${mac}`;
        });
        fetch('/api/topo-data', { method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify(_topoForSave()) }).catch(() => {});
        modal.classList.add('hidden');
        _netSettings = await fetch('/api/network/settings').then(r => r.json()).catch(() => _netSettings);
        fetch('/api/devices').then(r => r.json()).then(renderDevices);
        if (_netInitDone) netRender();
    });

    const copyIpBtn = document.createElement('button');
    copyIpBtn.className = 'btn';
    copyIpBtn.textContent = tr('globe_dev_copy_ip');
    copyIpBtn.addEventListener('click', () => navigator.clipboard.writeText(d.ip));

    const closeBtn = document.createElement('button');
    closeBtn.className = 'btn ghost';
    closeBtn.textContent = tr('globe_dev_close');
    closeBtn.addEventListener('click', () => modal.classList.add('hidden'));

    actionsDiv.appendChild(deleteBtn);
    actionsDiv.appendChild(saveBtn);
    actionsDiv.appendChild(copyIpBtn);
    actionsDiv.appendChild(closeBtn);
    modal.classList.remove('hidden');
}

// Virtual switch modal
let _vswEditing = null;
async function openVswModal(swId) {
    _vswEditing = swId || null;
    const sw = swId ? (_netSettings.virtual_switches || []).find(s => s.id === swId) : null;
    document.getElementById('vsw-hostname').value = sw ? sw.hostname : '';
    document.getElementById('vsw-ports').value = sw ? sw.ports : 8;
    document.getElementById('vsw-del').style.display = swId ? '' : 'none';
    // Ensure device list is loaded
    if (!_allDevices.length) {
        _allDevices = await fetch('/api/devices').then(r => r.json()).catch(() => []);
    }
    // Populate parent select
    const parentSel = document.getElementById('vsw-parent');
    const curParent = sw ? (sw.parent_mac || '') : '';
    const devCfgs = (_netSettings.devices || {});
    const physOpts = _allDevices.map(x => {
        const n = (devCfgs[x.mac] || {}).hostname || x.hostname || x.ip;
        return `<option value="${escape(x.mac)}" ${x.mac === curParent ? 'selected' : ''}>${escape(n)} [${escape(x.ip)}]</option>`;
    }).join('');
    const vswOpts = (_netSettings.virtual_switches || [])
        .filter(s => s.id !== swId)
        .map(s => `<option value="vsw:${escape(s.id)}" ${'vsw:'+s.id === curParent ? 'selected' : ''}>${escape(s.hostname)} [SW]</option>`)
        .join('');
    parentSel.innerHTML = `<option value="">${tr('globe_dev_parent_none')}</option>${physOpts}${vswOpts}`;
    document.getElementById('vsw-modal').classList.remove('hidden');
}
document.getElementById('add-switch-btn').addEventListener('click', () => openVswModal(null));
document.getElementById('vsw-save').addEventListener('click', async () => {
    const hostname = document.getElementById('vsw-hostname').value.trim();
    if (!hostname) { await uiAlert(tr('globe_dev_hostname_required')); return; }
    const payload = {
        id: _vswEditing || undefined,
        hostname,
        ports: parseInt(document.getElementById('vsw-ports').value) || 8,
        parent_mac: document.getElementById('vsw-parent')?.value || '',
    };
    await fetch('/api/virtual-switch', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    _netSettings = await fetch('/api/network/settings').then(r => r.json()).catch(() => _netSettings);
    document.getElementById('vsw-modal').classList.add('hidden');
    fetch('/api/devices').then(r => r.json()).then(renderDevices);
});
document.getElementById('vsw-del').addEventListener('click', async () => {
    if (!_vswEditing || !await uiConfirm(tr('globe_dev_vsw_delete'))) return;
    await fetch(`/api/virtual-switch/${encodeURIComponent(_vswEditing)}`, { method: 'DELETE' });
    _netSettings = await fetch('/api/network/settings').then(r => r.json()).catch(() => _netSettings);
    document.getElementById('vsw-modal').classList.add('hidden');
    fetch('/api/devices').then(r => r.json()).then(renderDevices);
});
document.getElementById('vsw-modal').addEventListener('click', e => {
    if (e.target === document.getElementById('vsw-modal')) document.getElementById('vsw-modal').classList.add('hidden');
});

// ── Work mode ─────────────────────────────────────────────────────────────
let _workMode = false;
let _globeInitialized = false; // prevent loadStatic from resetting camera on periodic refresh

// Cluster colours. FIXED ORDER, not cycled — another cluster would get someone
// else's colour. The values are checked by a validator against the dark background
// #06121a (CVD ΔE 8.4, contrast of all >= 3:1); do not invent new ones by eye.
// The cluster order is in the instance config ([mode] cluster_order), filled by loadStatic.
let CLUSTER_ORDER = [];
const CLUSTER_COLORS = ['#3987e5', '#d95926', '#199e70', '#c98500', '#d55181', '#9085e9'];
const CLUSTER_OTHER = '#6e7e80';

function clusterColor(name) {
    const i = CLUSTER_ORDER.indexOf(String(name || '').toLowerCase());
    return i >= 0 ? CLUSTER_COLORS[i] : CLUSTER_OTHER;
}

function clusterLabel(name) {
    return (name && String(name).trim()) ? String(name) : tr('globe_cluster_other');
}

let _lastActiveUsers = null;
function renderActiveUsers(users) {
    _lastActiveUsers = users;
    const el = $('users-list');
    const countEl = $('users-count');
    if (!el) return;
    if (countEl) countEl.textContent = users.length;
    if (!users.length) { el.innerHTML = emptyState('users'); return; }

    // Group by cluster. Order: known clusters by CLUSTER_ORDER,
    // the rest alphabetically — so the groups do not jump around between refreshes.
    const groups = new Map();
    users.forEach(u => {
        const key = clusterLabel(u.cluster).toLowerCase();
        if (!groups.has(key)) groups.set(key, []);
        groups.get(key).push(u);
    });
    const keys = [...groups.keys()].sort((a, b) => {
        const ia = CLUSTER_ORDER.indexOf(a), ib = CLUSTER_ORDER.indexOf(b);
        if (ia >= 0 && ib >= 0) return ia - ib;
        if (ia >= 0) return -1;
        if (ib >= 0) return 1;
        return a.localeCompare(b);
    });

    el.innerHTML = keys.map(key => {
        const list = groups.get(key);
        const col = clusterColor(key);
        const head = `
            <div class="user-cluster-head">
                <span class="user-cluster-dot" style="background:${col};"></span>
                <span style="color:${col};">${escape(key.toUpperCase())}</span>
                <span class="user-cluster-count">${list.length}</span>
            </div>`;
        const rows = list.map(u => `
            <div class="row ban clickable" style="border-left:3px solid ${col};"
                  data-lat="${u.lat}" data-lon="${u.lon}"
                  data-ip="${escape(u.ip)}" data-country="${escape(u.country)}"
                  data-isp="${escape(u.isp)}" data-user="${escape(u.username)}" data-node="${escape(u.node)}">
                <span class="port" style="min-width:48px;background:#06121a;color:${col};">${escape(u.username)}</span>
                <div style="flex:1;min-width:0;padding-left:4px;">
                    <div style="display:flex;justify-content:space-between;">
                        <span class="ip">${escape(u.ip)}</span>
                        <span class="meta" style="color:var(--muted);font-size:12px;">${escape(u.node)}</span>
                    </div>
                    <div style="color:var(--muted);font-size:12px;">${escape(u.country)}</div>
                </div>
            </div>`).join('');
        return head + rows;
    }).join('');

    el.querySelectorAll('.ban.clickable').forEach(row => {
        row.addEventListener('click', () => {
            const lat = parseFloat(row.dataset.lat);
            const lon = parseFloat(row.dataset.lon);
            if (lat && lon) centerGlobeOn(lat, lon);
        });
    });
}

async function fetchActiveUsers() {
    // The periodic call also ran for logged-out users (public globe) — the endpoint is
    // behind login and returned 401 every 30 s.
    if (typeof _isAuthenticated !== 'undefined' && !_isAuthenticated) return;
    try {
        const users = await fetch('/api/active_users').then(r => r.json());
        users.sort((a, b) => (b.timestamp || '') > (a.timestamp || '') ? 1 : -1);
        // Arc objects are reused per session: globe.gl keys arcs by object, so new
        // objects every 30 s restarted the animation and the arcs blinked or vanished.
        const prev = new Map(userArcs.map(a => [a._key, a]));
        userArcs.length = 0;
        userPoints.length = 0;
        users.forEach((u, i) => {
            if (!u.lat && !u.lon) return; // show in panel but no arc without coordinates
            const colorBase = clusterColor(u.cluster);
            const key = `${u.username}|${u.ip}|${u.node}`;
            const arc = prev.get(key) || { _key: key, phase: Math.random() };
            userArcs.push(Object.assign(arc, {
                startLat: u.lat, startLng: u.lon, endLat: HOME.lat, endLng: HOME.lon,
                srcLat: u.lat, srcLng: u.lon,
                color: [colorBase, colorBase], stroke: 0.4, dashLen: 0.3, dashGap: 0.7, animMs: 1400,
                src_ip: u.ip, country: u.country, isp: u.isp, dst_port: 22,
                protocol: 'who', username: u.username, node: u.node, cluster: u.cluster,
            }));
            userPoints.push({
                lat: u.lat, lon: u.lon, color: colorBase,
                radius: 0.4, alt: 0.01, protocol: 'who',
                username: u.username, node: u.node, ip: u.ip, country: u.country,
                cluster: u.cluster,
            });
        });
        renderActiveUsers(users);
        if (!_globePaused) _globeFlush();
    } catch {}
}
setInterval(() => { if (!document.hidden) fetchActiveUsers(); }, 30000);

// ── Attack history ─────────────────────────────────────────────────────────
const _ATTACK_HIST_MAX_S = 24 * 3600;

const _knownBadIPs = new Set(); // IPs flagged by the threat-intel feed

const _histKey = e => `${e.ts || e.timestamp || ''}|${e.src_ip || e.ip}|${e.protocol || 'fail2ban'}`;

// The periodic refresh brings the same bans again: only those not in the history yet are added.
function pushNewBans(bans) {
    const known = new Set(_attackHistory.map(_histKey));
    bans.filter(b => !known.has(_histKey(b))).forEach(b => pushAttackHistory(b));
}

function pushAttackHistory(entry) {
    const ts = entry.ts || entry.timestamp || null;
    const src_ip = entry.src_ip || entry.ip || '?';
    if (!src_ip || src_ip === '?') return;
    if (entry.known_bad) _knownBadIPs.add(src_ip);
    if (ts && new Date(ts).getTime() < Date.now() - _ATTACK_HIST_MAX_S * 1000) return;
    _attackHistory.unshift({
        ts, src_ip,
        country:  entry.country  || '?',
        isp:      entry.isp      || '—',
        dst_port: entry.dst_port || 22,
        protocol: entry.protocol || 'fail2ban',
        lat: entry.lat || 0,
        lon: entry.lon || 0,
        known_bad: !!entry.known_bad,
    });
    _ipCounts.set(src_ip, (_ipCounts.get(src_ip) || 0) + 1);
    // Prune to 24h
    if (ts) {
        const cutoff = Date.now() - _ATTACK_HIST_MAX_S * 1000;
        _attackHistory = _attackHistory.filter(e => !e.ts || new Date(e.ts).getTime() >= cutoff);
    } else if (_attackHistory.length > 200) {
        _attackHistory.length = 200;
    }
    if (!_histPaused) _scheduleHistRender();
}

// Debounce — during an event burst max 1 render / 250 ms
let _histRenderTimer = null;
function _scheduleHistRender() {
    if (_histRenderTimer) return;
    _histRenderTimer = setTimeout(() => {
        _histRenderTimer = null;
        renderAttackHistory();
        attackStatsUpdate();
    }, 250);
}

function _attackHistClick(row) {
    const lat = parseFloat(row.dataset.lat);
    const lon = parseFloat(row.dataset.lon);
    if (lat && lon) centerGlobeOn(lat, lon);
    card.classList.add('hot');
    acIp.textContent      = row.dataset.ip;
    acCountry.textContent = unescape(row.dataset.country);
    acIsp.textContent     = unescape(row.dataset.isp);
    acVec.textContent     = `:${row.dataset.port}/${row.dataset.protocol.toUpperCase()}`;
    clearTimeout(pushAttack._t);
    pushAttack._t = setTimeout(() => card.classList.remove('hot'), 10000);
}

function _fmtLocalTs(ts) {
    if (!ts) return { time: '—', date: '' };
    const d = new Date(ts);
    if (isNaN(d)) return { time: '—', date: '' };
    return {
        time: d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false }),
        date: d.toLocaleDateString([], { month: '2-digit', day: '2-digit' }),
    };
}

let _attackHistFilter = 'all';

// History grouped by source address: one row per IP (count, protocols, first/last seen,
// block state), expandable to its individual attacks. Search matches IP, country and ISP.
const _HIST_PROTO_LABEL = { fail2ban: 'F2B', ssh: 'SSH', http: 'HTTP', https: 'HTTPS',
                            ftp: 'FTP', telnet: 'TELNET', smtp: 'SMTP', rdp: 'RDP', smb: 'SMB', vnc: 'VNC', mysql: 'MYSQL', redis: 'REDIS', minecraft: 'MC', webhook: 'WH' };
const _histOpen = new Set();
let _histQuery = '';

function _histProtoOptions() {
    const sel = document.getElementById('hist-proto');
    if (!sel) return;
    const present = new Set(_attackHistory.map(a => a.protocol || 'fail2ban'));
    present.add(_attackHistFilter);
    const opts = ['all', ...[...present].filter(p => p !== 'all').sort()];
    const sig = opts.join(',') + currentLang;
    if (sel.dataset.sig !== sig) {
        sel.innerHTML = opts.map(p => `<option value="${escape(p)}">${p === 'all' ? tr('core_hist_all') : escape(_HIST_PROTO_LABEL[p] || p.toUpperCase())}</option>`).join('');
        sel.dataset.sig = sig;
    }
    sel.value = _attackHistFilter;
}

// Already blocked → a tag instead of the button. An attack that came AFTER the block
// is a warning that the block on the router is not effective.
function _histBlockHtml(ip, proto, showBlock, lastTs) {
    const _bi = (typeof Blocked !== 'undefined') ? Blocked.info(ip) : null;
    if (_bi) {
        const _po = Blocked.afterBlock(ip, lastTs);
        const _ae = !_po && Blocked.aegis(ip);
        const col = _po ? 'var(--red)' : (_ae ? 'var(--blue)' : 'var(--muted)');
        const title = _po ? tr('globe_hist_after_block_title') : (_ae ? tr('globe_hist_aegis_title', { sensor: escape(_ae) }) : tr('globe_hist_listed_title'));
        return `<span class="hist-tag" style="color:${col};border-color:${col};" title="${title} (${tr('globe_hist_since')} ${escape(Blocked.when(ip))})">${_po ? tr('globe_hist_after_block') : (_ae ? 'AEGIS' : tr('pp_blocked'))}</span>`;
    }
    return showBlock ? `<button class="hist-block-btn" data-ip="${escape(ip)}" data-proto="${escape(proto)}" title="${tr('globe_hist_block_title')}">⊘</button>` : '';
}

function renderAttackHistory() {
    _histProtoOptions();
    const q = _histQuery.trim().toLowerCase();
    const filtered = _attackHistory.filter(b => (_attackHistFilter === 'all' || _protoMatch(b.protocol, _attackHistFilter))
        && (!q || (b.src_ip || '').includes(q) || (b.country || '').toLowerCase().includes(q) || (b.isp || '').toLowerCase().includes(q)));
    const countEl = document.getElementById('hist-count');
    if (!filtered.length) {
        if (countEl) countEl.textContent = 0;
        attackHistEl.innerHTML = (_attackHistFilter === 'all' && !q) ? emptyState('attacks')
            : `<div class="empty">${q ? tr('core_hist_no_match', { q: escape(_histQuery) }) : tr('globe_attacks_none_filter', { filter: _attackHistFilter })}</div>`;
        return;
    }
    const groups = new Map();
    for (const b of filtered) {
        const ip = b.src_ip || '?';
        let g = groups.get(ip);
        if (!g) { g = { ip, items: [], protos: new Set(), first: b.ts, last: b.ts, latest: b }; groups.set(ip, g); }
        g.items.push(b);
        g.protos.add(b.protocol || 'fail2ban');
        if ((b.ts || '') < (g.first || '')) g.first = b.ts;
        if ((b.ts || '') > (g.last || '')) { g.last = b.ts; g.latest = b; }
    }
    const list = [...groups.values()].sort((a, b) => (b.last || '') > (a.last || '') ? 1 : -1);
    if (countEl) countEl.textContent = list.length;
    const showBlock = !_workMode && _lastCfg?.mikrotik_enabled;
    attackHistEl.innerHTML = list.slice(0, 60).map(g => {
        const L = g.latest;
        const open = _histOpen.has(g.ip);
        const dots = [...g.protos].map(p => `<i style="background:${PROTO_COLOR[p] || '#8c9ba1'}" title="${escape(_HIST_PROTO_LABEL[p] || p.toUpperCase())}"></i>`).join('');
        const watched = (typeof _isWatched === 'function' && _isWatched(g.ip)) ? '<span class="hist-star" title="watch">★</span>' : '';
        const bad = (L.known_bad || _knownBadIPs.has(g.ip)) ? `<span class="hist-bad" title="${tr('globe_hist_known_bad')}">☠</span>` : '';
        const items = open ? `<div class="hist-items">${[...g.items].sort((a, b) => (b.ts || '') > (a.ts || '') ? 1 : -1).slice(0, 20).map(b => {
            const { time, date } = _fmtLocalTs(b.ts);
            const p = b.protocol || 'fail2ban';
            return `<div class="hist-item"><span>${date} ${time}</span><span style="color:${PROTO_COLOR[p] || 'var(--fg)'}">${escape(_HIST_PROTO_LABEL[p] || p.toUpperCase())}${b.dst_port ? ':' + b.dst_port : ''}</span></div>`;
        }).join('')}${g.items.length > 20 ? `<div class="hist-item muted">+${g.items.length - 20}</div>` : ''}</div>` : '';
        return `<div class="hist-group${open ? ' open' : ''}">
            <div class="row ban clickable hist-row" data-lat="${L.lat}" data-lon="${L.lon}" data-ip="${escape(g.ip)}" data-country="${escape(L.country)}"
                 data-isp="${escape(L.isp)}" data-port="${L.dst_port}" data-protocol="${escape(L.protocol || 'fail2ban')}">
                <button class="hist-exp" data-ip="${escape(g.ip)}" aria-expanded="${open}" title="${tr('core_hist_expand')}">${open ? '▾' : '▸'}</button>
                <div class="hist-main">
                    <div class="hist-l1"><span class="ip">${watched}${bad}${escape(g.ip)}</span><span class="hist-dots">${dots}</span><span class="hist-n">×${g.items.length}</span></div>
                    <div class="hist-l2"><span>${escape(L.country || '?')}${L.isp ? ' · ' + escape(L.isp) : ''}</span><span title="${tr('core_hist_first')}: ${_fmtLocalTs(g.first).date} ${_fmtLocalTs(g.first).time}">${timeAgo(g.last)}</span></div>
                </div>
                ${_histBlockHtml(g.ip, L.protocol || 'fail2ban', showBlock, g.last)}
                <button type="button" class="ip-more" data-ip="${escape(g.ip)}" title="${tr('ux_ctx_more')}" aria-label="${tr('ux_ctx_more')}">⋯</button>
            </div>${items}</div>`;
    }).join('');
}

attackHistEl.addEventListener('click', e => {
    const exp = e.target.closest('.hist-exp');
    if (exp) {
        e.stopPropagation();
        const ip = exp.dataset.ip;
        _histOpen.has(ip) ? _histOpen.delete(ip) : _histOpen.add(ip);
        renderAttackHistory();
        return;
    }
    const blk = e.target.closest('.hist-block-btn');
    if (blk) { e.stopPropagation(); _histBlockConfirm(blk); return; }
    const row = e.target.closest('.hist-row');
    if (row) {
        _attackHistClick(row);
        const lat = parseFloat(row.dataset.lat), lon = parseFloat(row.dataset.lon);
        if (!isNaN(lat) && !isNaN(lon) && typeof openPlacePanel === 'function') openPlacePanel(_flowKey(lat, lon));
    }
});
document.getElementById('hist-search')?.addEventListener('input', e => { _histQuery = e.target.value; renderAttackHistory(); });
document.getElementById('hist-proto')?.addEventListener('change', e => setProtoFilter(e.target.value));

function _histBlockConfirm(btn) {
    const ip    = btn.dataset.ip;
    const proto = btn.dataset.proto;
    if (btn.dataset.confirming) {
        // Second click = confirm
        clearTimeout(btn._confirmTimer);
        btn.textContent = '…';
        btn.style.color = 'var(--muted)';
        btn.disabled = true;
        fetch('/api/mikrotik/block', {
            method: 'POST', headers: {'Content-Type':'application/json'},
            body: JSON.stringify({ ip, comment: `sentinel-hist-${proto}`, timeout: '1w' })
        }).then(r => r.json()).then(r => {
            if (r.ok) {
                btn.textContent = '✓';
                btn.style.color = 'var(--green)';
                btn.style.borderColor = 'var(--green)';
            } else {
                btn.textContent = '✗';
                btn.style.color = 'var(--red)';
                btn.disabled = false;
                btn.dataset.confirming = '';
                showToast({ title: tr('svc_mt_refused'), body: `${ip}: ${r.error || '?'}`, color: 'var(--red)' });
            }
        }).catch(() => {
            btn.textContent = '✗'; btn.style.color = 'var(--red)'; btn.disabled = false;
        });
    } else {
        // First click = ask for confirmation
        btn.dataset.confirming = '1';
        btn.textContent = tr('globe_hist_block_q');
        btn.style.color = 'var(--red)';
        btn.style.borderColor = 'var(--red)';
        // Auto-cancel after 4s
        btn._confirmTimer = setTimeout(() => {
            btn.textContent = '⊘';
            btn.style.color = 'var(--muted)';
            btn.style.borderColor = '#14333a';
            btn.dataset.confirming = '';
        }, 4000);
    }
}

// One protocol filter for the globe, the legend and the history.
function setProtoFilter(f) {
    _attackHistFilter = f || 'all';
    UIState.set('hist-filter', _attackHistFilter);
    renderAttackHistory();
    if (!_globePaused) _globeFlush();
}


// Restore persisted history filter
{
    const _savedHist = UIState.get('hist-filter', 'all');
    if (_savedHist !== 'all') {
        setProtoFilter(_savedHist);
    }
}

const _BAD_COUNTRIES = new Set(['?','unknown','lan','invalid','nodb','attack','sentinel','local','internal']);

function _computeCountriesFromHistory() {
    const map = {};
    _attackHistory.forEach(a => {
        if (!a.country || _BAD_COUNTRIES.has(a.country.toLowerCase())) return;
        map[a.country] = (map[a.country] || 0) + 1;
    });
    return Object.entries(map).sort((a, b) => b[1] - a[1]).slice(0, 20)
        .map(([country, hits]) => ({ country, hits }));
}

let _ctyFilter = '';
function renderCountries(list) {
    list = list.filter(c => c.country && !_BAD_COUNTRIES.has((c.country).toLowerCase()));
    ctyCountEl.textContent = list.length;
    if (!list.length) { countryListEl.innerHTML = emptyState('attacks'); return; }
    const max = Math.max(...list.map(c => c.hits));
    // Per-country 24 h sparkline from the history the page already holds.
    const now = Date.now(), spark = new Map();
    for (const a of _attackHistory) {
        const t = a.ts ? new Date(a.ts).getTime() : NaN, h = Math.floor((now - t) / 3600000);
        if (isNaN(t) || h < 0 || h >= 24 || !a.country) continue;
        if (!spark.has(a.country)) spark.set(a.country, new Array(24).fill(0));
        spark.get(a.country)[23 - h]++;
    }
    const sparkSvg = arr => {
        if (!arr) return '<svg class="cty-spark"></svg>';
        const m = Math.max(1, ...arr);
        return `<svg class="cty-spark" viewBox="0 0 48 14" preserveAspectRatio="none"><polyline points="${arr.map((v, i) => `${(i / 23 * 48).toFixed(1)},${(13 - v / m * 12).toFixed(1)}`).join(' ')}"/></svg>`;
    };
    const sel = _ctyFilter;
    countryListEl.innerHTML = list.map(c => `
        <div class="row cty clickable${sel === c.country ? ' on' : ''}" data-country="${escape(c.country)}" title="${tr('core_cty_click')}">
            <span class="name">${escape(c.country)}</span>
            ${sparkSvg(spark.get(c.country))}
            <span class="bar"><i style="width:${(c.hits/max*100)|0}%"></i></span>
            <span class="hits">${c.hits}</span>
        </div>`).join('');
}

// Click a country: the globe turns to it and the history is narrowed to it; a second click clears.
countryListEl.addEventListener('click', e => {
    const row = e.target.closest('.cty.clickable');
    if (!row) return;
    const country = row.dataset.country.replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"');
    const search = document.getElementById('hist-search');
    const same = _ctyFilter === country;
    _ctyFilter = same ? '' : country;
    if (search) { search.value = same ? '' : country; _histQuery = search.value; renderAttackHistory(); }
    countryListEl.querySelectorAll('.cty').forEach(r => r.classList.toggle('on', !same && r === row));
    if (!same) {
        const hit = _attackHistory.find(a => a.country === country && (a.lat || a.lon));
        if (hit) { centerGlobeOn(hit.lat, hit.lon); if (typeof openPlacePanel === 'function') openPlacePanel(_flowKey(hit.lat, hit.lon)); }
    }
});

// Log filter: levels are hidden by classes on the list (no re-render), the search hides rows
// that do not contain the text, and pause holds new rows back until it is released.
const _logHidden = new Set();
let _logQuery = '', _logPaused = false;
const _logQueue = [];
function _logRowVisible(row) {
    const lv = (row.className.match(/level-(\w+)/) || [])[1] || 'info';
    return !_logHidden.has(lv) && (!_logQuery || row.textContent.toLowerCase().includes(_logQuery));
}
function _logApplyFilter() {
    for (const row of logListEl.children) row.hidden = !_logRowVisible(row);
}
document.querySelectorAll('.log-lv button').forEach(b => b.addEventListener('click', () => {
    const lv = b.dataset.lv;
    _logHidden.has(lv) ? _logHidden.delete(lv) : _logHidden.add(lv);
    b.classList.toggle('on', !_logHidden.has(lv));
    _logApplyFilter();
}));
document.getElementById('log-search')?.addEventListener('input', e => { _logQuery = e.target.value.trim().toLowerCase(); _logApplyFilter(); });
document.getElementById('log-pause')?.addEventListener('click', e => {
    _logPaused = !_logPaused;
    e.currentTarget.classList.toggle('on', _logPaused);
    e.currentTarget.textContent = tr(_logPaused ? 'core_log_resume' : 'core_log_pause');
    if (!_logPaused) while (_logQueue.length) pushLog(_logQueue.shift());
});

function pushLog(l, prepend = true) {
    if (_logPaused && prepend) { _logQueue.push(l); if (_logQueue.length > MAX_FEED) _logQueue.shift();
        const b = document.getElementById('log-pause'); if (b) b.textContent = tr('core_log_resume') + ' (' + _logQueue.length + ')'; return; }
    // Repeated attack from the same source: only adds the count to the top row.
    // Otherwise hundreds of attacks per hour scrolled the block messages out of view.
    if (prepend && l.key && logListEl.firstElementChild
            && logListEl.firstElementChild.dataset.key === l.key) {
        const top = logListEl.firstElementChild;
        const n = (+top.dataset.n || 1) + 1;
        top.dataset.n = n;
        const c = top.querySelector('.cnt') || top.appendChild(Object.assign(document.createElement('span'), { className: 'cnt' }));
        c.textContent = '×' + n;
        top.querySelector('.ts').textContent = new Date(l.ts || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
        return;
    }
    const ts = new Date(l.ts || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
    const row = document.createElement('div');
    row.className = `row level-${l.level || 'info'}` + (l.source === 'mikrotik' ? ' log-block' : '');
    if (l.key) row.dataset.key = l.key;
    const protoCol = l.proto ? (PROTO_COLOR[l.proto] || '') : '';
    // `source` can come from outside (a webhook name, an event from another tool): it goes in as text,
    // and only a sanitised token becomes a CSS class.
    row.innerHTML = `<span class="ts">${ts}</span>
        <span class="src"></span>
        <span class="msg">${escape(trMsg(l))}</span>`;
    const srcEl = row.querySelector('.src');
    srcEl.textContent = l.source || 'sys';
    srcEl.classList.add(String(l.source || 'system').replace(/[^\w-]/g, '_'));
    if (protoCol) srcEl.style.color = protoCol;
    row.hidden = !_logRowVisible(row);
    if (prepend) logListEl.prepend(row); else logListEl.appendChild(row);
    while (logListEl.children.length > MAX_FEED) logListEl.lastChild.remove();
    logCountEl.textContent = logListEl.children.length;
}

function escape(s) {
    return String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
}

function timeAgo(iso) {
    const t = new Date(iso).getTime();
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 60) return tr('globe_ago_s', {n: s|0});
    if (s < 3600) return tr('globe_ago_m', {n: (s/60)|0});
    if (s < 86400) return tr('globe_ago_h', {n: (s/3600)|0});
    return tr('globe_ago_d', {n: (s/86400)|0});
}


// Bulk block — blocks all currently shown attackers (filter-aware)
async function bulkBlockVisible() {
    const filtered = _attackHistFilter === 'all'
        ? _attackHistory
        : _attackHistory.filter(b => _protoMatch(b.protocol, _attackHistFilter));
    const ips = [...new Set(filtered.map(b => b.src_ip).filter(Boolean))].slice(0, 200);
    if (!ips.length) return;
    if (!await uiConfirm(tr('globe_bulk_confirm', {n: ips.length}))) return;
    const r = await fetch('/api/mikrotik/block-batch', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ips, timeout: '1w' }),
    }).then(x => x.json()).catch(() => ({ ok: false, error: tr('globe_bulk_request_failed') }));
    showToast({
        title: r.ok ? tr('globe_bulk_title') : tr('globe_bulk_failed'),
        body: (r.ok ? tr('globe_bulk_blocked', {n: r.blocked}) : (r.error || '?'))
            + ((r.whitelisted || []).length ? ` · ${tr('globe_bulk_whitelisted', {n: r.whitelisted.length})}` : ''),
        color: r.ok ? 'var(--green)' : 'var(--red)',
    });
}

// Re-render texts built in JS after a language switch
document.addEventListener('alert:lang', () => {
    fetch('/api/devices').then(r => r.json()).then(renderDevices).catch(() => {});
    if (_lastActiveUsers) renderActiveUsers(_lastActiveUsers);
    renderAttackHistory();
});
