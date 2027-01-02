// 01-globe.js — Threat Map: 3D globe, arcs, countries, attack card
// Sentinel-Alert dashboard

const $ = id => document.getElementById(id);

// Solo globe mode: ?solo=globe hides everything except the globe panel
// Inside the phone application (static/globe.html): the globe only, reading only, embed.js instead of 02 and 03
const _EMBED = document.body.classList.contains('embed');
const _addressLink = ip => '/embed/globe/address?ip=' + encodeURIComponent(ip);   // the application opens its own detail
const _ipText = ip => _EMBED ? `<a href="${_escHtml(_addressLink(ip))}">${_escHtml(ip)}</a>` : _escHtml(ip);
const _SOLO_GLOBE = new URLSearchParams(location.search).get('solo') === 'globe';
if (_SOLO_GLOBE) {
    const style = document.createElement('style');
    style.textContent = `
        header, .tab-bar, #summary-bar, footer, .grid > :not(#globe-panel) { display: none !important; }
        body { overflow: hidden; background: #000; }
        .grid { display: block !important; height: 100vh !important; margin: 0 !important; padding: 0 !important; }
        #globe-panel { height: 100vh !important; width: 100vw !important;
                       border: none !important; border-radius: 0 !important;
                       position: relative !important; }
        #globe-panel .ph { background: rgba(2,10,14,0.7) !important; }
        .globe-legend { opacity: 0.85 !important; pointer-events: auto !important; }
    `;
    document.head.appendChild(style);
}
const globeEl    = $('globe-viz');
const netListEl  = $('net-list');
const netCountEl = $('net-count');
const attackHistEl = $('attack-hist');
const countryListEl = $('country-list');
const ctyCountEl = $('cty-count');
const logListEl  = $('log-list');
const logCountEl = $('log-count');
const wsStatusEl = $('ws-status');
const hudLan     = $('hud-lan');
const hudAttacks = $('hud-attacks');
const hudClock   = $('hud-clock');
const hudHome    = $('hud-home');
const hudSentinel = $('hud-sentinel');
const acHomeIp   = null;
const globeModeEl = $('globe-mode');
const card       = $('attack-card');
const acIp       = $('ac-ip');
const acCountry  = $('ac-country');
const acIsp      = $('ac-isp');
const acVec      = $('ac-vec');
const acHits     = $('ac-hits');

$('ac-copy')?.addEventListener('click', () => {
    const ip = acIp?.textContent;
    if (!ip || ip.includes('-')) return;
    navigator.clipboard?.writeText(ip).then(() => {
        const btn = $('ac-copy');
        if (btn) { btn.textContent = '✓'; setTimeout(() => { btn.textContent = '⎘'; }, 1200); }
    });
});

let HOME = { lat: 50.0, lon: 10.0 };
let attackCount = 0;
// MAX_ARCS caps the attack records kept for the globe (24 h); what is drawn is one
// flow per source place (_buildFlows), capped separately.
const MAX_ARCS = 3000, MAX_PTS = 300, MAX_LABELS = 50, MAX_FEED = 10;
let _globePaused = false, _histPaused = false;

let _globeViewMode = UIState.get('globe-view', 'arcs'); // arcs | heat | points

// Protocol filter; "other" covers the protocols folded out of the palette.
function _protoMatch(proto, f) {
    const p = proto || 'fail2ban';
    return f === 'other' ? !PROTO_ORDER.includes(p) : p === f;
}

function _globeFlush() {
    // Vector filter (ALL/F2B/SSH/HTTP/HTTPS) filters the globe too — the threat map
    // focuses on the selected attack type; user session arcs always stay.
    const f = (typeof _attackHistFilter !== 'undefined') ? _attackHistFilter : 'all';
    const groups = _windowGroups(f);
    let atkPts;
    if (_globeWinH > 24) {
        atkPts = [...groups.values()].map(g => ({ lat: g.latest.startLat, lon: g.latest.startLng, protocol: g.latest.protocol,
                                                  color: PROTO_COLOR[g.latest.protocol] || '#8c9ba1', radius: 0.3, alt: 0.01 }));
    } else {
        const since = Date.now() - _globeWinH * 3600 * 1000;
        atkPts = points.filter(p => (f === 'all' || _protoMatch(p.protocol, f))
                                    && (_globeWinH >= 24 || !p.ts || new Date(p.ts).getTime() >= since));
    }
    const allArcs = [..._buildFlows(groups), ...userArcs];
    const hex = typeof globe.hexBinPointsData === 'function';
    if (_globeViewMode === 'heat' && hex) {
        globe.arcsData([...userArcs]);
        globe.hexBinPointsData([...atkPts]);
        globe.pointsData([...homePoints, ...userPoints]);
    } else if (_globeViewMode === 'points' || _globeViewMode === 'heat') {
        globe.arcsData([...userArcs]);
        if (hex) globe.hexBinPointsData([]);
        globe.pointsData([...atkPts, ...homePoints, ...userPoints]);
    } else {
        globe.arcsData(allArcs);
        if (hex) globe.hexBinPointsData([]);
        globe.pointsData([...atkPts, ...homePoints, ...userPoints]);
    }
    // Country names only for places that attacked in the selected window.
    const inWin = new Set([...groups.values()].map(g => g.latest.country));
    globe.labelsData(_globeWinH === 24 ? [...labels] : labels.filter(l => inWin.has(l.country)));
    _renderLegend();
}

// ── Legend ───────────────────────────────────────────────────────
// Only protocols that really attacked in the window, with counts; a click on a row
// filters the globe and the history (click again = all). Below, what arrows mean.
const _PROTO_LABEL = {
    ssh: 'core_ssh_brute_force', http: 'core_http_web_attack', https: 'core_https_web_attack',
    fail2ban: 'core_fail2ban_ban', ftp: 'core_ftp_honeypot', telnet: 'core_telnet_honeypot',
    smtp: 'core_smtp_honeypot', rdp: 'core_rdp_honeypot', smb: 'core_smb_honeypot',
    vnc: 'core_vnc_honeypot', mysql: 'core_mysql_honeypot', redis: 'core_redis_honeypot', minecraft: 'core_minecraft_honeypot',
};
let _legendSig = '';

function _legendArrow(w, n) {
    // n arrows of weight w along a short line — the same look as on the globe
    let out = `<svg width="46" height="10" viewBox="0 0 46 10" aria-hidden="true"><line x1="1" y1="5" x2="45" y2="5" stroke="currentColor" stroke-opacity=".35" stroke-width="1"/>`;
    for (let i = 0; i < n; i++) {
        const x = 44 - i * (44 / n);
        out += `<line x1="${x - 9}" y1="5" x2="${x - 2}" y2="5" stroke="currentColor" stroke-width="${w}"/>`
             + `<rect x="${x - 3}" y="${5 - w}" width="3" height="${2 * w}" fill="currentColor"/>`;
    }
    return out + '</svg>';
}

function _renderLegend() {
    const el = document.getElementById('globe-legend');
    if (!el) return;
    const counts = new Map();
    let blocked = 0;
    for (const g of _windowGroups('all').values()) {
        for (const [pr, n] of g.protos) {
            const p = PROTO_ORDER.includes(pr) ? pr : 'other';
            counts.set(p, (counts.get(p) || 0) + n);
        }
        if (!g.open) blocked++;
    }
    const f = (typeof _attackHistFilter !== 'undefined') ? _attackHistFilter : 'all';
    const rows = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    const sig = JSON.stringify([rows, blocked, f, userArcs.length, currentLang, _globeWinH, _globeWinH > 24 && !_places]);
    if (sig === _legendSig) return;
    _legendSig = sig;
    const name = p => p === 'other' ? tr('globe_lg_other') : tr(_PROTO_LABEL[p] || p);
    let html = `<div class="lg-title">${_globeWinH > 24 ? tr('globe_lg_title_d', { d: _globeWinH / 24 }) : tr('globe_lg_title', { h: _globeWinH })}</div>`;
    if (_globeWinH > 24 && !_places) html += `<div class="lg-none">${tr('globe_lg_loading')}</div>`;
    else if (!rows.length) html += `<div class="lg-none">${tr('globe_lg_none')}</div>`;
    for (const [p, n] of rows) {
        const col = p === 'other' ? '#8c9ba1' : PROTO_COLOR[p];
        const act = f === p ? ' active' : (f !== 'all' ? ' dim' : '');
        html += `<button type="button" class="legend-row lg-proto${act}" data-proto="${p}" title="${tr('globe_lg_filter_hint')}">`
              + `<span class="ldot" style="background:${col};"></span><span class="lg-name">${_escHtml(name(p))}</span>`
              + `<span class="lg-n">${n.toLocaleString(currentLang)}</span></button>`;
    }
    if (userArcs.length)
        html += `<div class="legend-row"><span class="ldot lg-users"></span><span class="lg-name">${tr('globe_lg_users')}</span><span class="lg-n">${userArcs.length}</span></div>`;
    if (blocked)
        html += `<div class="legend-row"><span class="lg-dotted"></span><span class="lg-name">${tr('globe_lg_blocked')}</span><span class="lg-n">${blocked}</span></div>`;
    html += `<div class="lg-sep"></div>`
          + `<div class="legend-row lg-arrow">${_legendArrow(1, 1)}<span>${tr('globe_lg_few')}</span></div>`
          + `<div class="legend-row lg-arrow">${_legendArrow(2.2, 4)}<span>${tr('globe_lg_many')}</span></div>`
          + `<div class="lg-note">${tr('globe_lg_fast')}</div>`;
    el.innerHTML = html;
}

document.getElementById('globe-legend')?.addEventListener('click', e => {
    const b = e.target.closest('.lg-proto');
    if (!b || typeof setProtoFilter !== 'function') return;
    const cur = (typeof _attackHistFilter !== 'undefined') ? _attackHistFilter : 'all';
    setProtoFilter(cur === b.dataset.proto ? 'all' : b.dataset.proto);
});
document.addEventListener('alert:lang', () => { _legendSig = ''; _renderLegend(); });

// Lightweight arc-only refresh — for periodic recolor (avoids re-uploading points/labels)
function _globeFlushArcsOnly() {
    const f = (typeof _attackHistFilter !== 'undefined') ? _attackHistFilter : 'all';
    globe.arcsData([..._buildFlows(_windowGroups(f)), ...userArcs]);
}

// ── Attack flows ──────────────────────────────────────────────────
// One flow per source place (coordinates rounded to 1°, about a metro area) instead of one arc per attack:
// the whole arc is always drawn (base), arrows run along it towards HOME.
// Number of arrows = attacks in 24 h (log scale), speed = attacks in the last hour.
// Each arrow is a thin shaft plus a short thick head moving in step (dash layers),
// so it reads as ->->->. Flow objects are kept between flushes: globe.gl keys
// arcs by object, so recreating them would restart every animation (the arcs
// used to blink and break up on each refresh).
const _flows = new Map(); // key → { base, shaft, head }
const _flowKey = (lat, lon) => Math.round(lat) + ',' + Math.round(lon);
const _hotFlows = new Map(); // key → time of the last live attack (arc lights up briefly)
const HOT_MS = 6000;

function _flowParams(n24, n1h) {
    const arrows = Math.min(8, 1 + Math.floor(Math.log2(Math.max(1, n24))));
    // Speed in steps, so a single new attack does not jolt every arrow on the arc.
    const level = Math.min(6, Math.ceil(Math.log2(1 + n1h)));
    const ms = [7000, 5000, 3800, 2900, 2200, 1600, 1100][level];
    const period = 1 / arrows;
    // Weight 0.25–1: quiet sources stay thin, busy ones stand out.
    const w = Math.max(0.25, Math.min(1, (Math.log2(1 + n24) + level) / 10));
    return { arrows, w, ms: _isMobile ? Math.round(ms * 1.3) : ms, period,
             shaft: period * 0.42, head: period * 0.1 };
}

// ── Time window ──────────────────────────────────────────────────
// 1 h / 6 h / 24 h come from the live buffer in the browser; 7 days from the
// server, already aggregated per place (the browser never holds a week of records).
let _globeWinH = UIState.get('globe-win', 24);
let _places = null, _placesAt = 0, _placesBusy = false;

async function _loadPlaces(force) {
    if (_placesBusy || (!force && _places && Date.now() - _placesAt < 300000)) return;
    _placesBusy = true;
    try {
        const r = await fetch(`${_EMBED ? '/embed/globe' : '/api/globe'}/places?hours=${_globeWinH}`, { credentials: 'same-origin' });
        if (r.ok) { _places = (await r.json()).places || []; _placesAt = Date.now(); _scheduleGlobeFlush(); }
    } catch (_) { /* keep the previous data */ }
    finally { _placesBusy = false; }
}
setInterval(() => { if (_globeWinH > 24 && !(_EMBED && document.hidden)) _loadPlaces(false); }, 60000);

const _winText = h => (h || 24) > 24 ? tr('globe_win_days', { d: h / 24 }) : tr('globe_win_hours', { h: h || 24 });

function setGlobeWindow(h) {
    _globeWinH = h;
    UIState.set('globe-win', h);
    document.querySelectorAll('.gw-btn').forEach(b => b.classList.toggle('on', +b.dataset.h === h));
    if (h > 24) { _places = null; _loadPlaces(true); }
    _legendSig = '';
    _globeFlush();
}

const _isBlockedIp = ip => !!(ip && typeof Blocked !== 'undefined' && Blocked.info(ip));

function _groupRecords(records) {
    const hourAgo = Date.now() - 3600 * 1000;
    const groups = new Map();
    for (const r of records) {
        if (r.startLat == null || r.startLng == null) continue;
        const key = _flowKey(r.startLat, r.startLng);
        let g = groups.get(key);
        if (!g) { g = { n: 0, n1h: 0, latest: r, ips: new Set(), open: 0, protos: new Map() }; groups.set(key, g); }
        g.n++;
        const t = r.attackTime || 0;
        if (t >= hourAgo) g.n1h++;
        if (t >= (g.latest.attackTime || 0)) g.latest = r;
        if (r.src_ip) g.ips.add(r.src_ip);
        const pr = r.protocol || 'ssh';
        g.protos.set(pr, (g.protos.get(pr) || 0) + 1);
        // "open" = attacks from addresses that are not blocked yet
        if (!_isBlockedIp(r.src_ip)) g.open++;
    }
    return groups;
}

function _groupPlaces(places, f) {
    const groups = new Map();
    for (const p of places) {
        const protos = new Map(Object.entries(p.protos || {}).filter(([k]) => f === 'all' || _protoMatch(k, f)));
        const n = [...protos.values()].reduce((a, b) => a + b, 0);
        if (!n) continue;
        const ips = new Set(p.ips || []);
        groups.set(_flowKey(p.lat, p.lon), {
            n, n1h: Math.min(p.n1h || 0, n), ips, protos,
            open: [...ips].some(ip => !_isBlockedIp(ip)) || !ips.size ? n : 0,
            latest: { startLat: p.lat, startLng: p.lon, src_ip: p.src_ip, country: p.country, isp: p.isp,
                      dst_port: p.dst_port, protocol: p.protocol,
                      attackTime: p.last ? new Date(p.last.replace(' ', 'T')).getTime() : 0 },
        });
    }
    return groups;
}

// Places of the current window, optionally filtered by protocol.
function _windowGroups(f) {
    if (_globeWinH > 24) return _groupPlaces(_places || [], f);
    const since = Date.now() - _globeWinH * 3600 * 1000;
    return _groupRecords(arcs.filter(a => (a.attackTime || 0) >= since && (f === 'all' || _protoMatch(a.protocol, f))));
}

function _buildFlows(groups) {
    const now = Date.now();
    // Busiest places first; the rest stay as points (the globe stays readable and fast).
    const maxFlows = _flowCap;
    const top = [...groups.entries()]
        .sort((a, b) => (b[1].n1h - a[1].n1h) || (b[1].n - a[1].n))
        .slice(0, maxFlows);
    const keep = new Set();
    const out = [];
    for (const [key, g] of top) {
        keep.add(key);
        const L = g.latest;
        const age = (now - (L.attackTime || now)) / 1000;
        const [c1, c2] = getArcColor(L.protocol || 'ssh', age, L.src_ip);
        const p = _flowParams(g.n, g.n1h);
        let f = _flows.get(key);
        if (!f) {
            const phase = Math.random();
            f = { base: { layer: 'base' }, shaft: { layer: 'shaft', phase }, head: { layer: 'head', phase } };
            _flows.set(key, f);
        }
        // globe.gl moves dashes from the arc start to its end: attacker → HOME.
        const info = { startLat: L.startLat, startLng: L.startLng, endLat: HOME.lat, endLng: HOME.lon,
                       srcLat: L.startLat, srcLng: L.startLng,
                       src_ip: L.src_ip, country: L.country, isp: L.isp, dst_port: L.dst_port,
                       protocol: L.protocol, n24: g.n, n1h: g.n1h, winH: _globeWinH, ipCount: g.ips.size,
                       blocked: g.open === 0, key,
                       protos: [...g.protos.entries()].sort((a, b) => b[1] - a[1]) };
        if (info.blocked) {
            // Everything from this place is blocked: a dim dotted arc, no arrows.
            const dim = `rgba(${BLOCKED_RGB.join(',')},0.55)`;
            Object.assign(f.base, info, { color: [dim, dim], dashLen: 0.012, dashGap: 0.012, animMs: 0, stroke: 0.14 });
            out.push(f.base);
            continue;
        }
        const hot = (now - (_hotFlows.get(key) || 0)) < HOT_MS;
        const head = hot ? '#ffffff' : c1.replace(/[\d.]+\)$/, '1)');
        const boost = hot ? 1.8 : 1;
        Object.assign(f.base, info, { color: [c1.replace(/[\d.]+\)$/, '0.28)'), c2.replace(/[\d.]+\)$/, '0.4)')],
                                      dashLen: 1, dashGap: 0, animMs: 0, stroke: 0.08 + 0.14 * p.w });
        Object.assign(f.shaft, info, { color: [c2, c1], dashLen: p.shaft, dashGap: p.period - p.shaft,
                                       animMs: p.ms, stroke: (0.12 + 0.38 * p.w) * boost });
        // Same offset as the shaft puts the head at its leading end (towards HOME) —
        // checked on frames of a slowed animation.
        Object.assign(f.head, info, { color: [head, head], dashLen: p.head, dashGap: p.period - p.head,
                                      animMs: p.ms, stroke: (0.3 + 0.8 * p.w) * boost });
        out.push(f.base, f.shaft, f.head);
    }
    for (const key of [..._flows.keys()]) if (!keep.has(key)) _flows.delete(key);
    return out;
}

// Throttled flush — coalesces rapid calls into one per animation frame
let _flushScheduled = false;
function _scheduleGlobeFlush() {
    if (_flushScheduled || _globePaused) return;
    _flushScheduled = true;
    requestAnimationFrame(() => { _flushScheduled = false; if (!_globePaused) _globeFlush(); });
}

const arcs = [], points = [], labels = [], rings = [];
const userArcs = [], userPoints = [];
const arcTimestamps = []; // track arc creation time for age-based coloring
const homeRings = [];   // permanent target indicator
const homePoints = [];  // permanent target dot
const hotRings = [];     // pulsing "hot zones" — countries with the most attacks in 1h

function _allRings() { return [...rings, ...homeRings, ...hotRings]; }

let _countriesGeo = null;
let _countryAttackMap = {};
let _lastCfg = {};

// Self-hosted textures (formerly unpkg.com) — offline operation + CSP without an external CDN
const TX_NIGHT = '/static/vendor/earth-night.jpg';
const TX_DAY   = '/static/vendor/earth-blue-marble.jpg';
const TX_TOPO  = '/static/vendor/earth-topology.png';
const TX_LIST  = [
    { name: 'NIGHT', url: TX_NIGHT },
    { name: 'DAY',   url: TX_DAY },
    { name: 'TOPO',  url: TX_TOPO },
];

let _manualDay = UIState.get('globe-day', null); // null = auto (time-based), true/false = user override
let _texIdx = UIState.get('globe-tex', null);    // null = auto day/night; otherwise an index into TX_LIST

function pickTexture() {
    if (_texIdx !== null && TX_LIST[_texIdx]) {
        globeModeEl.classList.add('on');
        return TX_LIST[_texIdx].url;
    }
    const autoDay = new Date().getHours() >= 7 && new Date().getHours() < 19;
    const isDay = _manualDay !== null ? _manualDay : autoDay;
    globeModeEl.classList.remove('on');
    return isDay ? TX_DAY : TX_NIGHT;
}

const _isMobile = window.innerWidth <= 1100;
const _FLOW_MAX = _isMobile ? 60 : 200;   // flows drawn at most (lowered while the frame rate is low)
let _flowCap = _FLOW_MAX;

// ── WebGL fallback ────────────────────────────────────────────────
// Without a WebGL context (old/headless browsers) globe init throws an exception.
// The stub turns all globe.* calls into no-ops, the dashboard keeps running and the panel
// shows a 2D live attack feed instead of the globe.
let GLOBE_OK = true;

function _makeGlobeStub() {
    const stub = new Proxy(function () {}, {
        get: (_t, prop) => {
            if (prop === 'controls') return () => ({});
            return () => stub;
        },
        apply: () => stub,
    });
    return stub;
}

function _globeFallbackInit() {
    globeEl.innerHTML = `
        <div id="globe-fallback">
            <div class="gf-title">◤ ${tr('globe_webgl_title')}</div>
            <div class="gf-sub">${tr('globe_webgl_sub')}</div>
            <div id="gf-feed"></div>
        </div>`;
    ['globe-rotate-btn', 'globe-view-btn', 'globe-replay-btn', 'globe-mode'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.style.display = 'none';
    });
}

function _globeFallbackPush(a) {
    const feed = document.getElementById('gf-feed');
    if (!feed) return;
    const row = document.createElement('div');
    row.className = 'gf-row';
    const proto = document.createElement('span');
    proto.style.color = PROTO_COLOR[a.protocol] || 'var(--accent)';
    proto.style.fontWeight = '700';
    proto.textContent = (a.protocol || '?').toUpperCase();
    const ip = document.createElement('span');
    ip.className = 'gf-ip';
    ip.textContent = a.src_ip || '?';
    const meta = document.createElement('span');
    meta.className = 'gf-meta';
    meta.textContent = `${a.country || '?'}${a.isp ? ' · ' + a.isp : ''}`;
    row.append(proto, ip, meta);
    feed.prepend(row);
    while (feed.children.length > 14) feed.lastChild.remove();
}

function _initGlobe() {
    return Globe()(globeEl)
    .globeImageUrl(pickTexture())
    .backgroundColor('rgba(0,0,0,0)')
    .showAtmosphere(!_isMobile)
    .atmosphereColor('#00ffd5')
    .atmosphereAltitude(0.22)
    .width(globeEl.clientWidth)
    .height(globeEl.clientHeight)
    .arcsData(arcs)
    .arcStartLat(d => d.startLat).arcStartLng(d => d.startLng)
    .arcEndLat(d => d.endLat).arcEndLng(d => d.endLng)
    .arcColor(d => d.color)
    .arcStroke(d => d.stroke ?? 0.5)
    .arcDashLength(d => d.dashLen ?? 1)
    .arcDashGap(d => d.dashGap ?? 0)
    .arcDashInitialGap(d => (d.phase || 0) + (d.phaseShift || 0))
    .arcDashAnimateTime(d => d.animMs ?? 0)
    .arcLabel(d => d.protocol === 'who'
        ? `<b>${_escHtml(d.username || '')}</b><br>${_escHtml(d.src_ip || '')}<br>${_escHtml(d.country || '')}`
        : d.n24 ? tr('globe_flow_label', { country: _escHtml(d.country || '?'), n: d.n24, h: d.n1h, win: _winText(d.winH),
                                           ips: d.ipCount, proto: _escHtml((d.protocol || '').toUpperCase()) })
        : _escHtml(d.src_ip || ''))
    .arcAltitudeAutoScale(0.38)
    .arcsTransitionDuration(0)
    .pointsTransitionDuration(0)
    .pointsData([...points, ...homePoints])
    .pointLat(d => d.lat).pointLng(d => d.lon)
    .pointColor(d => d.color)
    .pointAltitude(d => d.alt ?? 0.01)
    .pointRadius(d => d.radius ?? 0.3)
    // The label is HTML (globe.gl). Every value is escaped: the ISP is the name of an organisation
    // registered by whoever owns the address, so it is not trustworthy text.
    .pointLabel(d => d.isHome
        ? `<b>${tr('globe_home')}</b><br>${_escHtml(HOME.ip || '—')}<br>${_escHtml(HOME.country || '?')} · ${_escHtml(HOME.isp || '?')}`
        : d.protocol === 'who'
            ? `<b>${_escHtml(d.username)}</b><br>${_escHtml(d.ip)}<br>${_escHtml(d.country)} · ${_escHtml(d.node)}`
            : `<b>${_escHtml(d.src_ip)}</b><br>${_escHtml(d.country)} · ${_escHtml(d.isp || '?')}<br>:${_escHtml(d.dst_port)}/${_escHtml(d.protocol)}`)
    .labelsData(labels)
    .labelLat(d => d.lat).labelLng(d => d.lon)
    .labelText(d => d.count ? `${d.country} (${d.count})` : d.country)
    .labelSize(d => d.count ? Math.min(1.4, 0.7 + Math.log10(d.count + 1) * 0.4) : 0.45)
    .labelDotRadius(d => d.count ? 0.3 : 0.12)
    .labelColor(d => d.quiet ? 'rgba(120,190,150,0.55)' : '#ffe322')
    .labelResolution(2)
    .ringsData(_allRings())
    .ringLat(d => d.lat).ringLng(d => d.lon)
    .ringColor(d => d.color || (t => `rgba(255,42,94,${1 - t})`))
    .ringMaxRadius(d => d.maxR ?? 4)
    .ringPropagationSpeed(d => d.speed ?? 2)
    .ringRepeatPeriod(d => d.period ?? 800)
    .onPointClick((pt) => {
        if (!pt || pt.isHome) return;
        acIp.textContent      = pt.src_ip || '?';
        acCountry.textContent = pt.country || '?';
        acIsp.textContent     = pt.isp || '—';
        acVec.textContent     = `:${pt.dst_port}/${(pt.protocol||'').toUpperCase()}`;
        if (acHits) acHits.textContent = (_ipCounts.get(pt.src_ip) || 1) + '×';
        card.classList.add('hot');
        clearTimeout(pushAttack._t);
        pushAttack._t = setTimeout(() => card.classList.remove('hot'), 10000);
        centerGlobeOn(pt.lat, pt.lon);
        if (pt.lat != null) openPlacePanel(_flowKey(pt.lat, pt.lon));
    })
    .onArcClick((arc) => {
        if (!arc) return;
        acIp.textContent      = arc.src_ip || '?';
        acCountry.textContent = arc.country || '?';
        acIsp.textContent     = arc.isp || '—';
        acVec.textContent     = `:${arc.dst_port}/${(arc.protocol||'').toUpperCase()}`;
        if (acHits) acHits.textContent = (_ipCounts.get(arc.src_ip) || 1) + '×';
        card.classList.add('hot');
        clearTimeout(pushAttack._t);
        pushAttack._t = setTimeout(() => card.classList.remove('hot'), 10000);
        centerGlobeOn(arc.srcLat ?? arc.startLat, arc.srcLng ?? arc.startLng);
        if (arc.key) openPlacePanel(arc.key);
    });
}

let globe;
try {
    globe = _initGlobe();
} catch (e) {
    console.warn('WebGL unavailable — globe fallback active:', e);
    GLOBE_OK = false;
    globe = _makeGlobeStub();
    _globeFallbackInit();
}

globe.controls().autoRotate = true;
globe.controls().autoRotateSpeed = 0.8;
globe.controls().enableDamping = true;

// Restore persisted rotation state (default: on)
if (UIState.get('globe-rotate', true) === false) _setRotation(false);

// Restore autoRotate when mouse leaves the globe panel (OrbitControls may pause it during interaction)
globeEl.addEventListener('mouseleave', () => {
    if (!_rotationLocked) globe.controls().autoRotate = true;
});

// The panel also changes with the summary row above it, not only with the window.
new ResizeObserver(() => {
    if (globeEl.clientWidth && globeEl.clientHeight) globe.width(globeEl.clientWidth).height(globeEl.clientHeight);
}).observe(globeEl);
if (_SOLO_GLOBE) {
    const _soloResize = () => {
        globe.width(globeEl.clientWidth).height(globeEl.clientHeight);
    };
    setTimeout(_soloResize, 50);
    window.addEventListener('resize', _soloResize);
}

// Refresh texture every 15 min (auto mode covers day/night transition).
setInterval(() => { if (_manualDay === null) globe.globeImageUrl(pickTexture()); }, 15 * 60 * 1000);

// Pause globe when browser tab is hidden (GPU + battery savings)
document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
        globe.pauseAnimation();
        _globePaused = true;
    } else if (_activeTab === 'threat') {
        globe.resumeAnimation();
        _globePaused = false;
        _globeFlush();
    }
});

// Performance: cap the pixel ratio (a 3× phone screen draws 9× the pixels for
// no visible gain) and draw fewer flows while the frame rate is low; raise the
// limit again once there is headroom. Measured only while the globe is visible.
try { globe.renderer().setPixelRatio(Math.min(window.devicePixelRatio || 1, _isMobile ? 1.5 : 2)); } catch (_) {}
// Inside the application at most 30 frames a second are drawn (embed-frames.js), so the limits are lower.
const _FPS_LOW = _EMBED ? 20 : 24, _FPS_HIGH = _EMBED ? 27 : 50;
function _fpsWatch() {
    let frames = 0;
    const t0 = performance.now();
    const tick = t => {
        frames++;
        if (t - t0 < 3000) { requestAnimationFrame(tick); return; }
        const fps = frames * 1000 / (t - t0);
        if (!document.hidden && !_globePaused) {
            if (fps < _FPS_LOW && _flowCap > 40) { _flowCap = Math.max(40, Math.round(_flowCap * 0.6)); _scheduleGlobeFlush(); }
            else if (fps > _FPS_HIGH && _flowCap < _FLOW_MAX) { _flowCap = Math.min(_FLOW_MAX, Math.round(_flowCap * 1.25)); _scheduleGlobeFlush(); }
        }
        setTimeout(_fpsWatch, 15000);
    };
    requestAnimationFrame(tick);
}
setTimeout(_fpsWatch, 5000);

const _setGlobeModeTitle = () => { globeModeEl.title = tr('globe_texture_cycle'); };
_setGlobeModeTitle();
document.addEventListener('alert:lang', _setGlobeModeTitle);
globeModeEl.addEventListener('click', () => {
    // cyklus: (auto) → NIGHT(0) → DAY(1) → TOPO(2) → auto
    if (_texIdx === null) _texIdx = 0;
    else if (_texIdx >= TX_LIST.length - 1) _texIdx = null;
    else _texIdx++;
    _manualDay = null;
    UIState.set('globe-tex', _texIdx);
    UIState.set('globe-day', null);
    globe.globeImageUrl(pickTexture());
});

// Protocol palette — the ONLY definition (globe, legend, charts, tags).
// Eight categorical hues validated for color-vision deficiency on the dark
// surface #06121a (adjacent ΔE ≥ 10, contrast ≥ 3:1). On the globe all pairs
// meet, which no 8-hue palette can separate by color alone — identity is also
// carried by the legend counts, arc tooltips and the place panel.
// Fixed slot order (never by rank); rare protocols fold into "other".
const PROTO_COLOR = {
    rdp:      '#338ced',  // 1 blue
    http:     '#e76624',  // 2 orange
    telnet:   '#00a888',  // 3 aqua
    ssh:      '#d28e05',  // 4 yellow
    smb:      '#e24d8b',  // 5 magenta
    ftp:      '#0aac23',  // 6 green
    https:    '#9887ef',  // 7 violet
    fail2ban: '#eb6263',  // 8 red
    smtp:     '#8c9ba1',  // other
    vnc:      '#8c9ba1',  // other
    mysql:    '#8c9ba1',  // other
    redis:    '#8c9ba1',  // other
    webhook:  '#8c9ba1',  // other
    blocked:  '#5d6d73',  // blocked source (dimmed)
    who:      '#00c8c8',  // user session (work mode; arcs use cluster colors)
};
const PROTO_ORDER = ['rdp', 'http', 'telnet', 'ssh', 'smb', 'ftp', 'https', 'fail2ban'];
const _hexRgb = h => [1, 3, 5].map(i => parseInt(h.slice(i, i + 2), 16));
const PROTO_RGB = Object.fromEntries(Object.entries(PROTO_COLOR).map(([k, v]) => [k, _hexRgb(v)]));
const BLOCKED_RGB = PROTO_RGB.blocked;
const _DEFAULT_RGB = _hexRgb('#8c9ba1');   // other

const MAX_AGE_S = 24 * 3600;

function getArcColor(protocol, ageSeconds, ip) {
    const ageFactor = Math.min(ageSeconds / MAX_AGE_S, 1.0);
    // Lower bound readable even over coloured countries: with 0.15 older attacks
    // disappeared completely under the country layer.
    const alpha1 = Math.max(0.95 - ageFactor * 0.45, 0.5);
    const alpha2 = Math.max(alpha1 - 0.2, 0.3);
    // A source already blocked (router or Aegis) is dimmed, so the ones still
    // getting through stand out.
    const blocked = ip && typeof Blocked !== 'undefined' && Blocked.info(ip);
    const [r, g, b] = blocked ? BLOCKED_RGB : (PROTO_RGB[protocol] || _DEFAULT_RGB);
    return [
        `rgba(${r},${g},${b},${alpha1.toFixed(2)})`,
        `rgba(${r},${g},${b},${alpha2.toFixed(2)})`,
    ];
}

let _rotationLocked = false; // true = user manually stopped rotation

function _setRotation(on) {
    _rotationLocked = !on;
    UIState.set('globe-rotate', on);
    globe.controls().autoRotate = on;
    const btn = $('globe-rotate-btn');
    if (btn) {
        btn.classList.toggle('on', on);
    }
}

// The globe by keyboard: arrows turn it, + and - zoom
$('globe-viz')?.addEventListener('keydown', e => {
    const step = { ArrowLeft: [0, -15], ArrowRight: [0, 15], ArrowUp: [15, 0], ArrowDown: [-15, 0] }[e.key];
    const zoom = e.key === '+' ? 0.8 : e.key === '-' ? 1.25 : 0;
    if (!step && !zoom) return;
    e.preventDefault();
    const v = globe.pointOfView();
    globe.controls().autoRotate = false;
    globe.pointOfView({ lat: Math.max(-85, Math.min(85, v.lat + (step?.[0] || 0))), lng: v.lng + (step?.[1] || 0),
        altitude: Math.max(0.4, Math.min(4, v.altitude * (zoom || 1))) }, 200);
});

function centerGlobeOn(lat, lon) {
    globe.controls().autoRotate = false;
    globe.pointOfView({ lat, lng: lon, altitude: 1.4 }, 900);
    clearTimeout(centerGlobeOn._resumeTimer);
    // Only auto-resume if user hasn't manually locked rotation off
    centerGlobeOn._resumeTimer = setTimeout(() => {
        if (!_rotationLocked) globe.controls().autoRotate = true;
    }, 6000);
}

function _polyName(d) {
    const p = d.properties;
    return p.ADMIN || p.NAME || p.name || '';
}

// GeoIP DB names → Natural Earth GeoJSON ADMIN names
const COUNTRY_NORM = {
    'United States':   'United States of America',
    'The Netherlands': 'Netherlands',
    'Russia':          'Russia',
};

let _polyRefreshTimer = null;
let _countryCentroids = {};   // name → {lat, lon} for placing the name on the globe

function refreshCountryPolygons() {
    _countryAttackMap = {};
    _attackHistory.forEach(a => {
        if (!a.country || a.country === '?' || a.country === 'Unknown') return;
        const key = COUNTRY_NORM[a.country] || a.country;
        if (!_countryAttackMap[key]) _countryAttackMap[key] = [];
        _countryAttackMap[key].push(a);
    });
    _updateCountryLabels();
    // Debounce — each polygonsData() call rebuilds all meshes, causing a flash.
    // Long delay keeps it rare; color functions read from _countryAttackMap live.
    clearTimeout(_polyRefreshTimer);
    _polyRefreshTimer = setTimeout(() => {
        if (_countriesGeo && !_globePaused) globe.polygonsData(_countriesGeo);
    }, 1000);
}

// Permanent country names on the globe: attacking ones prominent (yellow, with attack count),
// non-attacking ones muted green. labelColor/labelSize tell them apart via the `count` flag.
let _labelsAllCountries = UIState.get('globe-labels-all', !_EMBED); // all countries vs. attacking only (on a phone nine tenths of the drawing)
let _labelTimer = null;
function _updateCountryLabels() {
    // Without geojson (mobile ≤700px / unavailable) we have no centroids — keep the fallback
    // labels from pushAttack, do not delete them.
    if (!_countriesGeo) return;
    labels.length = 0;
    // attacking countries — prominent labels with count (fallback to attack coordinates
    // when the centroid is missing because of a name mismatch)
    for (const [name, hits] of Object.entries(_countryAttackMap)) {
        const a = hits[0];
        const c = _countryCentroids[name] || (a.lat || a.lon ? { lat: a.lat, lon: a.lon } : null);
        if (!c) continue;
        labels.push({ lat: c.lat, lon: c.lon, country: name, count: hits.length,
                      src_ip: a.src_ip, isp: a.isp, protocol: a.protocol });
    }
    // non-attacking countries — muted names for orientation (optional)
    if (_labelsAllCountries) {
        for (const [name, c] of Object.entries(_countryCentroids)) {
            if (_countryAttackMap[name]) continue; // attacking ones already added
            labels.push({ lat: c.lat, lon: c.lon, country: name, count: 0, quiet: true });
        }
    }
    // debounce redraw — refreshCountryPolygons is called on every attack
    clearTimeout(_labelTimer);
    _labelTimer = setTimeout(() => {
        if (!_globePaused) globe.labelsData([...labels]);
    }, 800);
}

// Centroid of a GeoJSON geometry (vertex average — accurate enough for label placement)
function _geoCentroid(geometry) {
    let sx = 0, sy = 0, n = 0;
    const walk = (coords, depth) => {
        if (depth > 0) { coords.forEach(c => walk(c, depth - 1)); return; }
        // coords = [lon, lat]
        sx += coords[0]; sy += coords[1]; n++;
    };
    try {
        if (geometry.type === 'Polygon') geometry.coordinates.forEach(ring => walk(ring, 1));
        else if (geometry.type === 'MultiPolygon') geometry.coordinates.forEach(poly => poly.forEach(ring => walk(ring, 1)));
    } catch { return null; }
    return n ? { lat: sy / n, lon: sx / n } : null;
}

async function loadCountryPolygons() {
    if (!GLOBE_OK) return;     // fallback mode — without WebGL there is no point downloading geojson
    if (_countriesGeo) return; // already loaded, skip
    // Previously the country layer was not loaded at all at width <= 700 px (performance) —
    // so phones were missing country colouring by attacks (green OK, red attacking).
    try {
        const geo = await fetch('/static/vendor/countries.geojson').then(r => r.json());
        _countriesGeo = geo.features;
        // Precompute centroids for placing country names on the globe
        _countryCentroids = {};
        _countriesGeo.forEach(f => {
            const c = _geoCentroid(f.geometry);
            if (c) _countryCentroids[_polyName(f)] = c;
        });
        globe
            .polygonsData(_countriesGeo)
            .polygonGeoJsonGeometry(d => d.geometry)
            .polygonAltitude(d => _countryAttackMap[_polyName(d)] ? 0.026 : 0.02)
            .polygonCapColor(d => {
                const hits = _countryAttackMap[_polyName(d)];
                // non-attacking = green, attacking = red growing with the count. The fill
                // is only a tint — a saturated one (0.45–0.88) covered the attack arcs
                // and logins. The colour is carried mainly by the outline.
                if (!hits) return 'rgba(0,200,90,0.10)';
                const intensity = Math.min(0.42, 0.16 + hits.length * 0.03);
                return `rgba(235,25,55,${intensity.toFixed(2)})`;
            })
            .polygonSideColor(() => _EMBED ? null : 'rgba(0,0,0,0)')
            .polygonStrokeColor(d => {
                const hits = _countryAttackMap[_polyName(d)];
                return hits ? 'rgba(255,60,40,0.95)' : 'rgba(0,220,100,0.55)';
            })
            .polygonLabel(d => {
                const name = _polyName(d);
                const hits = _countryAttackMap[name] || [];
                if (!hits.length) return `<div style="background:rgba(2,10,14,0.92);padding:5px 9px;border:1px solid #1a4046;font-size:12px;color:var(--muted);">${name}</div>`;
                const ipMap = {};
                hits.forEach(h => { if (h.src_ip) ipMap[h.src_ip] = (ipMap[h.src_ip]||0)+1; });
                const topIPs = Object.entries(ipMap).sort((a,b)=>b[1]-a[1]).slice(0,5);
                return `<div style="background:rgba(2,10,14,0.95);padding:6px 10px;border:1px solid #ff2a5e;font-size:12px;color:#cfe7ec;line-height:1.8;">
                    <b style="color:#ff2a5e;">${name}</b>&nbsp;<span style="color:var(--muted);">${tr('globe_poly_hits', {n: hits.length})}</span><br>
                    ${topIPs.map(([ip,cnt])=>`<span style="color:#ffe83b;">${_escHtml(ip)}</span>&nbsp;<span style="color:var(--muted);font-size:12px;">×${cnt}</span>`).join('<br>')}
                </div>`;
            })
            .onPolygonClick(d => {
                if (!d) return;
                _openCountryModal(_polyName(d));
            });
        // Recolour right away from already loaded attacks (the map may have been built before the geojson)
        refreshCountryPolygons();
    } catch(e) {
        console.warn('countries.geojson unavailable:', e);
    }
}

function _openCountryModal(name) {
    const hits = _countryAttackMap[name] || [];
    if (!hits.length) return;
    const ipMap = {};
    hits.forEach(h => { if (h.src_ip) ipMap[h.src_ip] = (ipMap[h.src_ip]||0)+1; });
    const sorted = Object.entries(ipMap).sort((a,b)=>b[1]-a[1]);

    $('cmod-title').textContent = name.toUpperCase();
    $('cmod-stats').innerHTML = tr('globe_cmod_stats', {attacks: hits.length, ips: sorted.length})
        + _countrySparkline(hits);
    $('cmod-list').innerHTML = sorted.map(([ip, cnt]) => {
        const col = PROTO_COLOR[(_attackHistory.find(a=>a.src_ip===ip)||{}).protocol||'fail2ban'] || '#d228ff';
        return `<div style="display:flex;align-items:center;gap:8px;padding:5px 8px;background:#02060a;border:1px solid #14333a;border-radius:2px;">
            <span style="flex:1;font-family:monospace;font-size:12px;color:#ffe83b;">${_ipText(ip)}</span>
            <span style="color:var(--muted);font-size:12px;min-width:28px;text-align:right;">×${cnt}</span>
            <button ${_da('click', 'copy', ip, '$el', '⎘')}
                style="background:none;border:1px solid #1a4046;color:#00c8c8;font-size:12px;padding:2px 6px;cursor:pointer;border-radius:2px;">⎘</button>
        </div>`;
    }).join('');
    $('country-modal').classList.remove('hidden');
}

// Mini timeline of attacks over 24h by hour (inline SVG sparkline)
function _countrySparkline(hits) {
    const buckets = new Array(24).fill(0);
    const now = Date.now();
    hits.forEach(h => {
        if (!h.ts) return;
        const age = (now - new Date(h.ts).getTime()) / 3600000;
        if (age >= 0 && age < 24) buckets[23 - Math.floor(age)]++;
    });
    const max = Math.max(...buckets, 1);
    const W = 300, H = 40, bw = W / 24;
    const bars = buckets.map((v, i) =>
        `<rect x="${(i * bw).toFixed(1)}" y="${(H - v / max * H).toFixed(1)}" width="${(bw - 1).toFixed(1)}" height="${(v / max * H).toFixed(1)}" fill="var(--accent)" opacity="0.8"/>`).join('');
    return `<div style="margin-top:8px;"><div style="font-size:12px;letter-spacing:1px;color:var(--muted);margin-bottom:2px;">${tr('globe_last_24h')}</div>
        <svg viewBox="0 0 ${W} ${H}" style="width:100%;height:40px;display:block;">${bars}</svg></div>`;
}

$('cmod-close').addEventListener('click', () => $('country-modal').classList.add('hidden'));
$('country-modal').addEventListener('click', e => { if (e.target === $('country-modal')) $('country-modal').classList.add('hidden'); });

// BLOCK row on the attack card: is the address on the blocked_ips list, since when,
// and above all — does it attack even after the block? Then the router block is not effective.
function _fillBlockInfo(a) {
    const row = document.getElementById('ac-block-row');
    const el = document.getElementById('ac-block');
    if (!row || !el || typeof Blocked === 'undefined') return;
    const i = Blocked.info(a.src_ip);
    if (!i) { row.style.display = 'none'; return; }
    row.style.display = '';
    if (Blocked.afterBlock(a.src_ip, a.ts)) {
        el.textContent = tr('globe_block_after', {since: Blocked.when(a.src_ip)});
        el.style.color = 'var(--red)';
        el.title = tr('globe_block_after_title');
    } else if (Blocked.aegis(a.src_ip)) {
        el.textContent = tr('globe_block_aegis', {since: Blocked.when(a.src_ip)});
        el.style.color = 'var(--blue)';
        el.title = tr('globe_block_aegis_title', {sensor: Blocked.aegis(a.src_ip)});
    } else {
        el.textContent = tr('globe_block_since', {since: Blocked.when(a.src_ip)});
        el.style.color = 'var(--green)';
        el.title = i.comment ? tr('globe_block_comment', {comment: i.comment}) : '';
    }
}

function installHomeMarker() {
    homePoints.length = 0;
    homePoints.push({ lat: HOME.lat, lon: HOME.lon, color: '#00ffd5',
                      alt: 0.012, radius: 0.55, isHome: true });
    homeRings.length = 0;
    // Slow outer pulse (always visible) + fast inner blip
    homeRings.push({ lat: HOME.lat, lon: HOME.lon, maxR: 3.0, speed: 1.2,
                     period: 1600, color: t => `rgba(0,255,213,${0.55 * (1 - t)})` });
    homeRings.push({ lat: HOME.lat, lon: HOME.lon, maxR: 1.2, speed: 1.8,
                     period: 700,  color: t => `rgba(255,232,59,${0.6 * (1 - t)})` });
    globe.pointsData([...points, ...homePoints]);
    globe.ringsData([...rings, ...homeRings]);
}

function pushAttack(a, isNew = true) {
    if (!a.lat && !a.lon) return; // no arc without valid coordinates
    const ageSeconds = a.ts ? (Date.now() - new Date(a.ts).getTime()) / 1000 : (isNew ? 0 : MAX_AGE_S);
    if (!isNew && ageSeconds > MAX_AGE_S) return; // skip attacks older than 24h
    const proto = a.protocol || 'ssh';
    const [c1, c2] = getArcColor(proto, ageSeconds, a.src_ip);

    // Arc: start (origin, dim) → end (HOME, hot). Persistent.
    const arcObj = { startLat: a.lat, startLng: a.lon, endLat: HOME.lat, endLng: HOME.lon,
                     color: [c1, c2], phase: Math.random(), fresh: isNew,
                     attackTime: a.ts ? new Date(a.ts).getTime() : Date.now(),
                     src_ip: a.src_ip, country: a.country, isp: a.isp,
                     dst_port: a.dst_port, protocol: a.protocol };
    arcs.push(arcObj);
    arcTimestamps.push(Date.now());
    if (isNew) setTimeout(() => { arcObj.fresh = false; }, 8000);
    while (arcs.length > MAX_ARCS) { arcs.shift(); arcTimestamps.shift(); }

    points.push({ ...a, color: c1, radius: 0.3, alt: 0.01 });
    while (points.length > MAX_PTS) points.shift();

    // Country names on the globe are driven by _updateCountryLabels (at the centroid, with count).
    // Fallback for mobile/no geojson: label at the attack location.
    if (!_countriesGeo && a.country && !labels.some(l => l.country === a.country)) {
        labels.push({ lat: a.lat, lon: a.lon, country: a.country });
        while (labels.length > MAX_LABELS) labels.shift();
    }

    if (!_globePaused) _scheduleGlobeFlush();
    if (!GLOBE_OK) _globeFallbackPush(a); // the 2D feed is also filled by history from the snapshot

    if (isNew) {
        // Light up this place's arc for a few seconds, then let it settle.
        const hk = _flowKey(a.lat, a.lon);
        _hotFlows.set(hk, Date.now());
        setTimeout(() => { _hotFlows.delete(hk); _scheduleGlobeFlush(); }, HOT_MS + 50);
        const [r, g, b] = PROTO_RGB[proto] || _DEFAULT_RGB;
        if (!_isMobile) {
            const addRing = (ring, ttl) => {
                rings.push(ring);
                globe.ringsData(_allRings());
                setTimeout(() => {
                    const i = rings.indexOf(ring); if (i >= 0) rings.splice(i, 1);
                    globe.ringsData(_allRings());
                }, ttl);
            };
            // 3-wave shockwave burst at attack origin
            [
                { delay:   0, maxR: 2.0, speed: 5.0, period: 380, ttl: 1600 },
                { delay: 160, maxR: 3.8, speed: 3.2, period: 560, ttl: 2400 },
                { delay: 340, maxR: 5.5, speed: 2.0, period: 800, ttl: 3500 },
            ].forEach(({ delay, maxR, speed, period, ttl }) => setTimeout(() => addRing(
                { lat: a.lat, lon: a.lon, maxR, speed, period,
                  color: t => `rgba(${r},${g},${b},${((1 - t) * 0.92).toFixed(2)})` }, ttl
            ), delay));
            // 2-wave shield-hit at HOME
            [
                { delay:   0, maxR: 1.8, speed: 6.0, period: 320, ttl: 1400 },
                { delay: 280, maxR: 3.2, speed: 3.5, period: 550, ttl: 2200 },
            ].forEach(({ delay, maxR, speed, period, ttl }) => setTimeout(() => addRing(
                { lat: HOME.lat, lon: HOME.lon, maxR, speed, period,
                  color: t => `rgba(255,232,59,${((1 - t) * 0.95).toFixed(2)})` }, ttl
            ), delay));
        }

        acIp.textContent = a.src_ip;
        acCountry.textContent = a.country || '?';
        acIsp.textContent = a.isp || '—';
        acVec.textContent = `:${a.dst_port}/${(a.protocol||'').toUpperCase()}`;
        if (acHits) acHits.textContent = (_ipCounts.get(a.src_ip) || 1) + '×';
        _fillBlockInfo(a);
        card.classList.add('hot');
        clearTimeout(pushAttack._t);
        pushAttack._t = setTimeout(() => card.classList.remove('hot'), 10000);

        // Auto-centering removed — disrupts flow when many attacks arrive in batch

        playBeep('blip');

        const VEC_LABEL = { ssh: tr('globe_vec_ssh'), http: tr('globe_vec_http'), https: tr('globe_vec_https'), fail2ban: tr('globe_vec_fail2ban') };
        showToast({
            title: `${tr('globe_incoming')} — ${VEC_LABEL[proto] || proto.toUpperCase()}`,
            body: `${a.src_ip} · ${a.country || '?'}${a.isp ? ' · ' + a.isp : ''}`,
            color: PROTO_COLOR[proto] || 'var(--accent)',
            dedupKey: 'atk:' + a.src_ip,
            onClick: () => {
                const btn = document.querySelector('.tab-btn[data-tab="threat"]');
                if (btn && _activeTab !== 'threat') btn.click();
                centerGlobeOn(a.lat, a.lon);
            },
        });

        attackCount++;
        if (hudAttacks) hudAttacks.textContent = attackCount;
    }
}

// ── Attack stats panel: heat map hour × protocol + top attackers ─────────
// One hue, light → dark = few → many (magnitude); the row says which protocol.
// A click on a row label filters the globe and history; the cell tooltip gives the count.
function _statsHeatmap(el) {
    const now = Date.now();
    const rows = new Map();          // proto → Array(24), oldest first
    for (const a of _attackHistory) {
        const t = a.ts ? new Date(a.ts).getTime() : NaN;
        if (isNaN(t)) continue;
        const h = Math.floor((now - t) / 3600000);
        if (h < 0 || h >= 24) continue;
        const p = PROTO_ORDER.includes(a.protocol || 'fail2ban') ? (a.protocol || 'fail2ban') : 'other';
        if (!rows.has(p)) rows.set(p, new Array(24).fill(0));
        rows.get(p)[23 - h]++;
    }
    if (!rows.size) { el.innerHTML = ''; return 0; }
    const max = Math.max(1, ...[...rows.values()].flat());
    const order = [...rows.entries()].sort((a, b) => b[1].reduce((x, y) => x + y, 0) - a[1].reduce((x, y) => x + y, 0));
    const f = (typeof _attackHistFilter !== 'undefined') ? _attackHistFilter : 'all';
    const hourLbl = i => new Date(now - (23 - i) * 3600000).getHours();
    let total = 0;
    const body = order.map(([p, arr]) => {
        const sum = arr.reduce((x, y) => x + y, 0); total += sum;
        const name = p === 'other' ? tr('globe_lg_other') : (p === 'fail2ban' ? 'F2B' : p.toUpperCase());
        const cells = arr.map((n, i) => {
            const a = n ? 0.18 + 0.82 * Math.sqrt(n / max) : 0;
            return `<span class="hm-c" style="--a:${a.toFixed(2)}" title="${_escHtml(name)} · ${hourLbl(i)}:00 · ${n}"></span>`;
        }).join('');
        return `<button type="button" class="hm-lbl${f === p ? ' on' : ''}" data-proto="${p}" title="${tr('globe_lg_filter_hint')}"><i style="background:${p === 'other' ? '#8c9ba1' : PROTO_COLOR[p]}"></i>${_escHtml(name)}</button>`
             + `<div class="hm-row">${cells}</div><span class="hm-sum">${sum}</span>`;
    }).join('');
    const axis = [0, 6, 12, 18, 23].map(i => `<span style="left:${(i + 0.5) / 24 * 100}%">${String(hourLbl(i)).padStart(2, '0')}</span>`).join('');
    el.innerHTML = `<div class="hm-grid">${body}<span></span><div class="hm-axis">${axis}</div><span></span></div>`;
    return total;
}

function attackStatsUpdate() {
    const heatEl = $('ast-heat');
    const ipsEl  = $('ast-top-ips');
    const totalEl = $('ast-total');
    if (!heatEl) return;
    const total = _statsHeatmap(heatEl);
    if (totalEl) totalEl.textContent = total;

    const ipMap = new Map();
    for (const a of _attackHistory) {
        if (!a.src_ip) continue;
        const e = ipMap.get(a.src_ip) || { ip: a.src_ip, count: 0, protos: new Set(), last: '', a };
        e.count++; e.protos.add(a.protocol || 'fail2ban');
        if ((a.ts || '') > e.last) { e.last = a.ts || ''; e.a = a; }
        ipMap.set(a.src_ip, e);
    }
    const top = [...ipMap.values()].sort((x, y) => y.count - x.count).slice(0, 10);
    const canBlock = !_workMode && _lastCfg?.mikrotik_enabled && _isAuthenticated;
    ipsEl.innerHTML = top.map(e => {
        const blocked = Blocked.info(e.ip);
        const dots = [...e.protos].map(p => `<i style="background:${PROTO_COLOR[p] || '#8c9ba1'}" title="${_escHtml(p.toUpperCase())}"></i>`).join('');
        const star = (typeof _isWatched === 'function' && _isWatched(e.ip)) ? '<span class="hist-star">★</span>' : '';
        return `<div class="ta-row" data-ip="${_escHtml(e.ip)}" data-lat="${e.a.lat}" data-lon="${e.a.lon}">
            <div class="ta-main">
              <div class="ta-l1"><span class="ta-ip">${star}${_escHtml(e.ip)}</span>${blocked ? `<span class="ta-blk" title="${tr('pp_blocked')}">${PP_ICONS.block}</span>` : ''}<span class="ta-n">×${e.count}</span></div>
              <div class="ta-l2"><span>${_escHtml(e.a.country || '?')}${e.a.isp ? ' · ' + _escHtml(e.a.isp) : ''}</span><span class="hist-dots">${dots}</span><span>${timeAgo(e.last)}</span></div>
            </div>
            <span class="ta-acts">
              <button type="button" data-act="intel" title="${tr('pp_intel')}" aria-label="${tr('pp_intel')}">${PP_ICONS.intel}</button>
              <button type="button" data-act="watch" title="${tr('pp_watch')}" aria-label="${tr('pp_watch')}">${PP_ICONS.watch}</button>
              ${canBlock && !blocked ? `<button type="button" data-act="block" title="${tr('pp_block')}" aria-label="${tr('pp_block')}">${PP_ICONS.block}</button>` : ''}
              <button type="button" class="ip-more" data-ip="${_escHtml(e.ip)}" title="${tr('ux_ctx_more')}" aria-label="${tr('ux_ctx_more')}">⋯</button>
            </span>
        </div>`;
    }).join('') || emptyState('attacks');
}

$('ast-heat')?.addEventListener('click', e => {
    const b = e.target.closest('.hm-lbl');
    if (!b || typeof setProtoFilter !== 'function') return;
    const cur = (typeof _attackHistFilter !== 'undefined') ? _attackHistFilter : 'all';
    setProtoFilter(cur === b.dataset.proto ? 'all' : b.dataset.proto);
    attackStatsUpdate();
});
$('ast-top-ips')?.addEventListener('click', async e => {
    const row = e.target.closest('.ta-row');
    if (!row) return;
    const ip = row.dataset.ip;
    const act = e.target.closest('[data-act]')?.dataset.act;
    if (act === 'intel') { ipIntelOpen(ip); return; }
    if (act === 'watch') { await wlAdd(ip).catch(() => {}); showToast({ title: tr('pp_watch'), body: ip, color: 'var(--accent)' }); attackStatsUpdate(); return; }
    if (act === 'block') {
        if (!await uiConfirm(tr('pp_block_confirm', { ip }))) return;
        await mtBlockFromList(ip);
        setTimeout(() => Blocked.refresh().then(attackStatsUpdate), 1800);
        return;
    }
    const lat = parseFloat(row.dataset.lat), lon = parseFloat(row.dataset.lon);
    if (!isNaN(lat) && !isNaN(lon)) { centerGlobeOn(lat, lon); openPlacePanel(_flowKey(lat, lon)); }
});

document.addEventListener('alert:lang', () => attackStatsUpdate());

// Recolor arcs by age and by Aegis blocks — only push arc data, not points/labels
function recolorArcs() {
    const now = Date.now();
    arcs.forEach((arc, i) => {
        const attackTime = arc.attackTime || arcTimestamps[i];
        const ageSeconds = attackTime ? (now - attackTime) / 1000 : MAX_AGE_S;
        arc.color = getArcColor(arc.protocol || 'ssh', ageSeconds, arc.src_ip);
    });
    if (!_globePaused) _globeFlushArcsOnly();
}

// Periodically recolor arcs based on age (every 30 seconds)
setInterval(() => {
    if (_globePaused) return;
    const now = Date.now();
    const cutoff = now - MAX_AGE_S * 1000;
    // Prune arcs older than 24h
    for (let i = arcs.length - 1; i >= 0; i--) {
        const attackTime = arcs[i].attackTime || arcTimestamps[i];
        if (attackTime && attackTime < cutoff) {
            arcs.splice(i, 1);
            arcTimestamps.splice(i, 1);
        }
    }
    recolorArcs();
}, 30000);

// ================================================================
// GLOBE VIEW MODES — ARCS / HEAT (hex-bin density) / POINTS
// ================================================================
if (typeof globe.hexBinPointsData === 'function') {
    globe.hexBinPointLat(d => d.lat).hexBinPointLng(d => d.lon)
        .hexBinResolution(3)
        .hexBinMerge(true)
        .hexBinPointWeight(1)
        .hexAltitude(d => Math.min(0.3, 0.02 + d.sumWeight * 0.01))
        .hexTopColor(d => `rgba(255,${Math.max(0, 200 - d.sumWeight * 14)},0,0.85)`)
        .hexSideColor(d => `rgba(255,${Math.max(0, 200 - d.sumWeight * 14)},0,0.45)`);
}
// larger points in POINTS mode
globe.pointRadius(d => (_globeViewMode === 'points' ? 1.8 : 1) * (d.radius ?? 0.3));

function _setGlobeView(mode) {
    _globeViewMode = mode;
    UIState.set('globe-view', mode);
    _viewBtnState();
    _globeFlush();
}

$('globe-view-btn')?.addEventListener('click', () => {
    const order = ['arcs', 'heat', 'points'];
    _setGlobeView(order[(order.indexOf(_globeViewMode) + 1) % order.length]);
});
function _viewBtnState() {
    const btn = $('globe-view-btn');
    if (!btn) return;
    btn.classList.toggle('on', _globeViewMode !== 'arcs');
    btn.title = `${tr('gt_view')} — ${tr({ arcs: 'gt_view_arcs', heat: 'gt_view_heat', points: 'gt_view_points' }[_globeViewMode] || 'gt_view_arcs')}`;
    btn.setAttribute('aria-label', btn.title);
}
_viewBtnState();
document.addEventListener('alert:lang', () => setTimeout(_viewBtnState));

// ================================================================
// TIMELINE REPLAY — replay of attacks over 24h (1h ≈ 1s)
// ================================================================
const _replay = { active: false, timer: null };

function replayStart() {
    if (_replay.active) return;
    const hist = [..._attackHistory]
        .filter(a => a.ts && (a.lat || a.lon))
        .sort((a, b) => (a.ts < b.ts ? -1 : 1));
    if (!hist.length) {
        showToast({ title: tr('globe_replay'), body: tr('globe_replay_none'), color: 'var(--muted)' });
        return;
    }
    _replay.active = true;
    _globePaused = true; // pause live flushes for the duration of the replay
    $('replay-bar').classList.remove('hidden');
    $('globe-replay-btn').classList.add('on');

    const t0 = Date.now() - 24 * 3600 * 1000, t1 = Date.now();
    let simT = t0, idx = 0, lastPush = 0;
    const rArcs = [], rPts = [];
    globe.arcsData([]);
    globe.pointsData([...homePoints]);
    globe.labelsData([]);

    _replay.timer = setInterval(() => {
        simT += 3600 * 1000 / 4; // tick 250 ms → 1h за 1s
        while (idx < hist.length && new Date(hist[idx].ts).getTime() <= simT) {
            const a = hist[idx++];
            const [c1, c2] = getArcColor(a.protocol || 'ssh', 0, a.src_ip);
            rArcs.push({ startLat: a.lat, startLng: a.lon, endLat: HOME.lat, endLng: HOME.lon,
                         color: [c1, c2], stroke: 0.4, protocol: a.protocol, country: a.country,
                         src_ip: a.src_ip, isp: a.isp, dst_port: a.dst_port });
            rPts.push({ ...a, color: c1, radius: 0.35, alt: 0.01 });
            lastPush = simT;
        }
        globe.arcsData([...rArcs]);
        globe.pointsData([...rPts, ...homePoints]);
        const d = new Date(simT);
        $('replay-time').textContent =
            d.getHours().toString().padStart(2, '0') + ':' + d.getMinutes().toString().padStart(2, '0');
        $('replay-progress').style.width = ((simT - t0) / (t1 - t0) * 100).toFixed(1) + '%';
        if (simT >= t1) replayStop();
    }, 250);
}

function replayStop() {
    if (!_replay.active) return;
    clearInterval(_replay.timer);
    _replay.active = false;
    $('replay-bar').classList.add('hidden');
    $('globe-replay-btn').classList.remove('on');
    _globePaused = false;
    _globeFlush();
}

$('globe-replay-btn')?.addEventListener('click', () => _replay.active ? replayStop() : replayStart());
$('replay-stop')?.addEventListener('click', replayStop);

// ================================================================
// HOT ZONES — pulsing red rings at the top countries over the last hour
// ================================================================
function updateHotZones() {
    if (_replay.active) return; // do not disturb during replay
    const cutoff = Date.now() - 3600 * 1000;
    const byCountry = new Map(); // country → { n, lat, lon }
    for (const a of _attackHistory || []) {
        if (!a.country || a.protocol === 'who') continue;
        if (a.ts && new Date(a.ts).getTime() < cutoff) continue;
        if (!a.lat && !a.lon) continue;
        const e = byCountry.get(a.country) || { n: 0, lat: a.lat, lon: a.lon };
        e.n++;
        byCountry.set(a.country, e);
    }
    const top = [...byCountry.entries()]
        .sort((x, y) => y[1].n - x[1].n)
        .slice(0, 5)
        .filter(([, e]) => e.n >= 2); // at least 2 attacks, so it is not noise

    hotRings.length = 0;
    const maxN = top.length ? top[0][1].n : 1;
    top.forEach(([, e]) => {
        const intensity = 0.4 + 0.5 * (e.n / maxN);
        hotRings.push({
            lat: e.lat, lon: e.lon,
            maxR: 3 + 4 * (e.n / maxN), speed: 1.6, period: 1400,
            color: t => `rgba(255,40,60,${((1 - t) * intensity).toFixed(2)})`,
        });
    });
    if (GLOBE_OK && !_globePaused) globe.ringsData(_allRings());
}
setInterval(updateHotZones, 20000);

// Toggle for country names: all (with muted non-attacking) / attacking only
$('globe-labels-btn')?.addEventListener('click', () => {
    _labelsAllCountries = !_labelsAllCountries;
    UIState.set('globe-labels-all', _labelsAllCountries);
    const btn = $('globe-labels-btn');
    if (btn) btn.classList.toggle('on', _labelsAllCountries);
    _updateCountryLabels();
});
if ($('globe-labels-btn') && _labelsAllCountries) {
    $('globe-labels-btn').classList.add('on');
}


document.querySelectorAll('.gw-btn').forEach(b => b.addEventListener('click', () => setGlobeWindow(+b.dataset.h)));
document.querySelectorAll('.gw-btn').forEach(b => b.classList.toggle('on', +b.dataset.h === _globeWinH));
if (_globeWinH > 24) _loadPlaces(true);

// Mobile: legend on tap (otherwise it covers half of the globe).
(function () {
    const b = document.getElementById('globe-legend-btn');
    const p = document.getElementById('globe-panel');
    if (b && p) b.addEventListener('click', () => p.classList.toggle('legend-open'));
})();


// ── Place panel ─────────────────────────────────────────────────
// Click on an arc or a point: what comes from that place (1° grid) in the current
// window — counts, protocols, the last 24 h by hour and the addresses with actions.
// Values go through data-* attributes and one delegated handler, never into onclick.
let _placeKey = null;
const _ppIcon = d => `<svg viewBox="0 0 24 24" aria-hidden="true">${d}</svg>`;
const PP_ICONS = {
    intel: _ppIcon('<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>'),
    watch: _ppIcon('<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>'),
    block: _ppIcon('<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>'),
};

function _placeData(key) {
    const g = _windowGroups('all').get(key);
    const recs = arcs.filter(a => a.startLat != null && _flowKey(a.startLat, a.startLng) === key);
    const perIp = new Map();
    for (const r of recs) {
        if (!r.src_ip) continue;
        const e = perIp.get(r.src_ip) || { ip: r.src_ip, n: 0, protos: new Set(), last: 0, isp: r.isp };
        e.n++; e.protos.add(r.protocol || 'ssh'); e.last = Math.max(e.last, r.attackTime || 0);
        perIp.set(r.src_ip, e);
    }
    for (const ip of (g ? g.ips : [])) if (!perIp.has(ip)) perIp.set(ip, { ip, n: 0, protos: new Set(), last: 0 });
    const hours = new Array(24).fill(0), now = Date.now();
    for (const r of recs) {
        const h = Math.floor((now - (r.attackTime || 0)) / 3600000);
        if (h >= 0 && h < 24) hours[23 - h]++;
    }
    return { g, ips: [...perIp.values()].sort((a, b) => (b.n - a.n) || (b.last - a.last)), hours };
}

function openPlacePanel(key) {
    _placeKey = key;
    let el = document.getElementById('place-panel');
    if (!el) {
        el = document.createElement('aside');
        el.id = 'place-panel';
        el.className = 'place-panel';
        el.setAttribute('role', 'dialog');
        document.getElementById('globe-panel').appendChild(el);
        el.addEventListener('click', _placeAction);
    }
    _renderPlacePanel();
}

function closePlacePanel() {
    _placeKey = null;
    document.getElementById('place-panel')?.remove();
}

function _renderPlacePanel() {
    const el = document.getElementById('place-panel');
    if (!el || !_placeKey) return;
    const { g, ips, hours } = _placeData(_placeKey);
    if (!g) { el.innerHTML = `<div class="pp-head"><b>${tr('pp_title')}</b><button type="button" class="pp-x" data-act="close" aria-label="${tr('pp_close')}">×</button></div><div class="pp-empty">${tr('pp_none')}</div>`; return; }
    const L = g.latest;
    const blocked = ips.filter(i => _isBlockedIp(i.ip)).length;
    const open = ips.filter(i => !_isBlockedIp(i.ip)).map(i => i.ip);
    const total = [...g.protos.values()].reduce((a, b) => a + b, 0) || 1;
    const bar = [...g.protos.entries()].sort((a, b) => b[1] - a[1]).map(([p, n]) =>
        `<span style="flex:${n};background:${PROTO_COLOR[PROTO_ORDER.includes(p) ? p : 'smtp']}" title="${_escHtml(p.toUpperCase())}: ${n}"></span>`).join('');
    const protoList = [...g.protos.entries()].sort((a, b) => b[1] - a[1]).map(([p, n]) =>
        `<span class="pp-pr"><i style="background:${PROTO_COLOR[PROTO_ORDER.includes(p) ? p : 'smtp']}"></i>${_escHtml(p.toUpperCase())} ${Math.round(100 * n / total)} %</span>`).join('');
    const hmax = Math.max(1, ...hours);
    const spark = hours.map((n, i) => `<span style="height:${Math.round(100 * n / hmax)}%" title="${tr('pp_hour_ago', { h: 23 - i })}: ${n}"></span>`).join('');
    const rows = ips.slice(0, 12).map(i => {
        const b = _isBlockedIp(i.ip);
        const dots = [...i.protos].map(p => `<i style="background:${PROTO_COLOR[PROTO_ORDER.includes(p) ? p : 'smtp']}" title="${_escHtml(p.toUpperCase())}"></i>`).join('');
        return `<tr><td class="pp-ip">${_ipText(i.ip)}</td><td class="pp-dots">${dots}</td><td class="pp-num">${i.n || '—'}</td>`
             + `<td><span class="pp-tag ${b ? 'blk' : 'opn'}">${tr(b ? 'pp_blocked' : 'pp_open')}</span></td>`
             + `<td class="pp-acts"><button type="button" data-act="intel" data-ip="${_escHtml(i.ip)}" title="${tr('pp_intel')}" aria-label="${tr('pp_intel')}">${PP_ICONS.intel}</button>`
             + `<button type="button" data-act="watch" data-ip="${_escHtml(i.ip)}" title="${tr('pp_watch')}" aria-label="${tr('pp_watch')}">${PP_ICONS.watch}</button>`
             + (b ? '' : `<button type="button" class="auth-only" data-act="block" data-ip="${_escHtml(i.ip)}" title="${tr('pp_block')}" aria-label="${tr('pp_block')}">${PP_ICONS.block}</button>`)
             + `<button type="button" class="ip-more" data-ip="${_escHtml(i.ip)}" title="${tr('ux_ctx_more')}" aria-label="${tr('ux_ctx_more')}">⋯</button>`
             + `</td></tr>`;
    }).join('');
    el.innerHTML = `
      <div class="pp-head"><div><b>${_escHtml(L.country || '?')}</b>
        <div class="pp-sub">≈ ${Number(L.startLat).toFixed(0)}°, ${Number(L.startLng).toFixed(0)}° · ${_escHtml(L.isp || '')}</div></div>
        <button type="button" class="pp-x" data-act="close" aria-label="${tr('pp_close')}">×</button></div>
      <div class="pp-kpis">
        <div><span>${g.n.toLocaleString(currentLang)}</span>${tr('pp_attacks_in', { win: _winText(_globeWinH) })}</div>
        <div><span>${g.n1h}</span>${tr('pp_last_hour')}</div>
        <div><span>${ips.length}</span>${tr('pp_addresses')}</div>
        <div><span>${blocked}</span>${tr('pp_blocked_n')}</div></div>
      <div class="pp-sec">${tr('pp_protocols')}</div>
      <div class="pp-bar">${bar}</div><div class="pp-prs">${protoList}</div>
      <div class="pp-sec">${tr('pp_hourly')}</div>
      <div class="pp-spark">${spark}</div>
      <div class="pp-sec">${tr('pp_top_ips')}</div>
      <table class="pp-tbl"><tbody>${rows}</tbody></table>
      ${open.length ? `<button type="button" class="pp-blockall auth-only" data-act="blockall">${tr('pp_block_all', { n: open.length })}</button>` : ''}`;
    el.querySelectorAll('.auth-only').forEach(b => b.classList.toggle('hidden', typeof _isAuthenticated !== 'undefined' && !_isAuthenticated));
}

async function _placeAction(e) {
    const b = e.target.closest('[data-act]');
    if (!b) return;
    const ip = b.dataset.ip;
    switch (b.dataset.act) {
        case 'close': closePlacePanel(); break;
        case 'intel': if (typeof ipIntelOpen === 'function') ipIntelOpen(ip); break;
        case 'watch':
            await wlAdd(ip).catch(() => {});
            showToast({ title: tr('pp_watch'), body: ip, color: 'var(--accent)' });
            break;
        case 'block':
            if (!await uiConfirm(tr('pp_block_confirm', { ip }))) return;
            await mtBlockFromList(ip);
            setTimeout(() => Blocked.refresh().then(_renderPlacePanel), 1800);
            break;
        case 'blockall': {
            const ips = _placeData(_placeKey).ips.filter(i => !_isBlockedIp(i.ip)).map(i => i.ip).slice(0, 200);
            if (!ips.length || !await uiConfirm(tr('globe_bulk_confirm', { n: ips.length }))) return;
            const r = await fetch('/api/mikrotik/block-batch', { method: 'POST', headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ ips, timeout: '1w' }) }).then(x => x.json()).catch(() => ({ ok: false }));
            showToast({ title: r.ok ? tr('globe_bulk_title') : tr('globe_bulk_failed'),
                        body: r.ok ? tr('globe_bulk_blocked', { n: r.blocked }) : (r.error || '?'),
                        color: r.ok ? 'var(--green)' : 'var(--red)' });
            setTimeout(() => Blocked.refresh().then(_renderPlacePanel), 1800);
            break;
        }
    }
}
document.addEventListener('keydown', e => { if (e.key === 'Escape' && _placeKey) closePlacePanel(); });
document.addEventListener('alert:lang', _renderPlacePanel);
setInterval(_renderPlacePanel, 15000);
