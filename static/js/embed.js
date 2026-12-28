// embed.js: the globe alone, inside the phone application (static/globe.html, routes/embed.py).
// 01-globe.js draws; this file gives it what 02-devices.js and 03-core.js give it on the web, for a session that only reads:
// the attacks of 24 h, new ones as they come, and which addresses are blocked. A hidden page draws nothing and has no socket.

const _BASE = '/embed/globe';
const STATE_MS = 60000;

// Names 01-globe.js expects from the other files of the web.
const _activeTab = 'threat';
const _isAuthenticated = false;             // hides everything that writes
let _attackHistory = [];
const _ipCounts = new Map();
let _attackHistFilter = 'all';

function setProtoFilter(f) {
    _attackHistFilter = f || 'all';
    _globeFlush();
}

function _remember(a) {
    _attackHistory.push(a);
    _ipCounts.set(a.src_ip, (_ipCounts.get(a.src_ip) || 0) + 1);
}

// Attacks show on the globe and its card; a message over a small globe would only cover it.
const _webToast = showToast;
showToast = o => { if (!String(o.dedupKey || '').startsWith('atk:')) _webToast(o); };

let _ws = null, _retry = 0, _retryTimer = null, _stateTimer = null, _started = false;

const _hidden = () => document.hidden;
const _ended = () => location.replace(`${_BASE}/ended?look=${document.body.dataset.look}&lang=${currentLang}`);

function _note(key) {
    const el = $('embed-note');
    el.textContent = key ? tr(key) : '';
    el.classList.toggle('hidden', !key);
}

// The camera sees 50 degrees from top to bottom: on a tall screen it must stand farther for the globe to fit from side to side.
function _altitude() {
    const el = $('globe-viz'), half = Math.atan(Math.tan(25 * Math.PI / 180) * el.clientWidth / (el.clientHeight || 1));
    return Math.max(el.clientHeight <= 300 ? 1.85 : 2.2, 1.08 / Math.sin(half) - 1);    // the small window has no controls to leave room for
}

// The application changes the window (small, whole screen, turned phone): the globe fits again, the place it shows stays.
let _fitTimer = null;
window.addEventListener('resize', () => {
    clearTimeout(_fitTimer);
    _fitTimer = setTimeout(() => {
        if (!_started) return;
        const { lat, lng } = globe.pointOfView();
        globe.pointOfView({ lat, lng, altitude: _altitude() }, 300);
    }, 150);
});

async function _loadState() {
    const r = await fetch(`${_BASE}/state`);
    if (r.status === 401) { _ended(); return false; }
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const d = await r.json();
    _lastCfg = { aegis_enabled: true };
    document.body.classList.toggle('work-mode', d.work_mode);
    $('globe-credit').hidden = !d.geo_dbip;
    Blocked.map = new Map(Object.entries(d.blocked).map(([ip, b]) => [ip, {
        since: b.since ? new Date(b.since.replace(' ', 'T')).getTime() : NaN, label: b.since, comment: b.comment }]));
    HOME = { lat: d.home_lat, lon: d.home_lon, country: d.home_country };
    installHomeMarker();
    if (!_started) {
        _started = true;
        globe.pointOfView({ lat: HOME.lat, lng: HOME.lon, altitude: _altitude() }, 0);
        loadCountryPolygons();
    }
    if (!_globePaused) recolorArcs();
    return true;
}

function _snapshot(m) {
    const wasPaused = _globePaused;
    _globePaused = true;
    arcs.length = arcTimestamps.length = points.length = labels.length = 0;
    _attackHistory = [];
    _ipCounts.clear();
    for (const list of [m.bans, m.attacks, m.proxy_attacks]) for (const a of list) { pushAttack(a, false); _remember(a); }
    _globePaused = wasPaused;
    if (_globePaused) return;
    _globeFlush();
    refreshCountryPolygons();
    updateHotZones();
}

async function _connect() {
    clearTimeout(_retryTimer);
    if (_hidden() || _ws) return;
    try {
        if (!await _loadState()) return;
    } catch (e) { _later(); return; }
    if (_hidden() || _ws) return;
    const ws = _ws = new WebSocket(`${location.protocol === 'https:' ? 'wss:' : 'ws:'}//${location.host}${_BASE}/live`);
    ws.onmessage = ev => {
        const m = JSON.parse(ev.data);
        if (m.type === 'snapshot') { _retry = 0; _note(''); _snapshot(m); return; }
        _remember(m);
        pushAttack(m, true);
        refreshCountryPolygons();
    };
    ws.onclose = ev => {
        if (_ws !== ws) return;             // closed here because the page is hidden
        _ws = null;
        if (ev.code === 4401) _ended(); else _later();
    };
    clearInterval(_stateTimer);
    _stateTimer = setInterval(() => _loadState().catch(() => {}), STATE_MS);
}

function _later() {
    if (_hidden()) return;
    _note('globe_embed_offline');
    clearTimeout(_retryTimer);
    _retryTimer = setTimeout(_connect, Math.min(30000, 1000 * 2 ** Math.min(_retry++, 5)) + Math.random() * 1000);
}

function _disconnect() {
    clearTimeout(_retryTimer);
    clearInterval(_stateTimer);
    const ws = _ws;
    _ws = null;
    if (ws) ws.close();
    if (_replay.active) { replayStop(); _globePaused = true; }
}

document.addEventListener('visibilitychange', () => { if (_hidden()) _disconnect(); else _connect(); });

// Three.js draws every half-transparent two-sided surface twice and looks its program up again each time. Here one pass looks the
// same and costs a third. Countries and points appear later, so new ones are looked for from time to time.
setInterval(() => {
    if (!_hidden() && GLOBE_OK) globe.scene().traverse(o => { for (const m of [o.material].flat()) if (m) m.forceSinglePass = true; });
}, 2000);

// The records are of the last 24 h only.
setInterval(() => {
    const since = Date.now() - 24 * 3600 * 1000;
    if (!_hidden()) _attackHistory = _attackHistory.filter(a => !a.ts || new Date(a.ts).getTime() >= since);
}, 600000);

$('ac-ip').addEventListener('click', () => {
    const ip = $('ac-ip').textContent;
    if (ip && !ip.includes('-')) location.href = _addressLink(ip);
});

applyLook({ preset: document.body.dataset.look, accent: null });
applyFx(false);
if (_hidden()) { globe.pauseAnimation(); _globePaused = true; }
_connect();
