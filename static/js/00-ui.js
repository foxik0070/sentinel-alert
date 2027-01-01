// 00-ui.js — shared UI utilities: UI state persistence (localStorage), toast notifications
// Loaded first — the other modules use UIState and showToast.

// ── 401 response: say so, do not stay silent ──────────────────────────────────
// API data is behind login. The frontend, however, reacted to 401 in ONE place
// out of ninety-nine `fetch` calls — everywhere else the response was dropped and
// nothing was drawn. A logged-out user saw empty panels without any message
// and had no way to tell they should log in.
//
// Solved with a single wrapper around `fetch`, not by touching every call. The login
// path is an exception: there 401 means wrong credentials and the form shows the message.
(function _reportLoggedOut() {
    const ORIGINAL = window.fetch;
    let alreadyNotified = false;

    function showLogin() {
        if (alreadyNotified) return;          // parallel requests would repeat the message
        // A logged-out visitor should see the GLOBE and the LOGIN button in the header,
        // not a window that covers it right away. The window opens by itself only when
        // an existing login has expired — otherwise there would be no way to tell why
        // data stopped arriving.
        if (typeof _isAuthenticated === 'undefined' || !_isAuthenticated) return;
        alreadyNotified = true;
        const overlay = document.getElementById('login-overlay');
        const errEl = document.getElementById('login-err');
        if (errEl) errEl.textContent = tr('core_session_expired_relogin');
        if (overlay) overlay.classList.remove('hidden');
        if (typeof showToast === 'function') {
            showToast(tr('core_session_expired_relogin'), 'warn');
        }
    }

    window.fetch = async function (input, init) {
        const r = await ORIGINAL(input, init);
        try {
            const url = String(typeof input === 'string' ? input : (input && input.url) || '');
            if (r.status === 401 && url.indexOf('/api/') !== -1
                    && url.indexOf('/api/login') === -1) {
                showLogin();
            }
            // After a successful login the message may appear again when the token expires.
            if (r.ok && url.indexOf('/api/login') !== -1) alreadyNotified = false;
        } catch (e) { /* evaluation must not break the response */ }
        return r;
    };
})();

const UIState = {
    get(key, fallback = null) {
        try {
            const v = localStorage.getItem('sentinel-ui-' + key);
            return v === null ? fallback : JSON.parse(v);
        } catch { return fallback; }
    },
    set(key, val) {
        try { localStorage.setItem('sentinel-ui-' + key, JSON.stringify(val)); } catch {}
    },
};

// ================================================================
// TOAST NOTIFICATIONS — "◤ INCOMING — SSH BRUTE-FORCE from RU"
// ================================================================
const _toastStack = (() => {
    const el = document.createElement('div');
    el.className = 'toast-stack';
    document.body.appendChild(el);
    return el;
})();

const _toastRecent = new Map(); // dedupKey → last shown timestamp
const TOAST_DEDUP_MS = 60000;   // same key max 1× per minute
const TOAST_MAX_VISIBLE = 4;

// ── Event center: every toast is also kept here, so it can be found after it disappears ─────────
const EventLog = {
    MAX: 200, GROUP_MS: 5 * 60 * 1000,
    list: UIState.get('events', []),
    unread: 0,
    type(color) { return color === 'var(--red)' ? 'alert' : color === 'var(--yellow)' ? 'warn' : 'info'; },
    muted(t) { return (UIState.get('ev-mute', []) || []).includes(t); },
    push(title, body, color) {
        const t = EventLog.type(color), now = Date.now();
        const last = EventLog.list[0];
        if (last && last.title === title && last.body === body && now - last.ts < EventLog.GROUP_MS) { last.n = (last.n || 1) + 1; last.ts = now; }
        else EventLog.list.unshift({ ts: now, type: t, title, body, n: 1 });
        if (EventLog.list.length > EventLog.MAX) EventLog.list.length = EventLog.MAX;
        UIState.set('events', EventLog.list);
        if (!EventLog.muted(t)) EventLog.unread++;
        document.dispatchEvent(new CustomEvent('alert:events'));
    },
    clear() { EventLog.list = []; EventLog.unread = 0; UIState.set('events', []); document.dispatchEvent(new CustomEvent('alert:events')); },
};

function showToast({ title, body = '', color = 'var(--accent)', ttl = 6000, dedupKey = null, onClick = null }) {
    if (dedupKey) {
        const last = _toastRecent.get(dedupKey) || 0;
        if (Date.now() - last < TOAST_DEDUP_MS) return;
        _toastRecent.set(dedupKey, Date.now());
        if (_toastRecent.size > 300) {
            const cutoff = Date.now() - TOAST_DEDUP_MS * 2;
            for (const [k, t] of _toastRecent) if (t < cutoff) _toastRecent.delete(k);
        }
    }
    EventLog.push(title, body, color);
    if (EventLog.muted(EventLog.type(color))) return;   // muted type: only kept in the event center
    while (_toastStack.children.length >= TOAST_MAX_VISIBLE) _toastStack.firstChild.remove();

    const el = document.createElement('div');
    el.className = 'toast';
    el.style.borderLeftColor = color;
    const titleEl = document.createElement('div');
    titleEl.className = 'toast-title';
    titleEl.style.color = color;
    titleEl.textContent = '◤ ' + title;   // textContent — data may contain attacker-controlled strings
    el.appendChild(titleEl);
    if (body) {
        const bodyEl = document.createElement('div');
        bodyEl.className = 'toast-body';
        bodyEl.textContent = body;
        el.appendChild(bodyEl);
    }
    el.addEventListener('click', () => { el.remove(); if (onClick) onClick(); });
    _toastStack.appendChild(el);
    setTimeout(() => {
        el.classList.add('out');
        setTimeout(() => el.remove(), 350);
    }, ttl);
}

// ================================================================
// BROWSER NOTIFIKACE — native Notification API, opt-in
// ================================================================
let _notifyEnabled = UIState.get('browser-notify', false);

function browserNotifyEnabled() { return _notifyEnabled && Notification?.permission === 'granted'; }

async function setBrowserNotify(on) {
    if (on && Notification?.permission !== 'granted') {
        const perm = await Notification.requestPermission();
        if (perm !== 'granted') { _notifyEnabled = false; UIState.set('browser-notify', false); return false; }
    }
    _notifyEnabled = on;
    UIState.set('browser-notify', on);
    return on;
}

// Sends a native notification only when the tab is in the background (otherwise a toast is enough)
function browserNotify(title, body) {
    if (!browserNotifyEnabled() || !document.hidden) return;
    try {
        const n = new Notification('◤ ' + title, { body, tag: 'sentinel', renotify: false });
        n.onclick = () => { window.focus(); n.close(); };
        setTimeout(() => n.close(), 8000);
    } catch {}
}

// ================================================================
// VISUAL FX MODE — CRT flicker, glitch, hex-grid, tab transitions
// ================================================================
function applyFx(on) {
    document.body.classList.toggle('fx-on', on);
    UIState.set('fx', on);
}
applyFx(UIState.get('fx', !window.matchMedia('(prefers-reduced-motion: reduce)').matches));

// ================================================================
// SOUND FX — Web Audio, no assets. Default OFF.
// ================================================================
let _sndOn = UIState.get('sound', false);
let _audioCtx = null;
let _lastBeep = 0;

function setSound(on) {
    _sndOn = on;
    UIState.set('sound', on);
    if (on) _initAudio();
}

function _initAudio() {
    try { _audioCtx = _audioCtx || new (window.AudioContext || window.webkitAudioContext)(); } catch {}
}
// AudioContext may only be created after the first user gesture
document.addEventListener('pointerdown', () => { if (_sndOn) _initAudio(); });

function playBeep(kind = 'blip') {
    if (!_sndOn || !_audioCtx || _audioCtx.state !== 'running') return;
    const now = Date.now();
    if (kind === 'blip' && now - _lastBeep < 2000) return; // burst throttle
    _lastBeep = now;
    const t = _audioCtx.currentTime;
    const osc = _audioCtx.createOscillator();
    const g = _audioCtx.createGain();
    osc.connect(g); g.connect(_audioCtx.destination);
    if (kind === 'alarm') {
        osc.type = 'square';
        osc.frequency.setValueAtTime(220, t);
        osc.frequency.setValueAtTime(160, t + 0.15);
        g.gain.setValueAtTime(0.06, t);
        g.gain.exponentialRampToValueAtTime(0.001, t + 0.4);
        osc.start(t); osc.stop(t + 0.4);
    } else {
        osc.type = 'sine';
        osc.frequency.setValueAtTime(880, t);
        g.gain.setValueAtTime(0.04, t);
        g.gain.exponentialRampToValueAtTime(0.001, t + 0.12);
        osc.start(t); osc.stop(t + 0.12);
    }
}

// ================================================================
// BOOT SEQUENCE — "SYSTEM INIT" terminal log on load
// ================================================================
(function bootSequence() {
    if (!document.body.classList.contains('fx-on')) return;
    if (new URLSearchParams(location.search).get('solo')) return;
    const ov = document.createElement('div');
    ov.id = 'boot-overlay';
    ov.innerHTML = '<pre id="boot-log"></pre><div id="boot-skip">' + _escHtml(tr('core_boot_skip')) + '</div>';
    document.body.appendChild(ov);
    const lines = [
        '> SENTINEL-ALERT // GRID  ' + ((document.querySelector('.ht-ver') || {}).textContent || '').replace(/\s+/g, ''),
        tr('core_boot_core'),
        tr('core_boot_ui_modules'),
        tr('core_boot_geoip'),
        tr('core_boot_threat_feed'),
        tr('core_boot_nominal'),
    ];
    const log = ov.querySelector('#boot-log');
    let i = 0, closed = false;
    const timer = setInterval(() => {
        if (i < lines.length) log.textContent += lines[i++] + '\n';
        else { clearInterval(timer); setTimeout(close, 350); }
    }, 130);
    function close() {
        if (closed) return;
        closed = true;
        clearInterval(timer);
        ov.classList.add('boot-out');
        setTimeout(() => ov.remove(), 400);
        document.removeEventListener('keydown', close, true);
    }
    document.addEventListener('keydown', close, true);
    ov.addEventListener('click', close);
})();

// ================================================================
// GAUGE RING — circular progress around stat values (conic-gradient)
// ================================================================
function setGauge(id, frac, color) {
    const el = document.getElementById(id);
    if (!el) return;
    const pct = Math.max(0, Math.min(100, Math.round((frac || 0) * 100)));
    el.style.setProperty('--p', pct);
    if (color) el.style.setProperty('--gauge-color', color);
    el.title = pct + '%';
}

// ================================================================
// WATCHLIST — watched IPs/prefixes/CIDRs (highlighting + alerts)
// ================================================================
let WATCHLIST = new Set();

function _isWatched(ip) {
    if (!ip) return false;
    if (WATCHLIST.has(ip)) return true;
    for (const w of WATCHLIST)
        if (w.endsWith('.') && ip.startsWith(w)) return true;
    return false;
}

function refreshWatchlist() {
    return fetch('/api/watchlist').then(r => r.ok ? r.json() : [])
        .then(l => { WATCHLIST = new Set(l || []); })
        .catch(() => {});
}
// Loaded only after the login check (03-core.js) — returned 401 to logged-out users.

function wlAdd(entry) {
    return fetch('/api/watchlist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ip: entry }),
    }).then(r => r.json()).then(j => {
        if (j.watchlist) WATCHLIST = new Set(j.watchlist);
        return j;
    });
}

function wlDel(entry) {
    return fetch('/api/watchlist/' + encodeURIComponent(entry), { method: 'DELETE' })
        .then(r => r.json()).then(j => {
            if (j.watchlist) WATCHLIST = new Set(j.watchlist);
            return j;
        });
}

// ================================================================
// PWA — registrace service workeru (offline shell, installable)
// ================================================================
if ('serviceWorker' in navigator && !new URLSearchParams(location.search).get('solo') && !document.body.classList.contains('embed')) {
    window.addEventListener('load', () => {
        navigator.serviceWorker.register('/sw.js').catch(() => {}); // silent fail (http/localhost without TLS)
    });
}

// ================================================================
// COUNT-UP — smooth animation of numeric values in stat elements
// ================================================================
function countUp(el, to, dur = 600) {
    if (!el) return;
    const from = parseFloat(String(el.textContent).replace(/[^\d.-]/g, '')) || 0;
    to = Number(to) || 0;
    if (from === to) { el.textContent = to.toLocaleString(); return; }
    const t0 = performance.now();
    const step = (t) => {
        const p = Math.min(1, (t - t0) / dur);
        const eased = 1 - Math.pow(1 - p, 3); // easeOutCubic
        el.textContent = Math.round(from + (to - from) * eased).toLocaleString();
        if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
}

// ── Confirmation dialogs ─────────────────────────────────────────────────────
// Native confirm()/alert()/prompt() are NOT SHOWN AT ALL in embedded browsers (Android
// WebView without onJsConfirm, HA Companion, Fully Kiosk) and return
// false/null. The action then ends silently with no request and no message — that is exactly
// what "the service cannot be deleted" looked like. These dialogs are plain HTML, so
// they work everywhere.

function _uiDialog({ title, message, defaultValue = null, danger = false, okLabel = tr('core_ok') }) {
    return new Promise(resolve => {
        const ov = document.createElement('div');
        ov.className = 'ui-dialog-overlay';
        const isPrompt = defaultValue !== null;
        ov.innerHTML = `
            <div class="ui-dialog" role="dialog" aria-modal="true">
                ${title ? `<div class="ui-dialog-title">${_escHtml(title)}</div>` : ''}
                <div class="ui-dialog-body">${_escHtml(message)}</div>
                ${isPrompt ? `<input class="ui-dialog-input" type="text" value="${_escHtml(defaultValue)}">` : ''}
                <div class="ui-dialog-actions">
                    <button class="btn ui-dialog-cancel">${_escHtml(tr('core_dlg_cancel'))}</button>
                    <button class="btn ui-dialog-ok"${danger ? ' style="color:#ef4444;border-color:#ef4444;"' : ''}>${_escHtml(okLabel)}</button>
                </div>
            </div>`;
        document.body.appendChild(ov);
        const input = ov.querySelector('.ui-dialog-input');
        const done = val => { ov.remove(); document.removeEventListener('keydown', onKey); resolve(val); };
        const onKey = e => {
            if (e.key === 'Escape') done(isPrompt ? null : false);
            if (e.key === 'Enter' && isPrompt) done(input.value);
        };
        ov.querySelector('.ui-dialog-cancel').onclick = () => done(isPrompt ? null : false);
        ov.querySelector('.ui-dialog-ok').onclick = () => done(isPrompt ? input.value : true);
        ov.onclick = e => { if (e.target === ov) done(isPrompt ? null : false); };
        document.addEventListener('keydown', onKey);
        if (input) { input.focus(); input.select(); }
        else ov.querySelector('.ui-dialog-cancel').focus();
    });
}

function _escHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, c =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

// Tab stays inside the open dialog (the last one in the page lies on top).
document.addEventListener('keydown', e => {
    if (e.key !== 'Tab') return;
    const box = [...document.querySelectorAll('.modal:not(.hidden), .ui-dialog-overlay')].pop();
    if (!box) return;
    const items = [...box.querySelectorAll('button, input, select, textarea, a[href], [tabindex]:not([tabindex="-1"])')]
        .filter(el => !el.disabled && el.getClientRects().length);
    if (!items.length) return;
    const i = items.indexOf(document.activeElement);
    if (i === -1 || (e.shiftKey && i === 0) || (!e.shiftKey && i === items.length - 1)) {
        e.preventDefault();
        items[e.shiftKey ? items.length - 1 : 0].focus();
    }
});

/** Replacement for confirm() — returns Promise<boolean>. */
function uiConfirm(message, opts = {}) {
    return _uiDialog({ message, title: opts.title || tr('core_confirmation'),
                       danger: opts.danger === true, okLabel: opts.okLabel || tr('core_confirm') });
}

/** Replacement for alert() — returns a Promise that resolves when closed. */
function uiAlert(message, opts = {}) {
    return _uiDialog({ message, title: opts.title || '', okLabel: tr('core_ok') }).then(() => undefined);
}

/** Replacement for prompt() — returns Promise<string|null>. */
function uiPrompt(message, defaultValue = '') {
    return _uiDialog({ message, title: tr('core_enter_value'), defaultValue: defaultValue ?? '' });
}

// ── Blocked addresses (MikroTik blocked_ips) ────────────────────────────────
// An attacker should show as already blocked — and above all whether it keeps
// attacking AFTER the block. That means the block on the router is not effective:
// the address is on the list, but the router rule does not drop this traffic.
const Blocked = {
    map: new Map(),           // ip -> { since: ms, label: str, comment: str }
    // An attack within a minute of adding is normal — the block on the router
    // takes effect with a small delay. Only after that is it a sign it does not work.
    TOLERANCE_MS: 60 * 1000,

    async refresh() {
        if (typeof _isAuthenticated === 'undefined' || !_isAuthenticated) return;
        let d;
        try { d = await fetch('/api/mikrotik/blocked').then(r => r.ok ? r.json() : null); }
        catch (e) { return; }
        if (!d || !d.ips) return;
        const m = new Map();
        for (const [ip, v] of Object.entries(d.ips)) {
            // MikroTik writes local time "2026-12-02 04:22:40".
            const since = v.since ? new Date(String(v.since).replace(' ', 'T')).getTime() : NaN;
            m.set(ip, { since, label: v.since || '', comment: v.comment || '' });
        }
        Blocked.map = m;
        if (typeof renderAttackHistory === 'function') renderAttackHistory();
        if (typeof recolorArcs === 'function') recolorArcs();
    },

    info(ip) { return Blocked.map.get(ip) || null; },

    // Blocks Sentinel makes for Aegis carry the comment "sentinel-aegis-<source>".
    // Returns a human description of the source, or null when Aegis did not block it.
    AEGIS_SOURCES: {
        get blacklist() { return tr('core_aegis_src_blacklist'); },
        get severe() { return tr('core_aegis_src_severe'); },
        get ha() { return tr('core_aegis_src_ha'); },
        get ui() { return tr('core_aegis_src_ui'); },
    },
    aegisSource(comment) {
        if (typeof _lastCfg === 'undefined' || !_lastCfg || !_lastCfg.aegis_enabled) return null;
        const m = /^sentinel-aegis-(\w+)/.exec(comment || '');
        return m ? (Blocked.AEGIS_SOURCES[m[1]] || m[1]) : null;
    },
    aegis(ip) { return Blocked.aegisSource((Blocked.info(ip) || {}).comment); },

    // Did this attack arrive only after the block?
    afterBlock(ip, attackTs) {
        const i = Blocked.info(ip);
        if (!i || !isFinite(i.since) || !attackTs) return false;
        const t = new Date(attackTs).getTime();
        return isFinite(t) && t > i.since + Blocked.TOLERANCE_MS;
    },

    // Short description of when it was added: "04:22" (today) or "02.12. 04:22".
    when(ip) {
        const i = Blocked.info(ip);
        if (!i || !isFinite(i.since)) return '';
        const d = new Date(i.since), now = new Date();
        const hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        return d.toDateString() === now.toDateString() ? hm
             : d.toLocaleDateString([], { day: '2-digit', month: '2-digit' }) + ' ' + hm;
    },
};
setTimeout(() => Blocked.refresh(), 1500);
setInterval(() => { if (!document.hidden) Blocked.refresh(); }, 30000);

// Short tab labels (CSS shows data-short on narrow screens) follow the UI language.
function _applyTabShortLabels() {
    const map = { threat: 'core_tab_short_threat', security: 'core_tab_short_security', proxy: 'core_tab_short_proxy',
                  network: 'core_tab_short_network', services: 'core_tab_short_services', pihole: 'core_tab_short_pihole' };
    document.querySelectorAll('.tab-btn[data-tab]').forEach(b => {
        const k = map[b.dataset.tab];
        if (k) b.dataset.short = tr(k);
    });
}
document.addEventListener('DOMContentLoaded', _applyTabShortLabels);
document.addEventListener('alert:lang', () => {
    _applyTabShortLabels();
    if (typeof renderAttackHistory === 'function') renderAttackHistory();
});


// ================================================================
// EMPTY STATES — say why a list is empty, and show a skeleton until the
// first data arrive instead of zeros (which look like "nothing happened").
// ================================================================
let _dataReady = false;   // set by the first websocket snapshot (03-core.js)
function emptyState(kind) {
    if (typeof _isAuthenticated !== 'undefined' && !_isAuthenticated)
        return `<div class="empty es"><b>${tr('es_login_t')}</b><span>${tr('es_login')}</span></div>`;
    // Only the attack lists wait for the websocket snapshot; users and devices have their own fetch.
    if (!_dataReady && kind === 'attacks') return '<div class="skel"></div>'.repeat(4);
    const work = typeof _workMode !== 'undefined' && _workMode;
    const key = { attacks: work ? 'es_attacks_work' : 'es_attacks_home',
                  users: 'es_users', devices: 'es_devices' }[kind] || 'es_attacks_home';
    return `<div class="empty es"><b>${tr(key + '_t')}</b><span>${tr(key)}</span></div>`;
}
