// 00-ui.js — sdílené UI utility: persist stavu UI (localStorage), toast notifikace
// Načítá se jako první — ostatní moduly používají UIState a showToast.

// ── Odpoved 401: rekni to, nemlc ──────────────────────────────────────────────
// Data z API jsou za prihlasenim. Frontend ale na 401 reagoval JEDINEM miste
// z devadesati devíti volani `fetch` — jinde se odpoved zahodila a nevykreslilo
// se nic. Nepřihlášený uživatel tak videl prazdne panely bez jakekoli hlasky
// a nemel jak poznat, ze se ma prihlasit.
//
// Resi se jednim obalem nad `fetch`, ne zasahem do vsech volani. Prihlasovaci
// cesta je vyjimka: tam 401 znamena spatne udaje a hlasku zobrazuje formular.
(function _hlasNeprihlaseni() {
    const PUVODNI = window.fetch;
    let uzOznameno = false;

    function ukazPrihlaseni() {
        if (uzOznameno) return;          // paralelni dotazy by hlasku zopakovaly
        // Neprihlaseny navstevnik ma videt GLOBUS a tlacitko LOGIN v hlavicce,
        // ne okno, ktere ho hned prekryje. Okno se otevre samo jen tehdy, kdyz
        // prihlaseni, ktere uz bylo, vyprselo — jinak by nebylo poznat, proc
        // data prestala chodit.
        if (typeof _isAuthenticated === 'undefined' || !_isAuthenticated) return;
        uzOznameno = true;
        const overlay = document.getElementById('login-overlay');
        const chyba = document.getElementById('login-err');
        if (chyba) chyba.textContent = 'Přihlášení vypršelo — přihlaste se znovu.';
        if (overlay) overlay.classList.remove('hidden');
        if (typeof showToast === 'function') {
            showToast('Přihlášení vypršelo — přihlaste se znovu', 'warn');
        }
    }

    window.fetch = async function (vstup, nastaveni) {
        const r = await PUVODNI(vstup, nastaveni);
        try {
            const url = String(typeof vstup === 'string' ? vstup : (vstup && vstup.url) || '');
            if (r.status === 401 && url.indexOf('/api/') !== -1
                    && url.indexOf('/api/login') === -1) {
                ukazPrihlaseni();
            }
            // Po uspesnem prihlaseni se hlaska smi objevit znovu, kdyz token vyprsi.
            if (r.ok && url.indexOf('/api/login') !== -1) uzOznameno = false;
        } catch (e) { /* vyhodnoceni nesmi rozbit odpoved */ }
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
    while (_toastStack.children.length >= TOAST_MAX_VISIBLE) _toastStack.firstChild.remove();

    const el = document.createElement('div');
    el.className = 'toast';
    el.style.borderLeftColor = color;
    const titleEl = document.createElement('div');
    titleEl.className = 'toast-title';
    titleEl.style.color = color;
    titleEl.textContent = '◤ ' + title;   // textContent — data mohou obsahovat útočníkem řízené řetězce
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

// Pošle native notifikaci jen když je záložka na pozadí (jinak stačí toast)
function browserNotify(title, body) {
    if (!browserNotifyEnabled() || !document.hidden) return;
    try {
        const n = new Notification('◤ ' + title, { body, tag: 'sentinel', renotify: false });
        n.onclick = () => { window.focus(); n.close(); };
        setTimeout(() => n.close(), 8000);
    } catch {}
}

// ================================================================
// VISUAL FX MODE — CRT flicker, glitch, hex-grid, přechody tabů
// ================================================================
function applyFx(on) {
    document.body.classList.toggle('fx-on', on);
    UIState.set('fx', on);
}
applyFx(UIState.get('fx', !window.matchMedia('(prefers-reduced-motion: reduce)').matches));

// ================================================================
// SOUND FX — Web Audio, žádné assety. Default OFF.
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
// AudioContext smí vzniknout až po prvním uživatelském gestu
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
// BOOT SEQUENCE — "SYSTEM INIT" terminálový log při načtení
// ================================================================
(function bootSequence() {
    if (!document.body.classList.contains('fx-on')) return;
    if (new URLSearchParams(location.search).get('solo')) return;
    const ov = document.createElement('div');
    ov.id = 'boot-overlay';
    ov.innerHTML = '<pre id="boot-log"></pre><div id="boot-skip">PRESS ANY KEY TO SKIP</div>';
    document.body.appendChild(ov);
    const lines = [
        '> SENTINEL-ALERT // GRID  ' + ((document.querySelector('.ht-ver') || {}).textContent || '').replace(/\s+/g, ''),
        '> CORE ................... OK',
        '> UI MODULES [11/11] ..... OK',
        '> GEOIP DATABASE ......... OK',
        '> THREAT FEED ............ LINK UP',
        '> ALL SYSTEMS NOMINAL',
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
// GAUGE RING — kruhový progress kolem stat hodnot (conic-gradient)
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
// WATCHLIST — sledované IP/prefixy/CIDR (zvýraznění + alerty)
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
// Nacita se az po overeni prihlaseni (03-core.js) — neprihlasenemu vracelo 401.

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
if ('serviceWorker' in navigator && !new URLSearchParams(location.search).get('solo')) {
    window.addEventListener('load', () => {
        navigator.serviceWorker.register('/sw.js').catch(() => {}); // tichý fail (http/localhost bez TLS)
    });
}

// ================================================================
// COUNT-UP — plynulá animace číselných hodnot ve stat prvcích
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

// ── Potvrzovací dialogy ──────────────────────────────────────────────────────
// Nativní confirm()/alert()/prompt() se ve vestavěných prohlížečích (Android
// WebView bez onJsConfirm, HA Companion, Fully Kiosk) VŮBEC NEZOBRAZÍ a vrátí
// false/null. Akce pak tiše skončí bez požadavku i bez hlášky — přesně tak
// vypadalo "službu nejde smazat". Tyhle dialogy jsou obyčejné HTML, takže
// fungují všude.

function _uiDialog({ title, message, defaultValue = null, danger = false, okLabel = 'OK' }) {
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
                    <button class="btn ui-dialog-cancel">Zrušit</button>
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
    });
}

function _escHtml(s) {
    return String(s ?? '').replace(/[&<>"']/g, c =>
        ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

/** Náhrada confirm() — vrací Promise<boolean>. */
function uiConfirm(message, opts = {}) {
    return _uiDialog({ message, title: opts.title || 'Potvrzení',
                       danger: opts.danger === true, okLabel: opts.okLabel || 'Potvrdit' });
}

/** Náhrada alert() — vrací Promise, která se splní po zavření. */
function uiAlert(message, opts = {}) {
    return _uiDialog({ message, title: opts.title || '', okLabel: 'OK' }).then(() => undefined);
}

/** Náhrada prompt() — vrací Promise<string|null>. */
function uiPrompt(message, defaultValue = '') {
    return _uiDialog({ message, title: 'Zadejte hodnotu', defaultValue: defaultValue ?? '' });
}

// ── Blokovane adresy (MikroTik blocked_ips) ───────────────────────────────────
// U utocnika ma byt videt, ze uz je zablokovany — a hlavne jestli utoci i PO
// zablokovani. To znamena, ze blokace na routeru neucinkuje — adresa je na
// seznamu, ale pravidlo routeru ji pro tenhle provoz nezahazuje.
const Blokovane = {
    mapa: new Map(),          // ip -> { od: ms, popis: str, komentar: str }
    // Utok do minuty po pridani je bezny — blokace na routeru se projevuje
    // s malym zpozdenim. Teprve potom je to znameni, ze neucinkuje.
    TOLERANCE_MS: 60 * 1000,

    async obnov() {
        if (typeof _isAuthenticated === 'undefined' || !_isAuthenticated) return;
        let d;
        try { d = await fetch('/api/mikrotik/blocked').then(r => r.ok ? r.json() : null); }
        catch (e) { return; }
        if (!d || !d.ips) return;
        const m = new Map();
        for (const [ip, v] of Object.entries(d.ips)) {
            // MikroTik pise mistni cas "2026-12-02 04:22:40".
            const od = v.since ? new Date(String(v.since).replace(' ', 'T')).getTime() : NaN;
            m.set(ip, { od, popis: v.since || '', komentar: v.comment || '' });
        }
        Blokovane.mapa = m;
        if (typeof renderAttackHistory === 'function') renderAttackHistory();
        if (typeof recolorArcs === 'function') recolorArcs();
    },

    info(ip) { return Blokovane.mapa.get(ip) || null; },

    // Blocks Sentinel makes for Aegis carry the comment "sentinel-aegis-<source>".
    // Returns a human description of the source, or null when Aegis did not block it.
    AEGIS_SOURCES: { blacklist: 'blacklist', severe: 'závažný alert IDS',
                     ha: 'z Home Assistantu', ui: 'ručně v Sentinelu' },
    aegisSource(comment) {
        if (typeof _lastCfg === 'undefined' || !_lastCfg || !_lastCfg.aegis_enabled) return null;
        const m = /^sentinel-aegis-(\w+)/.exec(comment || '');
        return m ? (Blokovane.AEGIS_SOURCES[m[1]] || m[1]) : null;
    },
    aegis(ip) { return Blokovane.aegisSource((Blokovane.info(ip) || {}).komentar); },

    // Prisel tenhle utok az po zablokovani?
    poBlokaci(ip, tsUtoku) {
        const i = Blokovane.info(ip);
        if (!i || !isFinite(i.od) || !tsUtoku) return false;
        const t = new Date(tsUtoku).getTime();
        return isFinite(t) && t > i.od + Blokovane.TOLERANCE_MS;
    },

    // Kratky popis casu pridani "04:22" (dnes) nebo "02.12. 04:22".
    kdy(ip) {
        const i = Blokovane.info(ip);
        if (!i || !isFinite(i.od)) return '';
        const d = new Date(i.od), ted = new Date();
        const hm = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
        return d.toDateString() === ted.toDateString() ? hm
             : d.toLocaleDateString([], { day: '2-digit', month: '2-digit' }) + ' ' + hm;
    },
};
setTimeout(() => Blokovane.obnov(), 1500);
setInterval(() => Blokovane.obnov(), 30000);
