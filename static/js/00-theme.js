// 00-theme.js: the look of Alert, shared with Sentinel.
// The presets are the same as in Sentinel (Sentinel/sentinel/theme.py PRESETS): auto, dark, light, midnight, terminal, sepia, contrast.
// A person may add an accent colour of their own. Alert keeps its HUD (corner frames, globe, fonts); only the palette is shared.
// Stored in the browser (localStorage 'sentinel-look'); older keys (sentinel-theme / -scheme / -accent) are migrated once.

const THEME_PRESETS = {
    auto:     { base: 'auto',  vars: {} },
    dark:     { base: 'dark',  vars: {} },
    light:    { base: 'light', vars: {} },
    midnight: { base: 'dark',  vars: { accent: '#3b82f6', bg: '#0b1220', panel: '#111a2e', 'text-main': '#e5edf9', 'text-muted': '#8b9ab5', border: '#22304d', 'input-bg': '#16213a' } },
    terminal: { base: 'dark',  vars: { accent: '#22c55e', bg: '#050a05', panel: '#0b130b', 'text-main': '#d1fadf', 'text-muted': '#6b8f6b', border: '#1f3a1f', 'input-bg': '#0f1d0f' } },
    sepia:    { base: 'light', vars: { accent: '#b5651d', bg: '#f4ecd8', panel: '#fbf5e6', 'text-main': '#3b2f1e', 'text-muted': '#6b5c46', border: '#e0d3b8', 'input-bg': '#fffaf0' } },
    contrast: { base: 'dark',  vars: { accent: '#ffd400', bg: '#000000', panel: '#000000', 'text-main': '#ffffff', 'text-muted': '#d0d0d0', border: '#ffffff', 'input-bg': '#111111' } },
};
const THEME_ORDER = ['auto', 'dark', 'light', 'midnight', 'terminal', 'sepia', 'contrast'];
const THEME_LABEL = { auto: 'core_preset_auto', dark: 'core_preset_dark', light: 'core_preset_light', midnight: 'core_preset_midnight',
                      terminal: 'core_preset_terminal', sepia: 'core_preset_sepia', contrast: 'core_preset_contrast' };

const ACCENT_PALETTE = [
    { name: 'orange',  hex: '#f97316' }, { name: 'teal',   hex: '#00ffd5' }, { name: 'blue',   hex: '#38bdf8' }, { name: 'green', hex: '#2dffa1' },
    { name: 'yellow',  hex: '#ffe83b' }, { name: 'purple', hex: '#b878ff' }, { name: 'pink',   hex: '#ec4899' }, { name: 'red',   hex: '#ff2a5e' },
];

const _sysLight = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
const _THEME_VARS = ['--bg-0', '--bg-1', '--fg', '--muted', '--border', '--border-2', '--panel', '--panel-2', '--input-bg', '--grid-line', '--scrollbar',
                     '--accent', '--accent-2', '--accent-rgb', '--tint-rgb', '--tint2-rgb', '--tint3-rgb'];
const _HEX6 = /^#[0-9a-fA-F]{6}$/;

function _rgb(h) { h = h.replace('#', ''); if (h.length === 3) h = h.split('').map(c => c + c).join(''); return [0, 2, 4].map(i => parseInt(h.substr(i, 2), 16)); }
function _hex(r) { return '#' + r.map(v => Math.max(0, Math.min(255, Math.round(v))).toString(16).padStart(2, '0')).join(''); }
function _shade(h, f) { const c = _rgb(h); return _hex(f < 0 ? c.map(v => v * (1 + f)) : c.map(v => v + (255 - v) * f)); }
function _mix(a, b, t) { const x = _rgb(a), y = _rgb(b); return _hex(x.map((v, i) => v + (y[i] - v) * t)); }
function _rgba(h, a) { return 'rgba(' + _rgb(h).join(',') + ',' + a + ')'; }

function _lookState() {
    try { const v = JSON.parse(localStorage.getItem('sentinel-look') || 'null'); if (v && THEME_PRESETS[v.preset]) return { preset: v.preset, accent: _HEX6.test(v.accent || '') ? v.accent : null }; } catch (e) { /* fall through to migration */ }
    // migration of the older three keys
    const theme = localStorage.getItem('sentinel-theme') || 'dark', scheme = localStorage.getItem('sentinel-scheme') || 'default';
    const acc = ACCENT_PALETTE.find(p => p.name === localStorage.getItem('sentinel-accent'));
    let preset = THEME_PRESETS[theme] ? theme : 'dark', accent = acc && acc.name !== 'orange' ? acc.hex : null;
    if (scheme === 'matrix') preset = 'terminal';
    else if (scheme === 'amber') accent = '#ffb000';
    else if (scheme === 'red') accent = '#ff2a3c';
    return { preset, accent };
}
function _saveLook(s) { try { localStorage.setItem('sentinel-look', JSON.stringify(s)); } catch (e) { /* private mode */ } }

function applyLook(state) {
    const s = state || _lookState(), p = THEME_PRESETS[s.preset] || THEME_PRESETS.dark, b = document.body;
    const light = p.base === 'light' || (p.base === 'auto' && !!_sysLight && _sysLight.matches);
    b.classList.toggle('light-mode', light);
    _THEME_VARS.forEach(v => b.style.removeProperty(v));
    b.style.removeProperty('background');
    const v = p.vars;
    if (v.bg) {
        const bg0 = _shade(v.bg, light ? -0.06 : -0.45);
        const set = (k, val) => b.style.setProperty(k, val);
        set('--bg-1', v.bg); set('--bg-0', bg0);
        set('--fg', v['text-main']); set('--muted', v['text-muted']);
        set('--border', v.border); set('--border-2', _shade(v.border, light ? -0.12 : 0.18));
        set('--panel', _rgba(v.panel, light ? 0.97 : 0.92)); set('--panel-2', _rgba(_shade(v.panel, light ? -0.05 : -0.35), light ? 0.97 : 0.92));
        set('--tint-rgb', _rgb(v.border).join(',')); set('--tint2-rgb', _rgb(_mix(v.bg, v.border, 0.5)).join(',')); set('--tint3-rgb', _rgb(_mix(v.bg, v.border, 0.25)).join(','));
        set('--input-bg', v['input-bg']); set('--grid-line', _mix(v.bg, v.border, 0.5)); set('--scrollbar', v.border);
        b.style.background = 'radial-gradient(ellipse at center, ' + _shade(v.bg, light ? 0.3 : 0.08) + ' 0%, ' + v.bg + ' 70%, ' + bg0 + ' 100%)';
    }
    // accent: the person's own colour, else the preset's; without either the stylesheet decides (orange, cyan in work mode)
    const acc = s.accent || v.accent;
    if (acc && !(b.classList.contains('work-mode') && !s.accent && !v.accent)) {
        b.style.setProperty('--accent', acc); b.style.setProperty('--accent-2', _shade(acc, 0.18)); b.style.setProperty('--accent-rgb', _rgb(acc).join(','));
    }
    window.dispatchEvent(new CustomEvent('alert:theme', { detail: { theme: s.preset, light } }));
}

function setPreset(name) { const s = _lookState(); s.preset = THEME_PRESETS[name] ? name : 'dark'; _saveLook(s); applyLook(s); }
function setAccentColor(hex) { const s = _lookState(); s.accent = _HEX6.test(hex || '') ? hex : null; _saveLook(s); applyLook(s); }

// Names the rest of the UI already calls
function applyTheme(name) { setPreset(name); }
function applyAccent(name) { const c = ACCENT_PALETTE.find(p => p.name === name); setAccentColor(c ? c.hex : null); }
function loadThemePrefs() { applyLook(); }

if (_sysLight && _sysLight.addEventListener) _sysLight.addEventListener('change', () => { if (_lookState().preset === 'auto') applyLook(); });
