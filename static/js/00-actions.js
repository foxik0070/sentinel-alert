// ================================================================
// ACTIONS — the one place where clicks in markup are turned into function calls.
//
// The page has no inline `onclick="…"` attributes: the Content-Security-Policy forbids inline script, so a
// piece of markup that slips in from outside cannot run code. A control says WHAT it does with attributes:
//   data-click="name"  data-change="name"  data-input="name"  data-enter="name"   (+ data-args='[…]')
// `data-stop` on an element keeps a click inside it from reaching a `data-click` further up (a row with buttons).
// Only the names in ALLOWED are callable, so even injected markup cannot call an arbitrary global function.
// Arguments are JSON; "$el" is the element, "$checked" / "$value" its state, "$event" the event.
// In templates build the attributes with _da('click', 'name', arg1, arg2).
// ================================================================
const _ALLOWED_ACTIONS = new Set([
    'hide', 'hideStyle', 'copy',
    // static markup (index.html)
    'analyticsOpen', 'bulkBlockVisible', 'dbvDeleteSelected', 'dbvExport', 'dbvPage', 'dbvSwitch',
    'geoApply', 'mtBlockIP', 'mtSetMainTab', 'svcCloseModal',
    'svcModalUpdateFields', 'svcSubmitFromModal', 'svcTestPreview', 'toggleLang', 'trendsOpen',
    // generated markup
    'mtSetList', 'mtUnblockIP', 'mtUnblockNever', 'mtExceptionRemove', 'svcToggleNotify', '_cfgAlertTest', 'mtBlockFromList', 'mtToggleRule',
    '_cfgPickAccent', '_cfgResetAccent', '_cfgPickPreset', 'applyFx', 'setSound', '_cfgBrowserNotify',
    '_cfg2faDisable', '_cfg2faSetup', '_cfg2faEnable', '_cfgTokenRevoke', '_cfgTokenGen', '_cfgBridgeForget', '_cfgWlAdd', '_cfgWlDel', '_cfgSessionEnd', '_cfgFeedAdd', '_cfgFeedRevoke',
    'svcShowDetail', 'svcCheckOne', 'svcDelete', '_svcDetailRecheck', 'svcOpenEdit', 'svcSetEnabled',
    'helpToggle', 'ipEnrich', 'pbAddExample', 'pbSave', 'pbTest', 'pbAddRule',
]);

const _ACTIONS = {
    /** Hides the element with this id by adding the `hidden` class (closing a window). */
    hide(id) { document.getElementById(id)?.classList.add('hidden'); },
    /** Hides the element with this id with `display: none` (windows that do not use the class). */
    hideStyle(id) { const e = document.getElementById(id); if (e) e.style.display = 'none'; },
    /** Copies text and shows a tick on the button for a moment. */
    copy(text, el, label) {
        try { navigator.clipboard?.writeText(String(text ?? '')); } catch (e) { /* no clipboard in this context */ }
        if (el) {
            const old = label ?? el.textContent;
            el.textContent = '✓';
            setTimeout(() => { el.textContent = old; }, 1200);
        }
    },
};

/** Attribute string for a template: ` data-click="name" data-args="[…]"` (escaped). */
function _da(ev, name, ...args) {
    const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    return ` data-${ev}="${esc(name)}"` + (args.length ? ` data-args="${esc(JSON.stringify(args))}"` : '');
}

function _runAction(name, el, event) {
    let fn = _ACTIONS[name];
    if (!fn && _ALLOWED_ACTIONS.has(name) && typeof window[name] === 'function') fn = window[name];
    if (!fn) return false;
    let args = [];
    try { args = JSON.parse(el.getAttribute('data-args') || '[]'); } catch (e) { return false; }
    if (!Array.isArray(args)) return false;
    args = args.map(a => a === '$el' ? el : a === '$checked' ? el.checked : a === '$value' ? el.value : a === '$event' ? event : a);
    fn.apply(el, args);
    return true;
}

(function () {
    function climb(ev, attr) {
        // The nearest element with the attribute, unless a `data-stop` sits between the target and it.
        for (let el = ev.target instanceof Element ? ev.target : null; el; el = el.parentElement) {
            if (el.hasAttribute(attr)) return el;
            if (ev.type === 'click' && el.hasAttribute('data-stop')) return null;
        }
        return null;
    }
    document.addEventListener('click', ev => {
        const el = climb(ev, 'data-click');
        if (el && !el.disabled) _runAction(el.getAttribute('data-click'), el, ev);
    });
    ['change', 'input'].forEach(type => document.addEventListener(type, ev => {
        const el = climb(ev, 'data-' + type);
        if (el) _runAction(el.getAttribute('data-' + type), el, ev);
    }));
    document.addEventListener('keydown', ev => {
        if (ev.key !== 'Enter') return;
        const el = climb(ev, 'data-enter');
        if (el) _runAction(el.getAttribute('data-enter'), el, ev);
    });
})();
