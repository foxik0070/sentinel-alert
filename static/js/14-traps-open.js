// The traps in detail inside Alert: the menu entry and where the window of 13-traps.js takes its data from.
(function trapsEntry() {
    const button = document.getElementById('traps-btn');
    if (!button) return;
    async function load(view, params) {
        let r;
        try {
            r = await fetch('/api/traps/' + view + '?' + new URLSearchParams(params));
        } catch (e) {
            throw Object.assign(new Error('network'), { code: 'unreachable' });
        }
        if (!r.ok) throw Object.assign(new Error(r.status), { code: r.status === 401 ? 'unauthorized' : 'other' });
        return r.json();
    }
    button.addEventListener('click', () => {
        document.getElementById('user-menu')?.classList.add('hidden');
        TrapsView.open({ load, lang: () => currentLang });
    });
    document.addEventListener('alert:lang', () => TrapsView.redraw());
})();
