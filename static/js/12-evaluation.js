// Evaluation of the SSH trap (routes/evaluation.py): classes of sessions, the notice experiment, the decoy game.
// Everything an attacker typed is escaped before it gets into the page.
(function evaluationModal() {
    const box = $('eval-modal');
    if (!box) return;
    const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    let data = null, days = 7, asked = 0;

    const when = t => t ? new Date(t * 1000).toLocaleString(currentLang === 'cs' ? 'cs-CZ' : 'en-GB') : '—';
    const table = (head, rows) => rows.length
        ? '<div class="fsc-table-wrap"><table class="fsc-table"><thead><tr>' + head.map(h => `<th>${esc(h)}</th>`).join('') + '</tr></thead><tbody>'
          + rows.map(r => '<tr>' + r.map(c => `<td>${c}</td>`).join('') + '</tr>').join('') + '</tbody></table></div>'
        : `<p class="eval-note">${esc(tr('eval_none'))}</p>`;
    const code = list => list.map(c => `<code>${esc(c)}</code>`).join('<br>');
    const part = (title, body) => `<section class="eval-part"><h3>${esc(tr(title))}</h3>${body}</section>`;
    const note = text => `<p class="eval-note">${esc(text)}</p>`;

    function classes(d) {
        const c = d.classes;
        let body = note(tr('eval_total', { n: d.sessions, silent: d.silent }))
            + table(['eval_class', 'eval_sessions', 'eval_addresses', 'eval_yes', 'eval_no'].map(k => tr(k)),
                ['bot', 'human', 'ai', 'unknown'].map(k => [esc(tr(`eval_${k}`)), ...['sessions', 'ips', 'yes', 'no'].map(f => c.counts[k][f])]))
            + note(tr('eval_criteria', { shared: d.shared }));
        body += `<h4>${esc(tr('eval_families'))}</h4>`
            + table(['eval_family', 'eval_sessions', 'eval_addresses', 'eval_shapes', 'eval_example'].map(k => tr(k)),
                c.families.map(f => [esc(tr(`eval_fam_${f.family}`)), f.sessions, f.ips, f.shapes, code(f.example)]));
        const rows = [];
        for (const k of ['ai', 'human', 'unknown'])
            for (const s of c.examples[k])
                rows.push([esc(tr(`eval_${k}`)), esc(when(s.at)), esc(s.ip), esc(s.signs.map(x => tr(`eval_sign_${x}`)).join(', ')), code(s.commands)]);
        return body + `<h4>${esc(tr('eval_interesting'))}</h4>`
            + table([tr('eval_class'), '', 'IP', tr('eval_signs'), ''], rows);
    }

    function experiment(d) {
        const e = d.experiment, t = d.since.replace('T', ' ');
        const g = e.groups;
        const row = (label, key) => [esc(tr(label)), g.yes[key], g.no[key]];
        return (d.notice_on ? '' : note(tr('eval_off'))) + note(tr(`eval_from_${d.since_source}`, { t }))
            + table([tr('eval_measure'), tr('eval_yes'), tr('eval_no')],
                [row('eval_sessions', 'sessions'), row('eval_addresses', 'addresses'), row('eval_with_commands', 'with_commands'),
                 row('eval_first', 'first_addresses'), row('eval_first_commands', 'first_with_commands'), row('eval_echo', 'echo_ai')])
            + note(tr('eval_p', { a: e.p_sessions, b: e.p_first })) + note(tr('eval_p_note', { both: e.both }));
    }

    function game(d) {
        const g = d.game;
        return (g.enabled ? '' : note(tr('eval_game_off')))
            + table([tr('eval_measure'), ''], [['eval_found', g.found], ['eval_control', g.control], ['eval_played', g.played],
                ['eval_played_found', g.played_found], ['eval_levels', g.levels.map((n, i) => (i + 1) + ': ' + n).join(' / ')], ['eval_moves', g.moves]]
                .map(([k, v]) => [esc(tr(k)), v]))
            + (g.players.length ? table(['IP', tr('eval_level'), tr('eval_moves_col'), tr('eval_sessions'), ''],
                g.players.map(p => [esc(p.ip), p.level, p.moves, p.sessions, esc(when(p.last))])) : '');
    }

    function render() {
        const sel = $('eval-days');
        sel.innerHTML = (data?.periods || [days]).map(n => `<option value="${n}">${esc(tr('eval_days', { n }))}</option>`).join('');
        sel.value = String(data?.days || days);
        if (data) $('eval-body').innerHTML = (data.classes && data.experiment ? (data.cut ? note(tr('eval_cut')) : '')
            + part('eval_experiment', experiment(data)) + part('eval_classes', classes(data)) + part('eval_game', game(data)) : '');
    }

    async function load() {
        const since = $('eval-since').value.trim();
        const mine = ++asked;
        $('eval-status').textContent = tr('eval_loading');
        try {
            const r = await fetch(`/api/evaluation?days=${days}` + (since ? `&since=${encodeURIComponent(since)}` : ''));
            if (mine !== asked) return;
            if (r.status === 400) { $('eval-status').textContent = tr('eval_bad_since'); return; }
            if (!r.ok) throw new Error(r.status);
            data = await r.json();
            $('eval-status').textContent = '';
            render();
        } catch (e) {
            if (mine === asked) $('eval-status').textContent = tr('eval_error');
        }
    }

    const close = () => box.classList.add('hidden');
    $('eval-btn').addEventListener('click', () => {
        $('user-menu')?.classList.add('hidden');
        box.classList.remove('hidden');
        render();
        load();
    });
    $('eval-close').addEventListener('click', close);
    $('eval-apply').addEventListener('click', load);
    $('eval-days').addEventListener('change', e => { days = Number(e.target.value); load(); });
    $('eval-since').addEventListener('keydown', e => { if (e.key === 'Enter') load(); });
    document.addEventListener('keydown', e => { if (e.key === 'Escape') close(); });
    document.addEventListener('alert:lang', () => { if (!box.classList.contains('hidden')) render(); });
})();
