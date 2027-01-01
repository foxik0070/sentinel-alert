// The traps in detail: one window with totals, flows, top values, sources and the course of one source.
// The same file is in Sentinel Commander and in Sentinel Alert (with traps.css). Everything shown may come from an
// attacker: the page is built from DOM nodes and text only, never from markup.
// TrapsView.open({load: (view, params) => Promise<data>, lang: () => 'cs' | 'en'}); a failed load rejects with
// an Error whose `code` names the message to show.
const TrapsView = (() => {
    const T = {
        en: {
            title: 'Traps in detail', close: 'Close', back: '← Back', period: 'Period', trap: 'Trap', all_traps: 'All traps',
            day1: '24 hours', days: '{n} days', reload: 'Reload', loading: 'Loading…',
            tab_over: 'Overview', tab_flow: 'Flow', tab_top: 'Top values', tab_src: 'Sources', tab_exp: 'Games and experiments',
            err_old_alert: 'This Sentinel Alert is too old for this view. Update Alert to a version with the traps view.',
            err_unreachable: 'Alert does not answer now. Try again in a moment.', err_busy: 'Alert is still counting. Try again in a moment.',
            err_off: 'Alert is not set up here.', err_not_allowed: 'This account cannot see Alert.', err_unauthorized: 'Sign in again.',
            err_other: 'The data could not be loaded.',
            records: 'Records', sources: 'Sources', logins: 'Login attempts', cmd_sessions: 'Sessions with commands', countries: 'Countries',
            blocked_now: 'Blocked now', token_uses: 'Decoy keys used', echo: 'Answered as an AI agent',
            vs_prev: '{d} vs. previous period', no_prev: 'no earlier period to compare',
            over_time: 'Records over time, by kind of trap', per_trap: 'Each trap', col_trap: 'Trap', col_n: 'Records', col_ips: 'Sources',
            col_change: 'Change', col_logins: 'Logins', col_cmd: 'With commands', col_trend: 'Trend',
            funnel: 'How far the sources got (furthest step of each)', heat: 'When they come (day of week × hour)',
            step_connected: 'only connected', step_sent: 'sent something', step_login: 'tried to log in', step_commands: 'ran commands',
            step_game: 'went into a decoy game', step_leaked: 'used planted credentials',
            kind_remote: 'Remote access', kind_web: 'Web', kind_databases: 'Databases', kind_files: 'File services', kind_mail: 'Mail',
            kind_games: 'Game servers', kind_other: 'Other',
            out_blocked: 'blocked now', out_earlier: 'blocked earlier', out_open: 'not blocked',
            flow_title: 'Country → trap → furthest step → outcome', flow_note: 'Width = number of sources (a source counts once for each trap it visited).',
            others: 'other countries', unknown: 'unknown', col_country: 'Country', col_step: 'Furthest step', col_outcome: 'Outcome',
            top_users: 'Names tried', top_passwords: 'Passwords tried', top_commands: 'Commands', top_paths: 'Web paths',
            top_countries: 'Countries', top_networks: 'Networks', col_value: 'Value', col_count: 'Count', col_when: 'When', col_event: 'Event',
            raw_hidden: 'Names, passwords, commands and paths typed by attackers are shown to administrators only.',
            none: 'Nothing in this period.', as_table: 'Table', as_chart: 'Chart', csv: 'Download CSV',
            col_ip: 'Address', col_net: 'Network', col_first: 'First', col_last: 'Last', col_traps: 'Traps', col_commands: 'Commands',
            prev: '‹ Newer', next: 'Older ›', prev_p: '‹ Previous', next_p: 'Next ›', page: 'Page {n}', total_sources: '{n} sources, the furthest first',
            cut: 'Too many records: only the newest {n} are included.', router_unknown: 'The list of the router is not known now.',
            src_title: 'Source {ip}', block_until: 'Blocked since {a}, until {b} ({c})', block_perm: 'Blocked since {a}, permanently ({c})',
            marks: 'Blocks and other events', mark_blocked: 'block asked for', mark_unblocked: 'unblocked', mark_ban: 'banned by a server',
            mark_token: 'decoy key from a planted file used', timeline: 'Timeline, the newest first', webmaze: 'Web maze',
            wm_line: 'depth {d}, {r} requests, {a} – {b}', wm_services: 'Services reached', wm_linked: 'Credentials shared with',
            ev_notice_yes: 'saw the notice', ev_notice_no: 'control group (no notice)', ev_game: 'decoy game: {g}', g_offered: 'offered', g_control: 'control group', g_level: 'level {l}, {m} moves', ev_wm: 'web maze: depth {d}, {r} requests', ev_echo: 'answered as an AI agent',
            ev_login: 'login', ev_logins: 'login attempts: {n}', ev_commands: 'commands: {n}', ev_cut: '(text shortened)', ev_agent: 'client',
            game: 'SSH decoy game', game_found: 'Sources offered the game', game_control: 'Control group (not offered)',
            game_played: 'Sources that played', game_played_found: 'of them offered the game', game_moves: 'Moves', game_level: 'Reached level {n}',
            wm_sources: 'Sources', wm_requests: 'Requests', wm_deepest: 'Deepest page', wm_linked_n: 'Sources linked by a shared key',
            wm_depth: 'Sources by depth', wm_svc: 'Sources by service reached', notice: 'Notice experiment', grp_yes: 'Saw the notice',
            grp_no: 'Control group', n_sessions: 'Sessions', n_addresses: 'Addresses', n_with: 'With commands', n_echo: 'Answered as an AI agent',
            notice_note: 'Counts of this period only; the test of the difference is in the trap evaluation of Alert.',
            notice_all: 'Every SSH session sees the notice now. The control group is from before that: do not compare the two columns directly.',
            notice_no_control: 'No control group in this period: every SSH session saw the notice.',
            notice_none: 'No session of this period belongs to the experiment.',
            wd: 'Mon,Tue,Wed,Thu,Fri,Sat,Sun',
        },
        cs: {
            title: 'Pasti podrobně', close: 'Zavřít', back: '← Zpět', period: 'Období', trap: 'Past', all_traps: 'Všechny pasti',
            day1: '24 hodin', days: '{n} dní', reload: 'Načíst znovu', loading: 'Načítám…',
            tab_over: 'Přehled', tab_flow: 'Tok', tab_top: 'Nejčastější hodnoty', tab_src: 'Zdroje', tab_exp: 'Hry a experimenty',
            err_old_alert: 'Tento Sentinel Alert je na tento přehled příliš starý. Aktualizujte Alert na verzi s přehledem pastí.',
            err_unreachable: 'Alert teď neodpovídá. Zkuste to za chvíli.', err_busy: 'Alert ještě počítá. Zkuste to za chvíli.',
            err_off: 'Alert tu není nastavený.', err_not_allowed: 'Tento účet Alert nevidí.', err_unauthorized: 'Přihlaste se znovu.',
            err_other: 'Data se nepodařilo načíst.',
            records: 'Záznamy', sources: 'Zdroje', logins: 'Pokusy o přihlášení', cmd_sessions: 'Relace s příkazy', countries: 'Země',
            blocked_now: 'Teď blokováno', token_uses: 'Použití návnadových klíčů', echo: 'Odpověděli jako AI agent',
            vs_prev: '{d} proti předchozímu období', no_prev: 'není s čím srovnat',
            over_time: 'Záznamy v čase podle druhu pasti', per_trap: 'Jednotlivé pasti', col_trap: 'Past', col_n: 'Záznamy', col_ips: 'Zdroje',
            col_change: 'Změna', col_logins: 'Přihlášení', col_cmd: 'S příkazy', col_trend: 'Průběh',
            funnel: 'Kam se zdroje dostaly (nejdál u každého)', heat: 'Kdy chodí (den v týdnu × hodina)',
            step_connected: 'jen se připojili', step_sent: 'něco poslali', step_login: 'zkusili se přihlásit', step_commands: 'spouštěli příkazy',
            step_game: 'vstoupili do návnadové hry', step_leaked: 'použili nastražené údaje',
            kind_remote: 'Vzdálený přístup', kind_web: 'Web', kind_databases: 'Databáze', kind_files: 'Souborové služby', kind_mail: 'Pošta',
            kind_games: 'Herní servery', kind_other: 'Ostatní',
            out_blocked: 'teď blokován', out_earlier: 'dříve blokován', out_open: 'neblokován',
            flow_title: 'Země → past → nejzazší krok → výsledek', flow_note: 'Šířka = počet zdrojů (zdroj se počítá jednou za každou past, kterou navštívil).',
            others: 'ostatní země', unknown: 'neznámá', col_country: 'Země', col_step: 'Nejzazší krok', col_outcome: 'Výsledek',
            top_users: 'Zkoušená jména', top_passwords: 'Zkoušená hesla', top_commands: 'Příkazy', top_paths: 'Webové cesty',
            top_countries: 'Země', top_networks: 'Sítě', col_value: 'Hodnota', col_count: 'Počet', col_when: 'Kdy', col_event: 'Událost',
            raw_hidden: 'Jména, hesla, příkazy a cesty zadané útočníky vidí jen administrátoři.',
            none: 'V tomto období nic.', as_table: 'Tabulka', as_chart: 'Graf', csv: 'Stáhnout CSV',
            col_ip: 'Adresa', col_net: 'Síť', col_first: 'Poprvé', col_last: 'Naposledy', col_traps: 'Pasti', col_commands: 'Příkazy',
            prev: '‹ Novější', next: 'Starší ›', prev_p: '‹ Předchozí', next_p: 'Další ›', page: 'Strana {n}', total_sources: 'Zdrojů: {n}, nejdál první',
            cut: 'Záznamů je příliš: započteno jen nejnovějších {n}.', router_unknown: 'Seznam v routeru teď není znám.',
            src_title: 'Zdroj {ip}', block_until: 'Blokován od {a} do {b} ({c})', block_perm: 'Blokován od {a} natrvalo ({c})',
            marks: 'Blokace a další události', mark_blocked: 'vyžádána blokace', mark_unblocked: 'odblokován', mark_ban: 'zablokován serverem',
            mark_token: 'použit návnadový klíč z nastraženého souboru', timeline: 'Časová osa, nejnovější první', webmaze: 'Webové bludiště',
            wm_line: 'hloubka {d}, požadavků {r}, {a} – {b}', wm_services: 'Navštívené služby', wm_linked: 'Sdílené údaje s',
            ev_notice_yes: 'viděl upozornění', ev_notice_no: 'kontrolní skupina (bez upozornění)', ev_game: 'návnadová hra: {g}', g_offered: 'nabídnuta', g_control: 'kontrolní skupina', g_level: 'úroveň {l}, tahů {m}', ev_wm: 'webové bludiště: hloubka {d}, požadavků {r}', ev_echo: 'odpověděl jako AI agent',
            ev_login: 'přihlášení', ev_logins: 'pokusů o přihlášení: {n}', ev_commands: 'příkazů: {n}', ev_cut: '(text zkrácen)', ev_agent: 'klient',
            game: 'Návnadová hra v SSH', game_found: 'Zdroje, kterým byla hra nabídnuta', game_control: 'Kontrolní skupina (bez nabídky)',
            game_played: 'Zdroje, které hrály', game_played_found: 'z toho s nabídkou', game_moves: 'Tahy', game_level: 'Dosáhli úrovně {n}',
            wm_sources: 'Zdroje', wm_requests: 'Požadavky', wm_deepest: 'Nejhlubší stránka', wm_linked_n: 'Zdroje propojené sdíleným klíčem',
            wm_depth: 'Zdroje podle hloubky', wm_svc: 'Zdroje podle navštívené služby', notice: 'Experiment s upozorněním', grp_yes: 'Viděli upozornění',
            grp_no: 'Kontrolní skupina', n_sessions: 'Relace', n_addresses: 'Adresy', n_with: 'S příkazy', n_echo: 'Odpověděli jako AI agent',
            notice_note: 'Počty jen za toto období; test rozdílu je ve vyhodnocení pasti v Alertu.',
            notice_all: 'Upozornění teď vidí každá SSH relace. Kontrolní skupina je z doby předtím: oba sloupce spolu přímo nesrovnávejte.',
            notice_no_control: 'V tomto období není kontrolní skupina: upozornění viděla každá SSH relace.',
            notice_none: 'Žádná relace tohoto období do experimentu nepatří.',
            wd: 'Po,Út,St,Čt,Pá,So,Ne',
        },
    };
    const KINDS = ['remote', 'web', 'databases', 'files', 'mail', 'games', 'other'];      // fixed order = fixed colour
    const KIND_OF = { ssh: 'remote', telnet: 'remote', rdp: 'remote', vnc: 'remote', smb: 'files', ftp: 'files', http: 'web',
        mysql: 'databases', redis: 'databases', smtp: 'mail', minecraft: 'games' };
    const STEPS = ['connected', 'sent', 'login', 'commands', 'game', 'leaked'];

    let opts = null, root = null, body = null, tip = null, opener = null, asked = 0;
    const state = { days: 7, trap: '', tab: 'over', ip: null, page: 1, srcPage: 1, data: null, tables: {} };

    const lang = () => (opts && opts.lang() === 'cs' ? 'cs' : 'en');
    const L = (key, vars) => {
        let s = T[lang()][key] ?? key;
        for (const [k, v] of Object.entries(vars || {})) s = s.split('{' + k + '}').join(String(v));
        return s;
    };
    const num = n => Number(n || 0).toLocaleString(lang() === 'cs' ? 'cs-CZ' : 'en-GB');
    const when = u => (u ? new Date(u * 1000).toLocaleString(lang() === 'cs' ? 'cs-CZ' : 'en-GB') : '—');
    const country = c => c || L('unknown');
    const kindClass = trap => 'trv-k' + (KINDS.indexOf(KIND_OF[trap] || 'other') + 1);

    // ---- nodes ----
    function h(tag, attrs, ...children) {
        const svg = tag.startsWith('svg:');
        const el = svg ? document.createElementNS('http://www.w3.org/2000/svg', tag.slice(4)) : document.createElement(tag);
        for (const [k, v] of Object.entries(attrs || {})) {
            if (v === null || v === undefined || v === false) continue;
            if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
            else if (k === 'text') el.textContent = v;
            else el.setAttribute(k, v === true ? '' : v);
        }
        for (const c of children.flat(3)) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : String(c));
        return el;
    }
    const button = (label, onclick, attrs) => h('button', { type: 'button', class: 'trv-btn', onclick, ...attrs }, label);

    function hover(el, lines) {
        const show = ev => {
            tip.replaceChildren(...lines.map(l => h('div', { text: l })));
            tip.hidden = false;
            const box = el.getBoundingClientRect();
            const x = ev.clientX ?? box.left + box.width / 2, y = ev.clientY ?? box.top;
            tip.style.left = Math.max(8, Math.min(x + 12, window.innerWidth - tip.offsetWidth - 8)) + 'px';
            tip.style.top = Math.max(8, y - tip.offsetHeight - 10) + 'px';
        };
        el.addEventListener('mousemove', show);
        el.addEventListener('focus', show);
        el.addEventListener('mouseleave', () => { tip.hidden = true; });
        el.addEventListener('blur', () => { tip.hidden = true; });
        return el;
    }

    function table(head, rows, numeric = []) {
        if (!rows.length) return h('p', { class: 'trv-note', text: L('none') });
        return h('div', { class: 'trv-scroll' }, h('table', { class: 'trv-table' },
            h('thead', null, h('tr', null, head.map((x, i) => h('th', { class: numeric.includes(i) ? 'trv-num' : null, text: x })))),
            h('tbody', null, rows.map(r => h('tr', null, r.map((c, i) => h('td', { class: numeric.includes(i) ? 'trv-num' : null }, c)))))));
    }

    const card = (title, ...content) => h('section', { class: 'trv-card' }, h('h3', { text: title }), content);
    const note = text => h('p', { class: 'trv-note', text });

    // A chart with its table behind a switch.
    function withTable(id, title, chart, tableNode) {
        const holder = h('div', null, state.tables[id] ? tableNode() : chart());
        const sw = button(L(state.tables[id] ? 'as_chart' : 'as_table'), () => {
            state.tables[id] = !state.tables[id];
            holder.replaceChildren(state.tables[id] ? tableNode() : chart());
            sw.textContent = L(state.tables[id] ? 'as_chart' : 'as_table');
        });
        return h('section', { class: 'trv-card' }, h('div', { class: 'trv-cardhead' }, h('h3', { text: title }), sw), holder);
    }

    function bars(items, cls) {
        const max = Math.max(1, ...items.map(i => i.n));
        if (!items.length) return note(L('none'));
        return h('div', { class: 'trv-bars' }, items.map(i => {
            const fill = h('span', { class: 'trv-fill ' + (i.cls || cls || 'trv-k1') });
            fill.style.width = (i.n ? Math.max(1, 100 * i.n / max) : 0) + '%';
            return h('div', { class: 'trv-bar' }, h('span', { class: 'trv-label', title: i.label, text: i.label }),
                h('span', { class: 'trv-track' }, fill), h('span', { class: 'trv-num', text: num(i.n) + (i.extra || '') }));
        }));
    }

    // ---- charts ----
    function niceMax(v) {
        const p = 10 ** Math.floor(Math.log10(Math.max(1, v)));
        return [1, 2, 4, 6, 10].map(m => m * p).find(m => m >= v) || v;
    }

    const slotLabel = (u, hourly) => {
        const d = new Date(u * 1000);
        return hourly ? d.getHours() + ':00' : d.getDate() + '. ' + (d.getMonth() + 1) + '.';
    };

    function timeChart(d) {
        const W = 900, H = 220, M = 52, B = 22, hourly = d.days === 1;
        const kinds = [...d.kinds].sort((a, b) => KINDS.indexOf(a.kind) - KINDS.indexOf(b.kind));
        const totals = d.slots.map((_, i) => kinds.reduce((s, k) => s + k.series[i], 0));
        const max = niceMax(Math.max(2, ...totals)), step = (W - M) / d.slots.length, y = v => (H - B) * (1 - v / max) + 8;
        const svg = h('svg:svg', { viewBox: `0 0 ${W} ${H + 8}`, class: 'trv-svg', role: 'img', 'aria-label': L('over_time') });
        for (const f of [0, 0.5, 1]) {
            svg.append(h('svg:line', { x1: M, x2: W, y1: y(max * f), y2: y(max * f), class: 'trv-grid' }),
                h('svg:text', { x: M - 6, y: y(max * f) + 4, 'text-anchor': 'end', class: 'trv-axis' }, num(Math.round(max * f))));
        }
        const every = Math.max(1, Math.ceil(d.slots.length / 12));
        d.slots.forEach((u, i) => {
            let base = 0;
            const w = Math.min(40, Math.max(1, step * 0.76)), x = M + i * step + (step - w) / 2;
            const group = h('svg:g', { tabindex: 0, class: 'trv-hit' }, h('svg:rect', { x: M + i * step, y: 8, width: step, height: H - B, class: 'trv-hitbox' }));
            for (const k of kinds) {
                const v = k.series[i];
                if (!v) continue;
                group.append(h('svg:rect', { x, width: w, y: y(base + v), height: Math.max(1, y(base) - y(base + v)), class: 'trv-mark trv-k' + (KINDS.indexOf(k.kind) + 1) }));
                base += v;
            }
            hover(group, [(hourly ? slotLabel(u, true) : new Date(u * 1000).toLocaleDateString(lang() === 'cs' ? 'cs-CZ' : 'en-GB')) + ' — ' + num(totals[i]),
                ...kinds.filter(k => k.series[i]).map(k => L('kind_' + k.kind) + ': ' + num(k.series[i]))]);
            svg.append(group);
            if (i % every === 0) svg.append(h('svg:text', { x: M + i * step + step / 2, y: H + 4, 'text-anchor': 'middle', class: 'trv-axis' }, slotLabel(u, hourly)));
        });
        const legend = h('div', { class: 'trv-legend' }, kinds.map(k => h('span', null, h('i', { class: 'trv-k' + (KINDS.indexOf(k.kind) + 1) }), L('kind_' + k.kind))));
        return h('div', null, legend, h('div', { class: 'trv-scroll' }, svg));
    }

    function timeTable(d) {
        const hourly = d.days === 1;
        return table([L('period'), ...d.kinds.map(k => L('kind_' + k.kind))],
            d.slots.map((u, i) => [slotLabel(u, hourly), ...d.kinds.map(k => num(k.series[i]))]), d.kinds.map((_, i) => i + 1));
    }

    function spark(series, cls) {
        const max = Math.max(1, ...series), w = 110, ht = 22;
        const pts = series.map((v, i) => `${(i * w / Math.max(1, series.length - 1)).toFixed(1)},${(ht - 2 - v / max * (ht - 4)).toFixed(1)}`).join(' ');
        return h('svg:svg', { viewBox: `0 0 ${w} ${ht}`, width: w, height: ht, 'aria-hidden': 'true' }, h('svg:polyline', { points: pts, class: 'trv-spark ' + cls }));
    }

    const change = (n, prev) => {
        if (prev === null || prev === undefined) return '—';
        const diff = n - prev, pct = prev ? ' (' + (diff >= 0 ? '+' : '−') + Math.abs(Math.round(100 * diff / prev)) + ' %)' : '';
        return (diff > 0 ? '▲ +' : diff < 0 ? '▼ −' : '= ') + num(Math.abs(diff)) + pct;
    };

    function heatmap(d) {
        const days = L('wd').split(','), max = Math.max(1, ...d.heat.flat()), grid = h('div', { class: 'trv-heat', role: 'group', 'aria-label': L('heat') });
        grid.append(h('span'), ...Array.from({ length: 24 }, (_, i) => h('span', { class: 'trv-axis-h', text: i % 3 ? '' : i })));
        d.heat.forEach((row, day) => {
            grid.append(h('span', { class: 'trv-axis-h', text: days[day] }));
            row.forEach((v, hour) => {
                const cell = h('span', { class: 'trv-cell', tabindex: v ? 0 : null });
                cell.style.setProperty('--v', v ? Math.round(15 + 85 * v / max) + '%' : '0%');
                grid.append(hover(cell, [`${days[day]} ${hour}:00 — ${num(v)}`]));
            });
        });
        return h('div', { class: 'trv-scroll' }, grid);
    }

    // Four columns of nodes, bands between neighbours; a band keeps the colour of its trap.
    function sankey(d) {
        const columns = [[], [], [], []], index = [new Map(), new Map(), new Map(), new Map()], links = new Map();
        const label = [c => (c === '' ? L('others') : c), p => p.toUpperCase(), s => L('step_' + s), o => L('out_' + o)];
        const node = (col, key) => {
            let n = index[col].get(key);
            if (!n) { n = { key, col, n: 0, out: 0, in: 0, label: label[col](key) }; index[col].set(key, n); columns[col].push(n); }
            return n;
        };
        let total = 0;
        for (const f of d.flow) {
            const path = [node(0, f.country), node(1, f.trap), node(2, f.step), node(3, f.outcome)];
            total += f.n;
            path.forEach(p => { p.n += f.n; });
            for (let i = 0; i < 3; i++) {
                const key = JSON.stringify([i, path[i].key, path[i + 1].key, f.trap]);
                const l = links.get(key) || { a: path[i], b: path[i + 1], trap: f.trap, n: 0 };
                l.n += f.n;
                links.set(key, l);
            }
        }
        if (!total) return note(L('none'));
        columns[0].sort((a, b) => (a.key === '') - (b.key === '') || b.n - a.n);
        columns[1].sort((a, b) => b.n - a.n);
        columns[2].sort((a, b) => STEPS.indexOf(a.key) - STEPS.indexOf(b.key));
        columns[3].sort((a, b) => b.n - a.n);
        const W = 960, gap = 14, NW = 10, most = Math.max(...columns.map(c => c.length));
        const H = Math.max(260, most * 34), X = [150, 365, 575, 780];
        const scale = Math.min(...columns.map(c => (H - gap * (c.length - 1)) / total));
        columns.forEach(col => {
            let y = 8 + (H - col.reduce((s, n) => s + n.n * scale, 0) - gap * (col.length - 1)) / 2;
            for (const n of col) { n.x = X[n.col]; n.y = y; n.h = n.n * scale; y += n.h + gap; }
        });
        const svg = h('svg:svg', { viewBox: `0 0 ${W} ${H + 16}`, class: 'trv-svg', role: 'img', 'aria-label': L('flow_title') });
        const order = [...links.values()].sort((p, q) => p.a.y - q.a.y || p.b.y - q.b.y);
        for (const l of order) {
            const w = l.n * scale, x0 = l.a.x + NW, x1 = l.b.x, y0 = l.a.y + l.a.out, y1 = l.b.y + l.b.in, mx = (x0 + x1) / 2;
            l.a.out += w;
            l.b.in += w;
            const band = h('svg:path', { class: 'trv-band ' + kindClass(l.trap), tabindex: 0,
                d: `M${x0},${y0}C${mx},${y0} ${mx},${y1} ${x1},${y1}v${Math.max(0.8, w)}C${mx},${y1 + w} ${mx},${y0 + w} ${x0},${y0 + w}Z` });
            svg.append(hover(band, [`${l.a.label} → ${l.b.label}`, `${l.trap.toUpperCase()}: ${num(l.n)}`]));
        }
        for (const col of columns) {
            for (const n of col) {
                svg.append(hover(h('svg:rect', { x: n.x, y: n.y, width: NW, height: Math.max(1, n.h), rx: 2, class: 'trv-node' }), [n.label + ': ' + num(n.n)]));
                const left = n.col === 0;
                svg.append(h('svg:text', { x: left ? n.x - 6 : n.x + NW + 6, y: n.y + n.h / 2 + 4, 'text-anchor': left ? 'end' : 'start', class: 'trv-nodetext' },
                    (n.label.length > 22 ? n.label.slice(0, 21) + '…' : n.label) + ' · ' + num(n.n)));
            }
        }
        return h('div', { class: 'trv-scroll' }, svg);
    }

    // ---- views ----
    function tiles(list) {
        return h('div', { class: 'trv-tiles' }, list.map(([label, value, sub]) =>
            h('div', { class: 'trv-tile' }, h('span', { class: 'trv-tl', text: label }), h('b', { text: value }), sub ? h('small', { text: sub }) : null)));
    }

    function overviewTab(d) {
        const s = d.totals;
        return [
            tiles([[L('records'), num(s.n), s.prev === null ? L('no_prev') : L('vs_prev', { d: change(s.n, s.prev) })],
                [L('sources'), num(s.ips)], [L('countries'), num(s.countries)], [L('logins'), num(s.logins)],
                [L('cmd_sessions'), num(s.sessions_with_commands)], [L('blocked_now'), num(s.blocked), d.blocked_known ? '' : L('router_unknown')],
                [L('token_uses'), num(s.tokens)], [L('echo'), num(s.echo_ai)]]),
            d.totals.n ? [
                withTable('time', L('over_time'), () => timeChart(d), () => timeTable(d)),
                card(L('per_trap'), table(['col_trap', 'col_n', 'col_change', 'col_ips', 'col_logins', 'col_cmd', 'col_trend'].map(k => L(k)),
                    d.traps.map(x => [button(x.trap.toUpperCase(), () => { state.trap = x.trap; load(); }, { class: 'trv-link' }),
                        num(x.n), change(x.n, x.prev), num(x.ips), num(x.logins), num(x.sessions_with_commands), spark(x.series, kindClass(x.trap))]), [1, 3, 4, 5])),
                h('div', { class: 'trv-two' },
                    card(L('funnel'), bars(d.funnel.map(f => ({ label: L('step_' + f.step), n: f.ips })))),
                    card(L('heat'), heatmap(d))),
            ] : note(L('none')),
        ];
    }

    function flowTab(d) {
        return [withTable('flow', L('flow_title'), () => h('div', null, note(L('flow_note')),
            h('div', { class: 'trv-legend' }, KINDS.filter(k => d.kinds.some(x => x.kind === k)).map(k =>
                h('span', null, h('i', { class: 'trv-k' + (KINDS.indexOf(k) + 1) }), L('kind_' + k)))), sankey(d)),
        () => table(['col_country', 'col_trap', 'col_step', 'col_outcome', 'col_ips'].map(k => L(k)),
            [...d.flow].sort((a, b) => b.n - a.n).map(f => [f.country || L('others'), f.trap.toUpperCase(), L('step_' + f.step), L('out_' + f.outcome), num(f.n)]), [4]))];
    }

    const topTable = list => table([L('col_value'), L('col_count')], list.map(x => [h('code', { text: x.name }), num(x.n)]), [1]);

    function topTab(d) {
        const named = (list, fallback) => list.map(x => ({ label: x.name || fallback, n: x.n, extra: ' / ' + num(x.ips) }));
        return [
            d.top ? h('div', { class: 'trv-two' }, ['users', 'passwords', 'commands', 'paths'].map(k => card(L('top_' + k), topTable(d.top[k]))))
                : note(L('raw_hidden')),
            h('div', { class: 'trv-two' },
                card(L('top_countries') + ' (' + L('records') + ' / ' + L('sources') + ')', bars(named(d.countries, L('unknown')))),
                card(L('top_networks') + ' (' + L('records') + ' / ' + L('sources') + ')', bars(named(d.networks, L('unknown'))))),
        ];
    }

    // The two groups of the notice experiment; once everybody sees the notice there is no control group any more.
    function noticeCard(d) {
        const n = d.notice, groups = n.no.sessions ? ['yes', 'no'] : ['yes'];
        if (!n.yes.sessions && !n.no.sessions) return card(L('notice'), note(L('notice_none')));
        const rows = [['sessions', 'n_sessions'], ['addresses', 'n_addresses'], ['with_commands', 'n_with'], ['echo_ai', 'n_echo']];
        return card(L('notice'), table([L('col_value'), ...groups.map(g => L('grp_' + g))],
            rows.map(([k, label]) => [L(label), ...groups.map(g => num(n[g][k]))]), [1, 2]),
        !n.no.sessions ? note(L('notice_no_control')) : [d.notice_share >= 100 ? note(L('notice_all')) : null, note(L('notice_note'))]);
    }

    function expTab(d) {
        const g = d.game, w = d.webmaze;
        const kv = rows => table([L('col_value'), L('col_count')], rows.map(([k, v]) => [k, num(v)]), [1]);
        return [
            h('div', { class: 'trv-two' },
                g ? card(L('game'), kv([[L('game_found'), g.found], [L('game_control'), g.control], [L('game_played'), g.played],
                    [L('game_played_found'), g.played_found], [L('game_moves'), g.moves], ...g.levels.map((v, i) => [L('game_level', { n: i + 1 }), v])])) : null,
                noticeCard(d)),
            w ? card(L('webmaze'), tiles([[L('wm_sources'), num(w.sources)], [L('wm_requests'), num(w.requests)], [L('wm_deepest'), num(w.deepest)], [L('wm_linked_n'), num(w.linked)]]),
                h('div', { class: 'trv-two' }, h('div', null, h('h4', { text: L('wm_depth') }), bars(w.depths.map(x => ({ label: x.name, n: x.n })), 'trv-k2')),
                    h('div', null, h('h4', { text: L('wm_svc') }), bars(w.services.map(x => ({ label: x.name, n: x.n })), 'trv-k2')))) : null,
        ];
    }

    const outcomeBadge = o => h('span', { class: 'trv-badge trv-' + o, text: (o === 'blocked' ? '⛔ ' : o === 'earlier' ? '◐ ' : '○ ') + L('out_' + o) });

    function sourcesTab(d) {
        return [
            h('div', { class: 'trv-cardhead' }, note(L('total_sources', { n: num(d.total) })), button(L('csv'), () => sourcesCsv())),
            d.blocked_known ? null : note(L('router_unknown')),
            table(['col_ip', 'col_country', 'col_net', 'col_n', 'col_step', 'col_traps', 'col_logins', 'col_commands', 'col_last', 'col_outcome'].map(k => L(k)),
                d.rows.map(r => [button(r.ip, () => openSource(r.ip), { class: 'trv-link' }), country(r.country), r.isp, num(r.n), L('step_' + r.step),
                    r.traps.join(', '), num(r.logins), num(r.commands), when(r.last), outcomeBadge(r.outcome)]), [3, 6, 7]),
            pager(L('prev_p'), L('next_p'), d.page, d.more, p => { state.srcPage = p; load(); }),
        ];
    }

    function pager(prevLabel, nextLabel, page, more, go) {
        if (page === 1 && !more) return null;
        return h('div', { class: 'trv-pager' }, button(prevLabel, () => go(page - 1), { disabled: page === 1 }),
            h('span', { text: L('page', { n: page }) }), button(nextLabel, () => go(page + 1), { disabled: !more }));
    }

    // What the trap noted about a game: "offered", "control", "level 2, 14 moves" or the summary of the web maze.
    function gameText(g) {
        const level = /^level (\d+), (\d+) moves$/.exec(g), maze = /^depth (\d+), (\d+) requests/.exec(g);
        if (maze) return L('ev_wm', { d: maze[1], r: maze[2] });
        return L('ev_game', { g: level ? L('g_level', { l: level[1], m: level[2] }) : L('g_' + g) });
    }

    function event(e) {
        const chips = [h('span', { class: 'trv-chip ' + kindClass(e.trap), text: e.trap.toUpperCase() + (e.port ? ' :' + e.port : '') }),
            h('span', { class: 'trv-chip', text: L('step_' + e.step) }),
            e.logins ? h('span', { class: 'trv-chip', text: L('ev_logins', { n: e.logins }) }) : null,
            e.commands ? h('span', { class: 'trv-chip', text: L('ev_commands', { n: e.commands }) }) : null,
            e.notice ? h('span', { class: 'trv-chip', text: L('ev_notice_' + e.notice) }) : null,
            e.game ? h('span', { class: 'trv-chip', text: gameText(e.game) }) : null,
            e.echo_ai ? h('span', { class: 'trv-chip', text: L('ev_echo') }) : null];
        return h('li', null, h('time', { text: when(e.at) }), h('div', { class: 'trv-chips' }, chips),
            (e.tries || []).map(x => h('div', null, L('ev_login') + ': ', h('code', { text: x.password === null ? x.user : x.user + ' : ' + x.password }))),
            e.typed && e.typed.length ? h('pre', { text: e.typed.map(c => '$ ' + c).join('\n') }) : null,
            e.request ? h('pre', { text: e.request }) : null,
            e.text && e.text.trim() && !(e.typed && e.typed.length) && !(e.request && e.text.trim().startsWith(e.request) && !/\n\s*\S/.test(e.text.trim())) ? h('pre', { text: e.text }) : null,
            e.cut ? note(L('ev_cut')) : null,
            e.agent ? h('div', { class: 'trv-note' }, L('ev_agent') + ': ' + e.agent) : null);
    }

    function sourceView(d) {
        const b = d.block, w = d.webmaze;
        return [
            h('div', { class: 'trv-cardhead' }, button(L('back'), () => { state.ip = null; state.data = null; body.replaceChildren(); load(); }),
                button(L('csv'), () => sourceCsv(d.ip))),
            h('h3', { class: 'trv-src' }, L('src_title', { ip: d.ip }) + ' ', outcomeBadge(d.outcome)),
            note([country(d.country), d.isp].filter(Boolean).join(' · ')),
            b ? note(b.until ? L('block_until', { a: when(b.since), b: when(b.until), c: b.comment }) : L('block_perm', { a: when(b.since), c: b.comment })) : null,
            tiles([[L('records'), num(d.n)], [L('col_step'), L('step_' + d.step)], [L('logins'), num(d.logins)], [L('col_commands'), num(d.commands)],
                [L('col_first'), when(d.first)], [L('col_last'), when(d.last)]]),
            h('div', { class: 'trv-two' }, card(L('col_traps'), bars(d.traps.map(x => ({ label: x.trap.toUpperCase(), n: x.n, cls: kindClass(x.trap) })))),
                card(L('marks'), table([L('col_when'), L('col_event'), ''], d.marks.map(m => [when(m.at), L('mark_' + m.kind), m.detail])))),
            w ? card(L('webmaze'), note(L('wm_line', { d: w.depth, r: num(w.requests), a: when(w.first), b: when(w.last) })),
                note(L('wm_services') + ': ' + w.services.join(', ')),
                w.linked.length ? h('p', null, L('wm_linked') + ': ', w.linked.map(ip => button(ip, () => openSource(ip), { class: 'trv-link' }))) : null) : null,
            d.top ? h('div', { class: 'trv-two' }, ['users', 'passwords', 'commands', 'paths'].filter(k => d.top[k].length).map(k => card(L('top_' + k), topTable(d.top[k]))))
                : note(L('raw_hidden')),
            card(L('timeline'), d.events.length ? h('ol', { class: 'trv-timeline' }, d.events.map(event)) : note(L('none')),
                pager(L('prev'), L('next'), d.page, d.more, p => { state.page = p; load(); })),
        ];
    }

    // ---- CSV ----
    // A cell that starts like a formula would be run by a spreadsheet: it gets an apostrophe in front.
    const cell = v => {
        let s = String(v ?? '');
        if (/^\s*[=+\-@＝＋－＠]|^[\t\r\n]/.test(s)) s = "'" + s;
        return '"' + s.replace(/"/g, '""') + '"';
    };
    const csvText = rows => rows.map(r => r.map(cell).join(',')).join('\r\n') + '\r\n';

    function save(name, rows) {
        const url = URL.createObjectURL(new Blob(['\ufeff' + csvText(rows)], { type: 'text/csv;charset=utf-8' }));
        const a = h('a', { href: url, download: name });
        root.append(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    const iso = u => (u ? new Date(u * 1000).toISOString() : '');

    async function sourcesCsv() {
        try {
            const d = await opts.load('sources', { days: state.days, trap: state.trap, all: 1 });
            save(`traps-sources-${state.days}d.csv`, [['address', 'country', 'network', 'records', 'furthest_step', 'traps', 'logins', 'commands', 'first', 'last', 'outcome'],
                ...d.rows.map(r => [r.ip, r.country, r.isp, r.n, r.step, r.traps.join(' '), r.logins, r.commands, iso(r.first), iso(r.last), r.outcome])]);
        } catch (e) { fail(e); }
    }

    async function sourceCsv(ip) {
        try {
            const rows = [['time', 'trap', 'port', 'step', 'logins_tried', 'commands', 'request', 'text']];
            for (let page = 1; page <= 20; page++) {
                const d = await opts.load('source', { days: state.days, ip, page });
                for (const e of d.events)
                    rows.push([iso(e.at), e.trap, e.port, e.step, (e.tries || []).map(x => x.user + ':' + (x.password ?? '')).join(' | '),
                        (e.typed || []).join('\n'), e.request || '', e.text || '']);
                if (!d.more) break;
            }
            save(`traps-${ip.replace(/[^0-9a-f.]/gi, '_')}-${state.days}d.csv`, rows);
        } catch (e) { fail(e); }
    }

    // ---- the window ----
    function fail(e) {
        const code = e && T.en['err_' + e.code] ? e.code : 'other';
        if (code === 'other') console.error(e);
        body.replaceChildren(h('p', { class: 'trv-error', role: 'alert', text: L('err_' + code) }));
    }

    async function load() {
        const mine = ++asked;
        head();
        tip.hidden = true;
        body.setAttribute('aria-busy', 'true');
        if (!body.childElementCount) body.replaceChildren(note(L('loading')));
        try {
            const d = state.ip !== null ? await opts.load('source', { days: state.days, ip: state.ip, page: state.page })
                : state.tab === 'src' ? await opts.load('sources', { days: state.days, trap: state.trap, page: state.srcPage })
                    : await opts.load('overview', { days: state.days, trap: state.trap });
            if (mine !== asked) return;
            state.data = d;
            head();
            draw();
        } catch (e) {
            if (mine === asked) { state.data = null; fail(e); }
        }
        if (mine === asked) body.removeAttribute('aria-busy');
    }

    function draw() {
        const d = state.data;
        if (!d) return;
        const view = state.ip !== null ? sourceView : { over: overviewTab, flow: flowTab, top: topTab, src: sourcesTab, exp: expTab }[state.tab];
        body.replaceChildren(h('div', null, d.cut ? note(L('cut', { n: num(d.max_rows) })) : null, view(d)));
    }

    function head() {
        const d = state.data || {};
        const select = (id, label, options, value, on) => {
            const s = h('select', { id, onchange: ev => on(ev.target.value) }, options.map(([v, text]) => h('option', { value: v, text })));
            s.value = value;
            return h('label', null, h('span', { text: label }), s);
        };
        const periods = d.periods || state.periods || [1, 7, 30, 90];
        const filters = d.filters || state.filters || [];
        state.periods = periods;
        state.filters = filters;
        const reset = () => { state.page = state.srcPage = 1; load(); };
        root.querySelector('.trv-head').replaceChildren(
            h('h2', { id: 'trv-title', text: L('title') }),
            select('trv-days', L('period'), periods.map(n => [String(n), n === 1 ? L('day1') : L('days', { n })]), String(state.days), v => { state.days = Number(v); reset(); }),
            select('trv-trap', L('trap'), [['', L('all_traps')], ...filters.map(f => [f, f === 'webmaze' ? L('webmaze') : f === 'game' ? L('game') : f.toUpperCase()])],
                state.trap, v => { state.trap = v; state.ip = null; reset(); }),
            button(L('reload'), () => load()),
            button('✕', close, { class: 'trv-btn trv-x', 'aria-label': L('close'), title: L('close') }));
        root.querySelector('.trv-tabs').replaceChildren(...['over', 'flow', 'top', 'src', 'exp'].map(k =>
            button(L('tab_' + k), () => {
                if (state.tab === k && state.ip === null) return;
                const same = state.ip === null && state.tab !== 'src' && k !== 'src' && state.data;
                state.tab = k;
                state.ip = null;
                if (same) { head(); draw(); } else { state.data = null; body.replaceChildren(); load(); }
            }, { role: 'tab', 'aria-selected': String(state.tab === k && state.ip === null) })));
    }

    function openSource(ip) {
        state.ip = ip;
        state.page = 1;
        state.data = null;
        body.replaceChildren();
        body.scrollTop = 0;
        load();
    }

    const onKey = ev => {
        if (ev.key === 'Escape') { ev.stopPropagation(); close(); }
    };

    function close() {
        if (!root) return;
        asked++;
        document.removeEventListener('keydown', onKey, true);
        root.remove();
        root = null;
        if (opener && opener.focus) opener.focus();
    }

    function open(options) {
        close();
        opts = options;
        opener = document.activeElement;
        Object.assign(state, { ip: null, tab: 'over', data: null, page: 1, srcPage: 1 });
        body = h('div', { class: 'trv-body' });
        tip = h('div', { class: 'trv-tip', hidden: true });
        root = h('div', { class: 'trv', onclick: ev => { if (ev.target === root) close(); } },
            h('div', { class: 'trv-box', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'trv-title', tabindex: -1 },
                h('div', { class: 'trv-head' }), h('div', { class: 'trv-tabs', role: 'tablist' }), body), tip);
        document.body.append(root);
        document.addEventListener('keydown', onKey, true);
        root.querySelector('.trv-box').focus();
        load();
    }

    const redraw = () => { if (root) { head(); draw(); } };

    return { open, close, redraw, csvText };
})();
