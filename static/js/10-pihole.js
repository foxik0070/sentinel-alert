// 10-pihole.js — PiHole tab
// ================================================================
// PIHOLE
// ================================================================
let _phCharts = {};
let _phInitDone = false;
let _phInterval = null;

function phInit() {
    if (_phInitDone) return;
    _phInitDone = true;

    _phCharts.overtime = new Chart($('ph-overtime-chart'), {
        type: 'line',
        data: { labels: [], datasets: [
            { label: tr('svc_ph_total'),   data: [], borderColor: '#38bdf8', backgroundColor: 'rgba(56,189,248,0.08)', fill: true, tension: 0.3, pointRadius: 0 },
            { label: tr('svc_ph_blocked'), data: [], borderColor: '#ff2a5e', backgroundColor: 'rgba(255,42,94,0.08)',  fill: true, tension: 0.3, pointRadius: 0 },
        ]},
        options: {
            maintainAspectRatio: false, animation: false,
            plugins: { legend: { labels: { color: '#7f9fa5', font: { size: 11 }, boxWidth: 10 } }, datalabels: { display: false } },
            scales: {
                x: { grid: { display: false }, ticks: { color: '#7f9fa5', font: { size: 11 }, maxTicksLimit: 12 } },
                y: { min: 0, grid: { color: 'var(--grid-line)' }, ticks: { color: '#7f9fa5', font: { size: 11 } } }
            }
        }
    });

    _phCharts.breakdown = new Chart($('ph-breakdown-chart'), {
        type: 'doughnut',
        data: { labels: [tr('svc_ph_allowed'), tr('svc_ph_blocked'), tr('svc_ph_cached')], datasets: [{ data: [], backgroundColor: ['#38bdf8','#ff2a5e','#ffe83b'], borderWidth: 0 }] },
        options: {
            maintainAspectRatio: false,
            plugins: {
                legend: { position: 'right', labels: { color: '#7f9fa5', font: { size: 11 }, boxWidth: 10 } },
                datalabels: { color: '#fff', font: { weight: 'bold', size: 11 },
                    formatter: (v, ctx) => { const s = ctx.dataset.data.reduce((a,b)=>a+b,0); const p=v*100/s; return p>5?Math.round(p)+'%':''; } }
            },
            cutout: '65%'
        }
    });

    _phInterval = setInterval(() => { if (tabShown('pihole')) phUpdate(); }, 30000);
}

async function phUpdate() {
    try {
        const data = await fetch('/api/pihole/data').then(r => r.json());
        const instances = Object.values(data.instances || {});

        $('ph-instance-count').textContent = instances.length;

        // Aggregate from primary (or first connected)
        const primary = instances.find(i => i.primary && i.connected) || instances.find(i => i.connected);
        if (primary?.stats) {
            const s = primary.stats;
            $('ph-queries').textContent  = s.queries_today?.toLocaleString() || '0';
            $('ph-blocked').textContent  = s.blocked_today?.toLocaleString() || '0';
            $('ph-pct').textContent      = s.percent_blocked + '%';
            setGauge('ph-g-pct', (s.percent_blocked || 0) / 100, 'var(--yellow)');
            $('ph-domains').textContent  = s.domains_blocked?.toLocaleString() || '0';
            $('ph-error-cell').style.display = 'none';
        } else if (instances.length) {
            // no instance connected → error in the toolbar
            $('ph-error-cell').style.display = '';
            $('ph-error-msg').textContent = instances[0].last_error || tr('svc_ph_all_disconnected');
        }

        // Instance cards
        $('ph-instances').className = 'ph-inst';
        $('ph-instances').innerHTML = instances.map(inst => {
            const s = inst.stats || {};
            const st = inst.connected ? 'up' : 'down';
            const badge = inst.primary ? `<span class="svc-type-badge">${tr('svc_ph_primary')}</span>` : '';
            const num = (v, lbl, col) => `<div><b${col ? ` style="color:${col}"` : ''}>${v}</b><span>${lbl}</span></div>`;
            return `<div class="svc-tile ${st}">
                <div class="svc-t-top"><span class="svc-t-state ${st}">${inst.connected ? '● UP' : '✖ DOWN'}</span>${badge}
                    ${inst.version ? `<span class="svc-t-ssl">${_esc(inst.version)}</span>` : ''}</div>
                <div class="svc-t-name" title="${_esc(inst.host)}">${_esc(inst.host)}</div>
                ${inst.connected ? `<div class="svc-t-nums">
                    ${num((s.queries_today||0).toLocaleString(), tr('svc_ph_queries'))}
                    ${num((s.blocked_today||0).toLocaleString() + ' (' + (s.percent_blocked||0) + ' %)', tr('svc_ph_blocked'), 'var(--red)')}
                    ${num(s.unique_clients||0, tr('svc_ph_clients'))}
                </div>
                <div class="svc-t-foot"><span>${tr('svc_ph_status')}: <b style="color:${s.status==='enabled'?'var(--green)':'var(--red)'}">${_esc(s.status||'?')}</b></span></div>`
                : `<div class="svc-t-tgt" style="color:var(--red);white-space:normal;">${_esc(inst.last_error||tr('svc_ph_disconnected'))}</div>`}
            </div>`;
        }).join('');

        // Overtime chart (from primary)
        if (primary?.overtime?.length) {
            const ot = primary.overtime;
            _phCharts.overtime.data.labels = ot.map(e => {
                const d = new Date(e.ts * 1000);
                return d.getHours().toString().padStart(2,'0') + ':' + d.getMinutes().toString().padStart(2,'0');
            });
            _phCharts.overtime.data.datasets[0].data = ot.map(e => e.total);
            _phCharts.overtime.data.datasets[1].data = ot.map(e => e.blocked);
            _phCharts.overtime.update('none');
        }

        // Breakdown doughnut
        if (primary?.stats) {
            const s = primary.stats;
            const allowed = (s.queries_today || 0) - (s.blocked_today || 0) - (s.queries_cached || 0);
            _phCharts.breakdown.data.datasets[0].data = [Math.max(0,allowed), s.blocked_today||0, s.queries_cached||0];
            _phCharts.breakdown.update('none');
        }

        // Top domains
        const tops  = primary?.top_domains  || [];
        const topbl = primary?.top_blocked  || [];
        $('ph-top-domains').innerHTML = tops.map(d =>
            `<tr><td style="color:var(--fg);">${escape(d.domain||d.name||d)}</td>
             <td style="text-align:right;color:#38bdf8;font-weight:bold;">${(d.count||d.hits||0).toLocaleString()}</td></tr>`
        ).join('') || `<tr><td colspan="2" class="empty">${tr('svc_ph_no_data')}</td></tr>`;
        $('ph-top-blocked').innerHTML = topbl.map(d =>
            `<tr><td style="color:var(--fg);">${escape(d.domain||d.name||d)}</td>
             <td style="text-align:right;color:var(--red);font-weight:bold;">${(d.count||d.hits||0).toLocaleString()}</td></tr>`
        ).join('') || `<tr><td colspan="2" class="empty">${tr('svc_ph_no_data')}</td></tr>`;

    } catch(e) { console.error('phUpdate failed:', e); }
}

document.addEventListener('alert:lang', () => {
    if (!_phInitDone) return;
    const ot = _phCharts.overtime.data.datasets;
    ot[0].label = tr('svc_ph_total');
    ot[1].label = tr('svc_ph_blocked');
    _phCharts.overtime.update('none');
    _phCharts.breakdown.data.labels = [tr('svc_ph_allowed'), tr('svc_ph_blocked'), tr('svc_ph_cached')];
    _phCharts.breakdown.update('none');
    phUpdate();
});
