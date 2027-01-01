// Service worker — offline shell for Sentinel-Alert.
// Strategy: app shell (static files) cache-first; API and WS always from the network.
const CACHE = 'sentinel-shell-v4';
const SHELL = [
    '/',
    '/static/style.css',
    '/static/manifest.webmanifest',
    '/static/js/00-ui.js',
    '/static/js/01-globe.js',
    '/static/js/02-devices.js',
    '/static/js/03-core.js',
    '/static/js/04-topology.js',
    '/static/js/06-proxy.js',
    '/static/js/07-netmap.js',
    '/static/js/08-services.js',
    '/static/js/09-mikrotik.js',
    '/static/js/10-pihole.js',
    '/static/js/11-ux.js',
    '/static/js/12-evaluation.js',
    '/static/js/13-traps.js',
    '/static/js/14-traps-open.js',
    '/static/traps.css',
    '/static/vendor/globe.gl.min.js',
    '/static/vendor/chart.umd.min.js',
    '/static/vendor/d3.min.js',
    '/static/vendor/icon-192.png',
];

self.addEventListener('install', e => {
    e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', e => {
    e.waitUntil(
        caches.keys()
            .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
            .then(() => self.clients.claim())
    );
});

self.addEventListener('fetch', e => {
    const req = e.request;
    if (req.method !== 'GET') return;
    const url = new URL(req.url);
    // API and WS never from the cache — they need live data
    if (url.pathname.startsWith('/api/') || url.pathname.startsWith('/ws') || url.pathname === '/no-role') return;

    // App shell: network-first with a cache fallback (offline); static assets
    // update at runtime, but during a network outage the app boots from the cache.
    e.respondWith(
        fetch(req)
            .then(resp => {
                if (resp.ok && !resp.redirected && (url.origin === location.origin)) {
                    const copy = resp.clone();
                    caches.open(CACHE).then(c => c.put(req, copy));
                }
                return resp;
            })
            .catch(() => caches.match(req).then(r => r || caches.match('/')))
    );
});
