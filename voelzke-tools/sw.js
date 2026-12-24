// Service Worker – Völzke Tools (IBN-Protokolle + Checklisten in einer App)
// Cached die App beim ersten Laden, damit sie danach komplett offline funktioniert.

const CACHE_NAME = 'voelzke-tools-v18'; // bei jedem Deploy erhöhen, sonst bleiben alte Geräte auf altem Stand
const ASSETS = [
  './',
  './index_5.html',
  './manifest.json',
  './icon-192.png',
  './icon-512.png',
  './apple-touch-icon.png',
  './favicon-32.png'
];

self.addEventListener('install', event => {
  event.waitUntil(
    // cache:'reload' umgeht den Browser-Cache (GitHub Pages liefert max-age=600), sonst landet beim Update u. U. die alte Version im neuen Cache
    caches.open(CACHE_NAME).then(cache => cache.addAll(ASSETS.map(u => new Request(u, { cache: 'reload' }))))
  );
  self.skipWaiting();
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', event => {
  if (event.request.method !== 'GET') return;
  event.respondWith(
    caches.match(event.request).then(cached => {
      // Im Hintergrund immer frisch vom Server holen (nicht aus dem Browser-Cache), damit das nächste Öffnen aktuell ist
      const frisch = event.request.mode === 'navigate'
        ? new Request(event.request.url, { cache: 'no-cache', credentials: 'same-origin' })
        : new Request(event.request, { cache: 'no-cache' });
      const fetchPromise = fetch(frisch)
        .then(networkResponse => {
          if (networkResponse && networkResponse.status === 200) {
            const clone = networkResponse.clone();
            caches.open(CACHE_NAME).then(cache => cache.put(event.request, clone));
          }
          return networkResponse;
        })
        .catch(() => cached);
      return cached || fetchPromise;
    })
  );
});
