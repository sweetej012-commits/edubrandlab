/* 에듀브랜드랩 서비스 워커 — 앱 껍데기는 캐시, 데이터는 네트워크 우선 */
const CACHE = 'edubrandlab-v5';
const SHELL = [
  './',
  './index.html',
  './styles.css',
  './app.js',
  './manifest.webmanifest',
  './assets/icon-v2-192.png',
  './assets/icon-v2-512.png',
  './assets/apple-touch-icon-v2.png',
  './assets/favicon-v2-32.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE).then((cache) => cache.addAll(SHELL)).then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))),
    ).then(() => self.clients.claim()),
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // 데이터는 항상 새 것을 먼저: 실패하면 캐시로
  if (url.pathname.endsWith('data.enc.json')) {
    event.respondWith(
      fetch(req).then((res) => {
        const copy = res.clone();
        caches.open(CACHE).then((cache) => cache.put(req, copy));
        return res;
      }).catch(() => caches.match(req)),
    );
    return;
  }

  // 그 밖의 파일은 캐시 우선, 없으면 네트워크
  event.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      const copy = res.clone();
      caches.open(CACHE).then((cache) => cache.put(req, copy));
      return res;
    }).catch(() => caches.match('./index.html'))),
  );
});
