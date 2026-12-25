// Public, device-local guided checkup only; no account or enrollment responses.
const CACHE = 'jpm-app-v2';
const SHELL = ['/app', '/app.js', '/manifest.webmanifest', '/icon.svg'];
const PUBLIC_ASSETS = new Set(SHELL.slice(1));

function publicRequest(pathname, options = {}) {
  return new Request(new URL(pathname, self.location.origin), {
    credentials: 'omit',
    cache: 'no-cache',
    redirect: 'manual',
    ...options,
  });
}

function canCache(response, pathname) {
  if (response.status !== 200 || response.type !== 'basic' || response.redirected) return false;
  const directives = (response.headers.get('cache-control') || '').split(',')
    .map((value) => value.split('=')[0].trim().toLowerCase());
  if (directives.includes('no-store') || directives.includes('private')) return false;
  const type = (response.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  if (pathname === '/app') return type === 'text/html';
  if (pathname === '/app.js') return ['text/javascript', 'application/javascript', 'application/ecmascript', 'text/ecmascript'].includes(type);
  if (pathname === '/manifest.webmanifest') return ['application/manifest+json', 'application/json'].includes(type);
  return pathname === '/icon.svg' && type === 'image/svg+xml';
}

async function installPublicShell() {
  const responses = await Promise.all(SHELL.map(async (pathname) => {
    const request = publicRequest(pathname, { redirect: 'error' });
    const response = await fetch(request);
    if (!canCache(response, pathname)) throw new Error('PUBLIC_CHECKUP_SHELL_UNAVAILABLE');
    return [request, response];
  }));
  const cache = await caches.open(CACHE);
  await Promise.all(responses.map(([request, response]) => cache.put(request, response)));
  await self.skipWaiting();
}

self.addEventListener('install', (e) => {
  // Typography has a system-font fallback; an optional asset must not make
  // the required offline checkup shell fail registration.
  e.waitUntil(installPublicShell());
});

self.addEventListener('activate', (e) => {
  // Keep other origin caches untouched; only this named cache is used below.
  e.waitUntil(self.clients.claim());
});

async function servePublicShell(pathname) {
  const request = publicRequest(pathname);
  let response;
  try {
    response = await fetch(request);
  } catch {
    const cache = await caches.open(CACHE);
    const stored = await cache.match(request);
    return stored || new Response('Public checkup is unavailable offline.', { status: 503 });
  }
  // Do not turn redirects, authorization denials, errors, or non-cacheable
  // responses into offline success. Only the explicit anonymous shell refreshes.
  if (canCache(response, pathname)) {
    try {
      const cache = await caches.open(CACHE);
      await cache.put(request, response.clone());
    } catch {
      // An unavailable cache must not break the online public checkup.
    }
  }
  return response;
}

self.addEventListener('fetch', (e) => {
  const { origin, pathname, search } = new URL(e.request.url);
  if (e.request.method !== 'GET' || origin !== self.location.origin || search) return;
  if ((pathname === '/app' || pathname === '/app.html') && e.request.mode === 'navigate') {
    e.respondWith(servePublicShell('/app'));
  } else if (PUBLIC_ASSETS.has(pathname)) {
    e.respondWith(servePublicShell(pathname));
  }
});
