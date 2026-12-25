import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import vm from 'node:vm';

const source = fs.readFileSync(new URL('../public/sw.js', import.meta.url), 'utf8');
const origin = 'https://synthetic-checkup.invalid';
const cacheName = 'jpm-app-v2';
const types = new Map([
  ['/app', 'text/html'], ['/app.js', 'text/javascript'],
  ['/manifest.webmanifest', 'application/manifest+json'], ['/icon.svg', 'image/svg+xml'],
]);

function mockResponse(pathname, { status = 200, cacheControl = 'no-cache', content = 'public-shell', type = types.get(pathname), redirected = false } = {}) {
  return {
    status, type: 'basic', redirected, content,
    headers: new Headers({ 'cache-control': cacheControl, 'content-type': type || 'text/plain' }),
    clone() { return this; },
  };
}

function fixture() {
  const listeners = new Map();
  const stores = new Map([['unrelated-cache', new Map([['unrelated', 'preserved']])]]);
  const network = [];
  const cacheChanges = [];
  let active = false;
  let online = true;
  let resolveResponse = (pathname) => mockResponse(pathname);
  const toUrl = (request) => new URL(typeof request === 'string' ? request : request.url, origin).href;
  const caches = {
    async open(name) {
      if (!stores.has(name)) stores.set(name, new Map());
      const store = stores.get(name);
      return {
        async put(request, response) { store.set(toUrl(request), response); cacheChanges.push(toUrl(request)); },
        async match(request) { return store.get(toUrl(request)); },
        async addAll(requests) {
          for (const request of requests) {
            const url = new URL(toUrl(request));
            if (!types.has(url.pathname)) throw new Error('missing optional asset');
            store.set(url.href, mockResponse(url.pathname));
          }
        },
      };
    },
    async keys() { return [...stores.keys()]; },
    async delete(name) { return stores.delete(name); },
    async match(request) {
      for (const store of stores.values()) if (store.has(toUrl(request))) return store.get(toUrl(request));
      return undefined;
    },
  };
  const self = {
    location: { origin },
    addEventListener(name, listener) { listeners.set(name, listener); },
    async skipWaiting() { active = true; },
    clients: { async claim() {} },
  };
  const fetch = async (request) => {
    network.push(request);
    if (!online) throw new Error('network unavailable');
    return resolveResponse(new URL(request.url).pathname);
  };
  vm.runInNewContext(source, { self, caches, fetch, URL, Set, Request, Response, Headers });
  return {
    stores, network, cacheChanges, isActive: () => active,
    offline() { online = false; },
    response(fn) { resolveResponse = fn; },
    async lifecycle(name) {
      let promise;
      listeners.get(name)({ waitUntil(p) { promise = p; } });
      await promise;
    },
    request(path, { method = 'GET', mode = 'navigate', absolute = false } = {}) {
      let promise;
      listeners.get('fetch')({ request: { url: absolute ? path : origin + path, method, mode }, respondWith(p) { promise = p; } });
      return promise;
    },
  };
}

test('offline installation requires only real anonymous core assets and preserves unrelated caches', async () => {
  const f = fixture();
  await f.lifecycle('install');
  await f.lifecycle('activate');
  assert.equal(f.isActive(), true);
  assert.deepEqual(f.network.map(r => new URL(r.url).pathname).sort(), [...types.keys()].sort());
  for (const request of f.network) {
    assert.equal(request.credentials, 'omit');
    assert.equal(request.redirect, 'error');
  }
  assert.ok(f.stores.has('unrelated-cache'));
  assert.equal(f.stores.get('unrelated-cache').get('unrelated'), 'preserved');
  f.offline();
  assert.equal((await f.request('/app')).content, 'public-shell');
  assert.equal((await f.request('/app.html')).content, 'public-shell');
});

test('public checkup online refresh wins; offline serves only last anonymous public shell', async () => {
  const f = fixture();
  await f.lifecycle('install');
  f.response(path => mockResponse(path, { content: 'updated' }));
  assert.equal((await f.request('/app')).content, 'updated');
  assert.equal(f.network.at(-1).credentials, 'omit');
  assert.equal(f.network.at(-1).redirect, 'manual');
  f.offline();
  assert.equal((await f.request('/app.html')).content, 'updated');
  assert.equal((await f.request('/app.js', { mode: 'cors' })).content, 'public-shell');
});

test('private, paid, other-origin, query-bearing and non-GET requests are never intercepted', async () => {
  const f = fixture();
  for (const path of ['/checkout', '/buy', '/account', '/founder', '/api/anything', '/app?token=synthetic', '/app.js?x=1', '/fonts/playfair-var.woff2']) {
    assert.equal(f.request(path), undefined, path);
  }
  assert.equal(f.request('https://other.invalid/app.js', { absolute: true }), undefined);
  assert.equal(f.request('/app', { method: 'POST' }), undefined);
  assert.equal(f.request('/app', { mode: 'cors' }), undefined);
  assert.equal(f.network.length, 0);
});

test('denial, redirect, private and malformed responses cannot overwrite the public shell or become offline success', async () => {
  const f = fixture();
  await f.lifecycle('install');
  for (const options of [
    { status: 403 }, { status: 302 }, { redirected: true }, { cacheControl: 'private="synthetic"' },
    { cacheControl: 'no-store' }, { cacheControl: 'private = "synthetic"' }, { cacheControl: 'no-store = "synthetic"' }, { type: 'application/json' },
  ]) {
    const before = f.cacheChanges.length;
    f.response(path => mockResponse(path, { ...options, content: 'unapproved' }));
    assert.equal((await f.request('/app')).content, 'unapproved');
    assert.equal(f.cacheChanges.length, before);
  }
  f.offline();
  assert.equal((await f.request('/app')).content, 'public-shell');
  for (const denied of [
    { status: 204 }, { status: 403 }, { status: 302 }, { redirected: true },
    { cacheControl: 'private="synthetic"' }, { cacheControl: 'no-store' }, { cacheControl: 'private = "synthetic"' }, { cacheControl: 'no-store = "synthetic"' }, { type: 'text/html' },
  ]) {
    const clean = fixture();
    clean.response(path => mockResponse(path, path === '/app.js' ? denied : {}));
    await assert.rejects(clean.lifecycle('install'), /PUBLIC_CHECKUP_SHELL_UNAVAILABLE/);
    assert.equal(clean.isActive(), false);
    assert.equal(clean.stores.has(cacheName), false);
    assert.equal(clean.cacheChanges.length, 0);
  }
});
