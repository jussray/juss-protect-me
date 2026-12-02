import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import test from 'node:test';
import { createEdgeShield } from '../platform/edge-shield.mjs';

const upstream = { fetch: async () => new Response('upstream', { status: 200 }) };
const request = (path, method = 'GET') => new Request(`https://protect.example${path}`, { method });
const allow = { SHIELD_RATE_LIMITER: { limit: async () => ({ success: true }) } };

test('edge shield decoys probes and unsafe HTTP methods before the app', async () => {
  const shield = createEdgeShield(upstream);
  assert.equal((await shield.fetch(request('/%252eenv'))).status, 404);
  const trace = { method: 'TRACE', url: 'https://protect.example/anything', headers: new Headers() };
  assert.equal((await shield.fetch(trace)).status, 404);
});

test('edge shield fails closed when a sensitive-route limiter is unavailable', async () => {
  const shield = createEdgeShield(upstream);
  assert.equal((await shield.fetch(request('/founder'), {})).status, 503);
  assert.equal((await shield.fetch(request('/'), {})).status, 200);
});

test('edge shield limits every sensitive route and preserves safe traffic', async () => {
  const shield = createEdgeShield(upstream);
  assert.equal((await shield.fetch(request('/checkout/session'), allow)).status, 200);
  const denied = createEdgeShield(upstream);
  const env = { SHIELD_RATE_LIMITER: { limit: async () => ({ success: false }) } };
  const response = await denied.fetch(request('/account/rotate'), env);
  assert.equal(response.status, 429);
  assert.equal(response.headers.get('retry-after'), '60');
});

// Preview-only configuration must never borrow production state or authority.
test('preview resource bindings are isolated from production', () => {
  const cfg = JSON.parse(readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8'));
  for (const binding of ["SHIELD_RATE_LIMITER"]) {
    const prod = cfg.ratelimits.find((x) => x.name === binding);
    const preview = cfg.previews.ratelimits.find((x) => x.name === binding);
    assert.ok(prod, 'production limiter missing');
    assert.ok(preview, 'preview limiter missing');
    assert.notEqual(String(preview.namespace_id), String(prod.namespace_id));
    assert.ok(preview.simple.limit > 0);
    assert.ok(preview.simple.period > 0);
  }
  const prodKv = cfg.kv_namespaces.find((x) => x.binding === 'USERS_KV');
  const previewKv = cfg.previews.kv_namespaces.find((x) => x.binding === 'USERS_KV');
  assert.ok(prodKv && previewKv);
  assert.notEqual(previewKv.id, prodKv.id);
  for (const secret of ['SESSION_SECRET', 'STRIPE_SECRET_KEY', 'MODEL_API_KEY', 'FOUNDER_PASSWORD', 'SHIELD_SECRET']) {
    assert.equal(Object.hasOwn(cfg.previews.vars ?? {}, secret), false);
  }
});
