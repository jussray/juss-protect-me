import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import { assertThreatEvent } from './threat-review.mjs';
export { THREAT_KINDS, assertThreatEvent, evaluateThreat } from './threat-review.mjs';

export const REVERSIBLE_ACTIONS = Object.freeze([
  'notify',
  'block_navigation',
  'quarantine_file',
  'isolate_device',
  'revoke_session',
  'manual_review',
]);

const FULL_SHA = /^[0-9a-f]{40}$/i;
function stable(value) {
  if (Array.isArray(value)) return value.map(stable);
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, stable(value[key])]));
  }
  return value;
}

function canonical(value) {
  return JSON.stringify(stable(value));
}

function digest(kind, material, secret = null) {
  return kind === 'hmac-sha256'
    ? createHmac('sha256', secret).update(material).digest('hex')
    : createHash('sha256').update(material).digest('hex');
}

function assertIso(value, name) {
  if (typeof value !== 'string' || Number.isNaN(Date.parse(value))) {
    throw new Error(`${name} must be an ISO-compatible timestamp`);
  }
}

export function assertModelIdentity(identity) {
  if (!identity || typeof identity !== 'object') throw new Error('identity is required');
  if (!String(identity.modelVersion ?? '').trim()) throw new Error('identity.modelVersion is required');
  if (!String(identity.policyVersion ?? '').trim()) throw new Error('identity.policyVersion is required');
  if (!String(identity.deviceScope ?? '').trim()) throw new Error('identity.deviceScope is required');
  if (identity.sourceSha !== undefined && !FULL_SHA.test(String(identity.sourceSha))) {
    throw new Error('identity.sourceSha must be a full 40-character Git SHA when present');
  }
  if (identity.sensorVersions !== undefined && (typeof identity.sensorVersions !== 'object' || Array.isArray(identity.sensorVersions))) {
    throw new Error('identity.sensorVersions must be an object when present');
  }
}

export function authorizeRecommendedAction(recommendation, policy = {}) {
  if (!recommendation || !REVERSIBLE_ACTIONS.includes(recommendation.action)) {
    return Object.freeze({ authorized: false, reason: 'unsupported-or-destructive-action' });
  }
  if (recommendation.action === 'manual_review' || recommendation.action === 'notify') {
    return Object.freeze({ authorized: true, reason: 'non-destructive-user-safety-action' });
  }
  const minConfidence = Number.isFinite(policy.minConfidence) ? policy.minConfidence : 0.9;
  const allowed = Array.isArray(policy.autoActions) ? new Set(policy.autoActions) : new Set();
  if (recommendation.confidence < minConfidence) {
    return Object.freeze({ authorized: false, reason: 'below-policy-confidence-threshold' });
  }
  if (!allowed.has(recommendation.action)) {
    return Object.freeze({ authorized: false, reason: 'separate-policy-approval-required' });
  }
  return Object.freeze({ authorized: true, reason: 'separate-policy-authorized-reversible-action' });
}

export function createEvidenceReceipt({ id, event, identity, evidenceRefs = [], observedAt, secret = null }) {
  if (!/^[A-Z][A-Z0-9_-]{2,127}$/.test(String(id ?? ''))) {
    throw new Error('receipt id must be an uppercase stable identifier');
  }
  assertThreatEvent(event);
  assertModelIdentity(identity);
  assertIso(observedAt, 'observedAt');
  if (!Array.isArray(evidenceRefs) || !evidenceRefs.every((ref) => typeof ref === 'string' && ref.trim())) {
    throw new Error('evidenceRefs must contain non-empty strings');
  }

  const receiptKind = secret ? 'hmac-sha256' : 'sha256-unauthenticated';
  const state = evidenceRefs.length === 0 ? 'unknown' : secret ? 'verified' : 'inferred';
  const core = {
    schema: 'juss-protect-me/model-one-evidence@v1',
    id,
    state,
    observedAt,
    identity: stable(identity),
    event: stable(event),
    evidenceRefs: [...evidenceRefs],
    invalidatedBy: [],
    authority: { level: 'evidence_only', canAuthorize: false },
    receiptKind,
  };
  return Object.freeze({ ...core, receipt: digest(receiptKind, canonical(core), secret) });
}

export function verifyEvidenceReceipt(receipt, secret = null) {
  if (!receipt?.receipt || !receipt?.receiptKind) return false;
  if (receipt.receiptKind === 'hmac-sha256' && !secret) return false;
  const { receipt: supplied, ...core } = receipt;
  const expected = digest(receipt.receiptKind, canonical(core), secret);
  const a = Buffer.from(String(supplied), 'hex');
  const b = Buffer.from(expected, 'hex');
  return a.length === b.length && a.length > 0 && timingSafeEqual(a, b);
}

export function evaluateReceiptStaleness(receipt, currentIdentity) {
  assertModelIdentity(currentIdentity);
  const previous = receipt?.identity;
  if (!previous) return Object.freeze({ state: 'stale', invalidatedBy: ['missing_receipt_identity'] });
  const invalidatedBy = [];
  for (const key of ['modelVersion', 'policyVersion', 'deviceScope', 'sourceSha']) {
    if ((previous[key] ?? null) !== (currentIdentity[key] ?? null)) invalidatedBy.push(`${key}_changed`);
  }
  if (canonical(previous.sensorVersions ?? {}) !== canonical(currentIdentity.sensorVersions ?? {})) {
    invalidatedBy.push('sensor_versions_changed');
  }
  return Object.freeze({
    state: invalidatedBy.length ? 'stale' : receipt.state,
    invalidatedBy,
  });
}
