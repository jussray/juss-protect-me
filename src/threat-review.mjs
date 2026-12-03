export const THREAT_KINDS = Object.freeze([
  'malware',
  'ransomware',
  'phishing',
  'scam',
  'deepfake',
  'credential_exposure',
  'account_takeover',
  'privacy_exposure',
  'unsafe_network',
  'device_tamper',
  'unknown',
]);

const SENSITIVE_KEY = /^(password|passcode|secret|token|cookie|authorization|ssn|social_security_number|raw_ip|ip_address|email)$/i;

function walkKeys(value, path = '$') {
  if (!value || typeof value !== 'object') return;
  for (const [key, child] of Object.entries(value)) {
    if (SENSITIVE_KEY.test(key)) {
      throw new Error(`raw sensitive field is forbidden in evidence: ${path}.${key}`);
    }
    walkKeys(child, `${path}.${key}`);
  }
}

export function assertThreatEvent(event) {
  if (!event || typeof event !== 'object') throw new Error('event is required');
  if (!THREAT_KINDS.includes(event.kind)) throw new Error(`unsupported threat kind: ${event.kind}`);
  if (!['low', 'medium', 'high', 'critical'].includes(event.severity)) throw new Error('event.severity is invalid');
  if (!(Number.isFinite(event.confidence) && event.confidence >= 0 && event.confidence <= 1)) {
    throw new Error('event.confidence must be between 0 and 1');
  }
  if (!String(event.summary ?? '').trim()) throw new Error('event.summary is required');
  walkKeys(event);
}

export function evaluateThreat(event) {
  assertThreatEvent(event);
  const { kind, severity, confidence } = event;
  const lowConfidence = confidence < 0.75;
  if (lowConfidence || kind === 'unknown') {
    return Object.freeze({ action: 'manual_review', confidence, reason: 'insufficient-confidence-or-attribution' });
  }

  if (kind === 'phishing' || kind === 'scam' || kind === 'deepfake') {
    return Object.freeze({ action: severity === 'low' ? 'notify' : 'block_navigation', confidence, reason: `${kind}-content-risk` });
  }
  if (kind === 'malware' || kind === 'ransomware') {
    return Object.freeze({ action: severity === 'critical' ? 'isolate_device' : 'quarantine_file', confidence, reason: `${kind}-execution-risk` });
  }
  if (kind === 'account_takeover' || kind === 'credential_exposure') {
    return Object.freeze({ action: severity === 'low' ? 'notify' : 'revoke_session', confidence, reason: `${kind}-identity-risk` });
  }
  if (kind === 'device_tamper') {
    return Object.freeze({ action: severity === 'high' || severity === 'critical' ? 'isolate_device' : 'notify', confidence, reason: 'device-integrity-risk' });
  }
  return Object.freeze({ action: 'notify', confidence, reason: `${kind}-user-attention` });
}

