# Juss Protect Me — Model One

**Human-first personal cyber defense.**

Model One is the consumer-facing Protect Me system: device, browser, identity, scam, privacy, family, and recovery protection built around one rule: **security claims must carry proof, and proof never grants itself authority.**

## Install

Requires Node.js >= 20. Zero runtime dependencies.

```sh
git clone https://github.com/jussray/juss-protect-me.git
cd juss-protect-me
npm install
npm link            # puts the `juss-protect-me` CLI on your PATH
juss-protect-me --help
juss-protect-me check        # install self-check: synthetic threat
                             # evaluation + signed receipt round-trip
npm run install:smoke        # clean-room proof: pack, install into a
                             # scratch consumer dir, run the installed CLI
npm test                     # full unit suite
```

The library modules under `src/` are also importable via the package
exports map (`./model-one`, `./hallway`, `./authority`,
`./counter-pressure`, `./device-evidence`).

## Why Model One exists

Traditional security suites are strong at malware, web protection, VPN, identity monitoring, and scam detection. Model One is designed to compete there while adding a stricter evidence contract:

- every meaningful alert can be individually addressed;
- evidence is tamper-evident when a server-held signing secret is configured;
- source/model/policy/sensor identity changes make old proof stale;
- raw passwords, tokens, cookies, email addresses, and raw IP fields are rejected from evidence receipts;
- a threat recommendation and permission to take action are separate decisions;
- destructive actions cannot be auto-authorized by the evidence kernel.

## Current implemented slice

`src/model-one.mjs` provides:

- privacy-safe threat-event validation;
- threat evaluation for malware, ransomware, phishing, scams, deepfakes, account takeover, credential exposure, privacy exposure, unsafe networks, and device tampering;
- reversible containment recommendations;
- separate policy authorization for automation;
- HMAC-SHA256 signed receipts when a secret is available;
- SHA-256 integrity-only receipts that remain `inferred`, never `verified`;
- exact identity-bound staleness evaluation.

`src/device-evidence.mjs` adds the provider-neutral device evidence boundary:

- server-HMAC pseudonymous device references so raw provider visitor/device identifiers do not enter receipts;
- strict allow-listed observation fields instead of storing raw provider payloads;
- normalized evidence from Fingerprint, Cloudflare, Supabase, app/device sensors, or future providers;
- deterministic multi-sensor risk assessment for automation, network, tampering, privacy-mode, reputation, and velocity signals;
- step-up rather than automatic blocking for VPN/incognito evidence alone;
- recommendation-only output with `canAuthorize=false`, preserving the separate authority kernel.

No third-party device-intelligence provider is required by the kernel. Provider SDKs and live adapters remain integration concerns and must prove their own runtime identity and evidence references before production claims.

Run:

```bash
npm test
```

## Model One supremacy target

This repository does **not** claim that Model One already outperforms Norton, McAfee, Fingerprint, or any independently tested security or device-intelligence suite. Superiority becomes a release claim only after real-path and independent evidence.

The product target is to win on two axes at once:

1. **Consumer protection parity or better** — independently validated malware/ransomware/web protection, low performance cost, low false positives, cross-device coverage, scam/deepfake defense, identity monitoring, recovery, privacy, and family protection.
2. **Evidence-native differentiation** — explainable decisions, identity-bound proof, privacy-preserving telemetry, explicit staleness, rollback/recovery receipts, and no self-authorizing security engine.

### Required proof ladder

A release cannot call itself superior unless the relevant claim has its own current receipt:

- endpoint protection effectiveness;
- ransomware containment + recovery;
- phishing/scam/deepfake protection;
- performance overhead;
- false-positive/usability rate;
- privacy/data-minimization review;
- account and identity takeover protection;
- browser/network protection;
- recovery/rollback success;
- third-party lab or independently reproducible real-world evaluation.

## Relationship to Juss Protect Me 2

Model One protects **people and their devices**.

Protect Me 2 protects **software systems, repositories, AI agents, CI/CD, cloud runtimes, and edge traffic**.

They may exchange evidence through a documented contract, but they do not share authority, deployment identity, or automatic action permissions. Model One should outshine Model Two at human/identity/device protection; Model Two should outshine Model One at infrastructure/agent/software-supply-chain protection.

## Status

`KERNEL_IMPLEMENTED / DEVICE_EVIDENCE_CONTRACT_IMPLEMENTED / LIVE_SENSOR_INTEGRATION_NOT_YET_PROVEN / PRODUCT_NOT_YET_LAB_VALIDATED`

## Medusa decision integrity integration

Model One exports `src/medusa-guard.mjs` as an evidence-only veto layer for automated recommendations. It requires an independently pinned SHA-256 digest of the offline Medusa assessment export, exact target scope, an eligible checker verdict, and evidence-only authority semantics. The composed `authorizeWithMedusaReview` path also requires the existing fresh HMAC-signed threat receipt, current model/sensor identity, bound recommendation, and separate member policy. It never executes an action.

The offline A–D assessment checker currently lives in Protect Me Model Two. Model One consumes only a manually supplied, independently pinned export; there is no automatic cross-service transport or production containment integration. The adapter is library-level, not a deployed sensor or actuator. Source quotes, reviewer identity, privacy review, consent, and operation idempotency remain separate requirements.

Run `npm test` to cover report tampering, signature, freshness, scope, veto, and authority separation.
