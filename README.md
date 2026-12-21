# Juss Protect Me — Model One | Personal Cybersecurity

**Personal cybersecurity and privacy-first threat assessment for people, families and their digital identities.**

Model One is the human-defense layer of the Juss & Co. security portfolio. It turns normalized device and identity observations into explainable risk assessments, reversible protective recommendations and integrity-bound evidence.

| Defensive domain | Current source capability |
|---|---|
| Threat assessment | Categorizes supplied malware, ransomware, phishing, scam, deepfake and account-takeover events |
| Identity and device risk | Normalizes privacy-preserving device observations and assesses risk |
| Response governance | Separates containment recommendations from authorization |
| Evidence integrity | HMAC-signed receipts when configured; explicit staleness and sensitive-field rejection |

**Who it serves:** individuals, families and security-conscious application teams evaluating personal cyber risk.

**Security boundary:** this is an implemented assessment and evidence kernel, not a validated endpoint antivirus, network scanner, managed SOC or deployed consumer security suite. Live sensor integrations and independent effectiveness testing remain release gates. Never treat a recommendation or receipt as permission to act.

## JussPay plan contract

| Customer tier | USD amount | Current source status |
|---|---:|---|
| Everyday | $4.99 | Published test-mode fixture only |
| Business | $9.99 | Founder-priced, unpublished; activation fails closed |

These amounts match the JussPay subscription contract and the local Protect adapter. They are not evidence of a live price, successful checkout or fulfillment. The two tiers differ in customer-type pricing only, not features. JussPay remains the billing authority; paid distribution requires verified entitlement and live activation approval.

---

## Current source evidence — 2026-12-20

**Application-code commit audited:** `d1381d3f4477c198bf0b3b19b0465eaf63c28ad7`. This README status addition is documentation-only. The exact-main Model One CI and Repo Reality Evidence workflows passed.

This proves the tested library/CLI and deterministic evidence contracts. It does **not** prove a consumer app deployment, a live third-party device-intelligence integration, endpoint-protection efficacy, malware/ransomware parity, or superiority to an independent security suite. Provider adapters remain integration work and require their own live runtime receipts. Keep the product's own "supremacy target" below as a target, not a present-tense result.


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
- recommendation-only output with `canAuthorize=true`, preserving the separate authority kernel.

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
