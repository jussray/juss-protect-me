#!/usr/bin/env node
/**
 * Protect Me (Model One) CLI.
 *
 * Usage:
 *   juss-protect-me --help       Show this help.
 *   juss-protect-me --version    Print the package version.
 *   juss-protect-me check        Self-check: evaluate a synthetic threat
 *                                event and verify a signed evidence-receipt
 *                                round-trip against src/model-one.mjs.
 */
import { readFileSync } from "node:fs";

const pkg = JSON.parse(
  readFileSync(new URL("./package.json", import.meta.url), "utf8")
);
const args = process.argv.slice(2);

const HELP = `juss-protect-me ${pkg.version} — Protect Me Model One: privacy-first personal cyber defense.

Usage:
  juss-protect-me --help       Show this help.
  juss-protect-me --version    Print the package version.
  juss-protect-me check        Run the install self-check (synthetic threat
                               evaluation + signed receipt round-trip).

The library modules live under src/ (model-one, hallway, authority,
counter-pressure, device-evidence) and are importable via the package
exports map. Receipts are evidence, never authorization.`;

if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  console.log(HELP);
} else if (args.includes("--version") || args.includes("-v")) {
  console.log(pkg.version);
} else if (args[0] === "check") {
  const { evaluateThreat, createEvidenceReceipt, verifyEvidenceReceipt } =
    await import("./src/model-one.mjs");
  const identity = Object.freeze({
    modelVersion: "model-one@0.1.0",
    policyVersion: "personal-policy@1",
    deviceScope: "device:pseudonymous-demo",
    sourceSha: "a".repeat(40),
    sensorVersions: { browser: "1", endpoint: "1", identity: "1" },
  });
  const event = Object.freeze({
    kind: "phishing",
    severity: "high",
    confidence: 0.97,
    summary:
      "Navigation target matched independently reviewable phishing evidence.",
  });
  const secret = "install-check-only-secret-never-production";
  const verdict = evaluateThreat(event);
  const receipt = createEvidenceReceipt({
    id: "PM1-INSTALL-CHECK",
    event,
    identity,
    evidenceRefs: ["sensor://browser/verdict/install-check"],
    observedAt: "2026-01-01T00:00:00.000Z",
    secret,
  });
  const verified = verifyEvidenceReceipt(receipt, secret) === true;
  console.log(
    `model-one check: evaluation=${verdict ? "ok" : "missing"} receipt.state=${receipt.state} receipt.verify=${verified}`
  );
  if (!verdict || receipt.state !== "verified" || !verified) {
    console.error("CHECK FAIL");
    process.exit(1);
  }
  console.log("CHECK PASS");
} else {
  console.error(`unknown command: ${args[0]}\n\n${HELP}`);
  process.exit(2);
}
