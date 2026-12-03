# Changelog

## 0.4.1 — Reproducible V2 dependency refresh

- Pinned `@simplewebauthn/server` to 13.3.3 within the v13 compatibility line.
- Pinned Playwright to 1.65.2.
- Added `demo/package-lock.json` and switched CI/setup guidance to `npm ci`.
- Added a high-severity threshold dependency audit to CI.
- Revalidated the complete domain, HTTP, UI, and browser virtual-FIDO2 flow.

## 0.4.0 — Trusted Response V2 integration

- Added a local-only alert workbench and trusted-response center.
- Added server-verified synthetic event intake, human review, operation binding, FIDO2/WebAuthn authorization, sandbox-only execution, and audit trail.
- Added credential inventory and revocation.
- Added threat model, integration contract, production gap register, security policy, and Chromium virtual-authenticator E2E.
- Added Node regression tests and Python/Node GitHub Actions.

## 0.1.0 — Initial public Evidence First Skill

- Added portable evidence-first skill instructions.
- Added evidence ledger, normalization, alternative-analysis, five-question gate, ATT&CK mapping, and response-safety references.
- Added JSON report schema and synthetic qualitative evaluation prompts.
- Added dependency-free validator and unit tests.
- Documented provenance, architecture, evaluation limitations, and unresolved license decision.
