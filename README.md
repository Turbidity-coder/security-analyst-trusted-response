# Security Analyst — Evidence First & Trusted Response

**Evidence-led defensive triage, human-reviewed response, and FIDO2-gated sandbox actions.**

This repository now contains two connected deliverables:

1. **Portable Agent Skill** — evidence ledger, normalization, false-positive review, five-question gate, cautious ATT&CK mapping, report schema, and qualitative evals.
2. **Runnable local V2 prototype** — alert workbench, trusted-response center, Node.js API, WebAuthn/FIDO2 registration and authorization adapter, one-time operation challenges, sandbox-only state transitions, and audit chain.

## End-to-end workflow

`supplied synthetic alert → local rule review → server-verified intake → human decision → action request → FIDO2 user verification → server authorization → sandbox-only result → audit trail`

The demo is intentionally loopback-only. It never calls a real firewall, EDR, WAF, endpoint, or production network control.

## Quick start

Requirements: Node.js 22+, a modern browser, and a FIDO2 authenticator that supports user verification (PIN or biometric) for the full hardware-key path.

```bash
cd demo
cp .env.example .env
# Set TRUST_DEMO_PASSWORD to a new local password of at least 12 characters.
npm ci --ignore-scripts --no-audit --fund=false
npm run doctor
npm run check
npm test
npx playwright install chromium # optional browser E2E prerequisites
npm run test:e2e
npm start
```

Open `http://localhost:8765`. The server refuses non-loopback binding. The fixed sample uses TEST-NET-3 documentation address `203.0.113.77`; the only execution side effect is a local sandbox record.

## Preserved original workbench\n\nThe full original Security Analyst workbench UI is preserved in Brotli-packed chunks under `demo/public/` and served by the local server with a SHA-256-pinned inline script. Run `cd demo && npm run ui:restore` to reconstruct `public/index.html` for editing; after edits run `npm run ui:pack` to refresh the packed asset and CSP manifest.\n\n## Validation

- Agent Skill structure and local-reference validator: `python scripts/validate_skill.py`
- Local V2 automated tests: `cd demo && npm test`
- JavaScript syntax checks: `cd demo && npm run check`
- GitHub Actions runs both validation suites on pushes and pull requests.

The V2 suite currently contains 32 tests covering the domain state machine, role gates, review gates, challenge expiry/replay/session binding, credential revocation, operation binding, HTTP contract, UI handoff, and sandbox audit behavior. GitHub Actions also runs a Chromium browser E2E using a CDP virtual FIDO2 authenticator. This validates the browser/API ceremony, but it is not a physical USB/NFC key test or a production security certification.

## Security boundaries and honest status

- **Implemented in this repository:** local sandbox workflow, fixed synthetic event intake, human review gate, action binding, FIDO2/WebAuthn server verification adapter, CSRF/Origin checks, loopback-only demo login/reset, and audit hash-chain verification.
- **Fail-closed when the WebAuthn package is unavailable:** registration and authorization do not silently bypass key verification.
- **Not completed:** physical USB/NFC security-key browser E2E, deployment to the original hosted website, integration with its real identity/session service, production database/transaction handling, tenant isolation, and production audit retention.
- **Not included:** original model weights, production telemetry, customer logs, credentials, real response integrations, or private 23-category taxonomy.

The local JSON audit hash chain is tamper-evident for accidental/local edits, not WORM storage or an enterprise-grade immutable audit service. Severity and confidence remain separate. An alert label or HTTP 403 is not proof of successful compromise.

## Repository map

| Path | Purpose |
|---|---|
| `security-analyst/` | Agent Skill entrypoint and references |
| `evals/` | Synthetic qualitative prompts |
| `scripts/validate_skill.py` | Dependency-free Skill validator |
| `tests/` | Skill validator tests |
| `demo/backend/` | V2 domain, challenge ledger, HTTP server, WebAuthn adapter |
| `demo/public/` | Local workbench and trusted-response UI |
| `demo/test/` | V2 automated tests |
| `demo/docs/` | Integration contract, evidence notes, threat model, production gap register |
| `docs/SOURCE_DISCOVERY.md` | Original ChatGPT Sites source location, archived snapshot, and safe-import gates |
| `SECURITY.md` | Security reporting and safe-use policy |
| `.github/workflows/ci.yml` | Python + Node CI |

## Provenance

The V2 prototype is based on the project owner's earlier local delivery package. Historical local validation recorded 25 passing tests; this repository strengthens operation binding and adds three additional tests. The original project's award and prototype history are described in `docs/PROVENANCE.md`. Historical test results must not be presented as production readiness.

## License

No license has been selected. Public visibility does not grant downstream reuse rights. See `LICENSE_DECISION.md`.
