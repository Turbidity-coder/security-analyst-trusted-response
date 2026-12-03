# V2 changelog and evidence

## Inherited V2 behavior

1. Workbench intake gate: the server checks the fixed synthetic sample before setting verified intake.
2. Human review is required before a high-risk action can be requested.
3. WebAuthn/FIDO2 user verification is required before the sandbox action can execute.
4. Operation digest binds the action to its operator, target, case revision, evidence, and intake.
5. Challenge is time-limited, single-use, and bound to the browser session.
6. The sandbox reset clears demo actions but retains the audit history.
7. The server refuses to start when the existing audit hash chain is invalid.
8. Missing WebAuthn dependency fails closed with `WEBAUTHN_LIBRARY_NOT_INSTALLED`.

## Repository strengthening

- Expanded the operation digest to include source, target, risk, and review-record hash.
- Re-checks sandbox source, severity, and allowlisted target immediately before authorization.
- Requires JSON request bodies for mutating API routes.
- Tightened static-page CSP by removing `unsafe-inline` and restricting connections to same-origin.
- Added standard response security headers and request timeouts.
- Redacts the full credential identifier from the state response.
- Adds local credential inventory and revocation; revoked credentials are excluded from WebAuthn authorization challenges.
- Adds a Chromium browser E2E that exercises registration, workbench intake, human review, virtual FIDO2 UV, sandbox execution, and audit verification.
- Clears session-bound pending challenges on logout.
- Added tests for review-note tampering, target tampering, JSON content type, CSP, and external script usage.

## Local test evidence

The source delivery originally recorded 25 passing automated tests. The repository's expanded suite contains 32 tests. Run `npm test` in this directory to reproduce. The browser E2E uses a virtual authenticator; it is not proof of physical USB/NFC key compatibility or production security.
