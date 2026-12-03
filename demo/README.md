# Trusted Response V2 — local sandbox

This app is the runnable application prototype accompanying the repository's Evidence First Agent Skill.

## Run

Use Node.js 22+. Copy `.env.example` to `.env`, replace the local demo password with a unique 12+ character value, then:

```bash
npm ci --ignore-scripts --no-audit --fund=false
npm run doctor
npm run check
npm test
npm start
```

Open `http://localhost:8765`. The server only binds to loopback. The WebAuthn RP ID must match the origin hostname.

## Demo sequence

1. Run the fixed SQL-injection-attempt sample through the local rule demonstration.
2. Mark the result as an alert after reviewing the caveat: WAF 403 is not proof of successful exploitation.
3. Log in to the local Trust Center using the password you set in `.env`.
4. Return to the workbench and submit the fixed synthetic sample. The server validates the exact sample; arbitrary logs are rejected.
5. In Trust Center, record a human review of at least 12 characters.
6. Create a sandbox-only action request.
7. Register a FIDO2 authenticator with user verification, then authorize the pending action.
8. Review the sandbox result and audit trail.

The server never changes a real firewall or network policy. The only allowed target is the documentation-only address `203.0.113.77`.

## Important limitations

The package uses `@simplewebauthn/server` for cryptographic verification. The original full Security Analyst workbench is preserved as a Brotli-packed asset and served with a SHA-256-pinned inline script; the new Trust Center adds the trusted-response flow and local credential inventory/revocation. Use `npm run ui:restore` to reconstruct the original editable `public/index.html`, then `npm run ui:pack` after changes. The hosted production dashboard and its deployment environment are not included. If it is missing, WebAuthn routes fail closed. The repository runs domain/HTTP/UI tests plus a Chromium browser E2E using a virtual FIDO2 authenticator (`npm run test:e2e`). A physical USB/NFC security-key E2E is still required before making hardware-compatibility claims. The local JSON store and in-memory sessions/challenges are not production persistence. Do not expose this server to a network or deploy the demo login/reset routes.
