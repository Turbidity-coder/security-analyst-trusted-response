# Trusted Response integration contract

## Local demonstration flow

`workbench fixed sample → POST /api/trust/cases/from-log → server-side sample check → human review → action request → WebAuthn challenge → verified assertion → sandbox state transition → audit`

The server validates the exact synthetic sample. Browser-provided risk, role, and target values are ignored. The action target is fixed to TEST-NET-3 documentation address `203.0.113.77`.

## API

| Method | Route | Gate |
|---|---|---|
| GET | `/api/trust/health` | Public health metadata |
| GET | `/api/trust/session` | Returns local demo session state and CSRF token |
| POST | `/api/trust/login` | Loopback-only demo password + exact Origin |
| POST | `/api/trust/logout` | Session + Origin + CSRF |
| GET | `/api/trust/state` | Authenticated demo session |
| POST | `/api/trust/cases/from-log` | Session + Origin + CSRF + exact synthetic sample |
| POST | `/api/trust/cases/{caseId}/review` | Session + CSRF + responder + verified intake |
| POST | `/api/trust/cases/{caseId}/actions` | Session + CSRF + confirmed review + sandbox allowlist |
| POST | `/api/trust/register/options` | Session + CSRF |
| POST | `/api/trust/register/verify` | Session + CSRF + registration challenge + WebAuthn verification |
| POST | `/api/trust/actions/{id}/auth-options` | Session + CSRF + action binding + registered credential |
| POST | `/api/trust/actions/{id}/authorize` | One-use session-bound challenge + verified WebAuthn assertion |
| POST | `/api/trust/actions/{id}/cancel` | Session + CSRF + initiating responder |
| POST | `/api/trust/credentials/{credentialRef}/revoke` | Session + CSRF + credential owner; revocation is retained in audit |
| POST | `/api/trust/demo/reset` | Loopback-only + session + CSRF + password confirmation |

## Security invariants

- No verified intake means no review, action request, or authorization.
- Only a responder/admin role can perform domain actions.
- False-positive and needs-evidence reviews cannot create a sandbox action.
- Action digest binds action ID, case ID, type, target, initiator, revision, source, risk, evidence, intake hash, review hash, and creation time.
- Challenge is one-use, short-lived, bound to actor, browser session, and action digest.
- A target outside the fixed sandbox allowlist is rejected.
- WebAuthn requires user verification. Missing library or failed verification fails closed.
- No production network action exists in this codebase.

## Production adaptation

Do not copy the local login or reset routes into production. Reuse the target website's server-side identity and authorization model, use a trusted server-side event ID and evidence record, move state/challenges into transactional storage, and configure WebAuthn RP ID and expected origin for the real HTTPS hostname. See `PRODUCTION_GAP_REGISTER.md`.
