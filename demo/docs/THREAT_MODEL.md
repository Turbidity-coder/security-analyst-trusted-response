# Trusted Response V2 — threat model

## System boundary

The local demo contains a static workbench, a Trust Center UI, a loopback-only Node.js server, a local JSON state file, an in-memory session/challenge store, and a WebAuthn adapter using SimpleWebAuthn. It only writes a simulated sandbox result. No production system or network control is connected.

## Assets

- Integrity of the server-issued synthetic case and its evidence hash.
- Integrity of the human review and action binding.
- Confidentiality of the local session cookie and credential public-key records.
- One-time integrity of registration and action challenges.
- Integrity and provenance of the local audit chain.
- Safety boundary that prevents a real network action.

## Trust boundaries and assumptions

- Browser input is untrusted, including logs, event labels, risk scores, action types, targets, and UI state.
- The local operating system and local project files are trusted for this demonstration; a local administrator or process compromise is out of scope.
- The demo password is a local development credential, not an identity provider.
- The fixed event and IP are synthetic/documentation-only.
- Physical authenticator security depends on the browser, authenticator, operating system, and the WebAuthn implementation. CI exercises the protocol using a Chromium virtual authenticator; it does not certify physical hardware.

## Threats and controls

| Threat | Local control | Residual risk |
|---|---|---|
| Forged event / client-supplied severity or target | Exact server-side fixed-sample check; action target fixed in domain | Not a substitute for trusted event ingestion in production |
| Review bypass | Server requires verified intake and confirmed human review | Single demo responder only |
| Action tampering after approval | Digest binds action, case, source, target, risk, revision, evidence, intake, and review | Local JSON state is not transactionally protected |
| Challenge replay or cross-session use | One-use, expiring challenge bound to actor, session, and action digest | In-memory state is single-process and lost on restart |
| CSRF / cross-origin mutation | Exact Origin and CSRF token checks; SameSite Strict cookie | Production SSO integration needs its own review |
| Session theft | HttpOnly cookie, SameSite Strict, random session ID, 30-minute expiry | No distributed session store, rotation, or advanced device/session risk checks |
| Password guessing | Loopback-only login and per-source rate limit | Single local password; not production identity |
| Unauthorized credential reuse | Credential ownership check and revoked-key exclusion | No enterprise key recovery, device attestation policy, or multi-tenant model |
| WebAuthn downgrade | User verification required; missing library fails closed | Physical USB/NFC browser E2E not yet completed |
| Public exposure of backend source | Static server serves only the public directory; non-loopback bind rejected | Reverse-proxy deployment is intentionally unsupported |
| UI script injection | Original workbench inline script is SHA-256 pinned; no inline event handlers; Trust Center scripts are external; legacy inline styles are allowed only on the preserved workbench | No full third-party browser audit |
| Audit record modification | SHA-256 hash chain checked on startup and shown in state | Local file owner can rewrite the entire chain; not WORM storage |
| Real network side effect | No firewall/EDR adapter exists; only TEST-NET-3 sandbox record | Production response requires a separately authorized project |

## Explicit non-goals

- Production log ingestion, SIEM/EDR connectors, threat hunting, active scanning, exploitation, or containment.
- Multi-tenant authorization, SSO, production database transactions, distributed locking, or HA.
- WORM audit retention, legal hold, enterprise key lifecycle, or disaster recovery.
- Automatic blocking, endpoint isolation, account disablement, or any real-world response action.

## Release gates

See [PRODUCTION_GAP_REGISTER.md](PRODUCTION_GAP_REGISTER.md). A production release requires an authoritative host application repository, server-side identity and event ingestion, transactional storage, tenant isolation, real-origin WebAuthn hardware E2E, key revocation/recovery, security review, staging evidence, and rollback procedures.
