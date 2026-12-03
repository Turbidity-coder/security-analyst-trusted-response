# Production handoff — not yet authorized for deployment

The local V2 application is implemented as a loopback-only sandbox. The original hosted application source and its deployment controls are not present in this repository. The former target URL was `https://security-analyst-jjc-2026.w1062671256.chatgpt.site/app/`; its current source, ownership, and deploy pipeline have not been verified in this task.

Before any production integration:

1. Identify the authoritative hosted source repository and confirm the active branch.
2. Map the existing routes, UI framework, identity provider, user/role/tenant model, event store, and deploy pipeline.
3. Adapt the Trust Center into the existing application rather than replacing the whole app.
4. Replace local demo password authentication with the existing server-side session and authorization service.
5. Replace the fixed synthetic sample with a trusted server-side event record.
6. Move sessions, challenges, credentials, actions, and audit records into appropriate transactional storage.
7. Configure WebAuthn RP ID and expected origin for the exact HTTPS host; run browser E2E using a physical cross-platform FIDO2 authenticator with user verification.
8. Keep all response actions in an authorized sandbox. No production firewall or endpoint action is included here.
9. Run regression, concurrency, cross-user, cross-tenant, recovery, and key-revocation tests.
10. Provide commit SHA, staging URL, deployment evidence, test logs, and an explicit unresolved-gap list.

Do not claim the hosted site has been modified or deployed until these checks are completed and independently verified.
