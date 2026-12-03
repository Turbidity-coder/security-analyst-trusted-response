# Production gap register

The local prototype is deliberately not a production deployment. These are release blockers, not optional polish.

| Gate | Current state | Required closure evidence |
|---|---|---|
| Original hosted website source | **Located outside this repository.** The original app is a ChatGPT Sites project backed by a project-scoped Cloudflare Artifact Git repository. A newer owner-held source snapshot (2026-11-12) matches the site's project metadata and contains the full app/API/test tree; it has not been mirrored here. | Compare the owner-held snapshot with the last recorded hosted deployment; remove platform-private runtime metadata and raw validation artifacts; confirm project license and third-party notices; then port the supported application source into a reproducible public repository and test it before deployment |
| Real identity and roles | Local single-operator demo password | Reuse the site's server-validated SSO/session; derive user, role, and tenant server-side |
| Trusted event ingestion | Fixed synthetic sample only | Ingest a server-side event ID and immutable evidence record; never trust browser-supplied severity/IP |
| WebAuthn cryptographic adapter | Implemented with SimpleWebAuthn 13.3.3; GitHub CI runs a Chromium WebAuthn E2E with a virtual authenticator | Install dependency, run browser ceremony on the intended HTTPS origin, test an actual USB/NFC key with UV on the intended HTTPS origin |
| Challenge state | In-memory, one process | Shared transactional store; atomic single-use consume under concurrent requests |
| Persistence | Local JSON file | Transactional database, migrations, unique constraints, backup/recovery and multi-instance safety |
| Audit | Local SHA-256 chain | Central append-only/WORM or equivalent controlled retention, access control and independent verification |
| Tenant isolation | Not implemented in single-user demo | Tenant-scoped queries, credential ownership, authorization and cross-tenant denial tests |
| Credential lifecycle | Local registration, inventory, and revocation are implemented; key recovery, rotation, multi-user ownership, and enterprise lifecycle management remain incomplete | Recovery, rotation, multi-user ownership, replacement workflows, and key-recovery testing |
| Deployment hardening | Loopback-only server | Integrate behind existing application server; HTTPS, CSP, cookie/session policy, rate limits, monitoring and security review |
| Real response action | Not implemented by design | Separate authorized sandbox adapter first; production action requires a separate change/approval project |

## Release policy

Do not claim production readiness, real containment, hosted deployment, hardware-key E2E, tenant isolation, or immutable enterprise audit until the corresponding evidence above exists. The current app is a local demonstration prototype.
