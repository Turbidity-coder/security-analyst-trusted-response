# Security policy

## Scope

This repository contains a defensive analysis skill and a loopback-only trusted-response prototype. The prototype is not a production SOC, and it has no production firewall or endpoint integration.

## Reporting

Please do not publish credentials, private keys, session cookies, customer logs, personal data, or exploitable deployment details in public issues. If GitHub private vulnerability reporting is enabled for this repository, use it. Otherwise contact the repository owner privately before public disclosure.

## Safe-use requirements

- Run the demo only on a trusted local machine.
- Bind only to loopback; the server rejects non-loopback binding.
- Use a unique local demo password and never commit `.env`.
- Use only the fixed synthetic test event and TEST-NET-3 address.
- Do not expose the demo login/reset routes to the internet.
- Do not connect the sandbox to production WAF, EDR, firewall, or endpoint controls.
- Treat the local JSON audit hash chain as a tamper indicator, not immutable enterprise audit storage.

## Supported security claims

The automated tests cover defined application invariants. They are not a penetration test, formal verification, production security certification, or physical FIDO2 hardware E2E test.
