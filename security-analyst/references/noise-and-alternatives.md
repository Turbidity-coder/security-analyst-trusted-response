# Noise and benign alternatives

Consider alternatives where relevant; do not use this list as an automatic allowlist.

- health checks, readiness/liveness probes, synthetic monitoring;
- authorized vulnerability scans, red-team exercises, penetration tests;
- reverse proxies, NAT gateways, shared egress IPs, VPN concentrators;
- retries, duplicated ingestion, clock skew, out-of-order delivery;
- malformed clients, bots, crawlers, rate-limited integrations;
- scheduled jobs, backup/replication, deployment and configuration changes;
- authentication failures caused by expired credentials, clock drift, or identity-provider outages;
- parser errors, field truncation, sampling, incomplete retention, and alert-rule regressions.

For each plausible alternative, state:
1. why it could explain the observation;
2. what evidence would support it;
3. what evidence would weaken it;
4. whether the supplied data can decide.

Never suppress an alert solely because it resembles a known benign pattern. Preserve uncertainty and recommend verification.
