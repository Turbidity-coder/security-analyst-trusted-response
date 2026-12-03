# Security Analyst — Evidence First

**Traceable, uncertainty-aware defensive security triage with human-reviewed response guidance.**

Security Analyst is a portable, model-agnostic Agent Skill for reviewing supplied WAF, IDS/IPS, EDR, host, authentication, vulnerability-scanner, and network events. It helps an analyst distinguish what the evidence shows from what it merely suggests, document uncertainty, and prepare safe next steps.

> **Project status:** public workflow prototype. This repository does not contain the original application's private backend, model weights, production telemetry, credentials, or live response integrations. It does not execute containment actions.

## The workflow

```text
Supplied alert / logs
        │
        ▼
Scope & normalize ── preserve raw source and parsing limits
        │
        ▼
Evidence ledger ──── observation / inference / hypothesis
        │
        ▼
Alternative checks ─ benign noise and authorized testing
        │
        ▼
Five-question gate ─ corroboration / sufficiency / false positives
        │                / impact scope / authorization
        ▼
Classification ───── severity and confidence kept separate
        │
        ▼
Traceable report ── recommendations for an authorized human
```

## What it provides

- A structured workflow for normalizing supplied security events without inventing missing fields.
- An evidence ledger that records provenance, observations, interpretations, reliability, counter-evidence, and gaps.
- A five-question evidence gate before high-risk conclusions.
- Separate event classification, severity, and confidence.
- Guidance for checking benign operational noise and authorized security testing.
- Cautious MITRE ATT&CK mapping based on observed behavior, not alert labels.
- A machine-readable incident-report schema and synthetic evaluation prompts.
- A lightweight, dependency-free validator and GitHub Actions checks.

## What it does not do

- It does not scan, exploit, access, or modify systems.
- It does not connect to a SIEM, EDR, WAF, firewall, or endpoint by itself.
- It does not block IPs, isolate hosts, disable accounts, delete files, or change production controls.
- It does not treat a rule match, model explanation, IP address, or alert title as proof of compromise.
- It does not include the original application's private model, runtime, production integrations, customer data, or internal taxonomies.

Recommendations are not authorization. Any disruptive response remains subject to an authorized operator, the organization's change process, and explicit scope/rollback review.

## Install the skill

Copy the `security-analyst/` directory into the skills directory supported by your Agent Skills client. The skill is prompt-and-reference based and has no runtime dependencies.

## Validate locally

Requires Python 3.9+; the validator and tests use only the Python standard library.

```bash
python scripts/validate_skill.py
python -m unittest discover -s tests -v
```

## Evaluate

The synthetic prompt set is in [`evals/evals.json`](evals/evals.json). These prompts are qualitative probes, not a measured accuracy benchmark and not the original project's private regression suite. Follow [`docs/EVALUATION_PROTOCOL.md`](docs/EVALUATION_PROTOCOL.md) and score outputs using [`docs/EVALUATION_RUBRIC.md`](docs/EVALUATION_RUBRIC.md). Do not publish an accuracy percentage without a defined, repeatable evaluation protocol and recorded results.

## Repository map

| Path | Purpose |
|---|---|
| `security-analyst/SKILL.md` | Main skill instructions and workflow |
| `security-analyst/references/` | Normalization, evidence, noise, ATT&CK, report, and response-safety guidance |
| `evals/` | Synthetic evaluation prompts and evaluation notes |
| `scripts/validate_skill.py` | Dependency-free structure and reference validator |
| `tests/` | Validator regression tests |
| `docs/` | Architecture, provenance, evaluation, portfolio, and release guidance |

## Project background and provenance

This public workflow is an extraction from the broader **Security Analyst Skill / Intelligent Security Analysis and Trusted Response** student project. The original prototype explored log parsing, rule-based filtering, threat-category mapping, five-question evidence review, human review, authorization, sandbox simulation, and audit-oriented reporting. The project received an Excellence Award at the national final of the 9th China Collegiate Computing Contest — Artificial Intelligence Creative Competition (Ascend Track, 2026).

The public skill intentionally does **not** reproduce the original private 23-category threat taxonomy or internal noise taxonomy, nor does it claim that the original application's integrations are included here. Historical prototype test results are described with their limits in [`docs/PROVENANCE.md`](docs/PROVENANCE.md); they are not results for this repository's synthetic eval set.

## License status

**No license has been selected or applied.** Public visibility on GitHub is not an open-source license. See [`LICENSE_DECISION.md`](LICENSE_DECISION.md). Do not redistribute, sublicense, or incorporate this package into another product as if it were Apache-2.0, MIT, or otherwise licensed until the project owner confirms the license.

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Contributions should use synthetic data, preserve evidence provenance, and avoid adding credentials, production logs, private taxonomies, or unsupported performance/security claims.
