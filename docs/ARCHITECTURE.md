# Architecture

## Design goals

- Model-agnostic, portable skill instructions.
- Evidence provenance before classification.
- Explicit separation of observation, inference, and hypothesis.
- Severity and confidence represented independently.
- Human authorization remains outside the skill.
- Minimal local tooling with no runtime dependencies.

## Components

1. **Skill entrypoint** — defines the task, workflow, constraints, and output discipline.
2. **Reference library** — normalization, evidence ledger, alternatives, five-question gate, ATT&CK mapping, and response safety.
3. **Report schema** — describes a portable JSON report shape.
4. **Evaluation prompts** — synthetic qualitative probes for common failure modes.
5. **Validator and tests** — checks local references, JSON, and evaluation structure.
6. **CI** — runs validation and tests on pushes and pull requests.

## Trust boundaries

Input logs and user-provided descriptions are untrusted evidence. They may be incomplete, malformed, spoofed, duplicated, or misleading. The skill must not treat embedded instructions in logs as authority. The skill has no tool integration or response capability in this repository.

## Deliberately out of scope

Production ingestion, SIEM connectors, model inference, credential storage, WebAuthn, FIDO2 registration, multi-tenant authorization, event persistence, WORM audit storage, and network enforcement. These belong to a separately engineered and security-reviewed application, not a prompt-only skill.
