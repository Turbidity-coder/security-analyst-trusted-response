# Provenance and claim boundaries

This repository is a new public, model-agnostic skill extracted from a broader student project titled **Security Analyst Skill — Intelligent Security Analysis and Trusted Response**.

## Background facts supplied by the project owner

- The original prototype explored log parsing, rule-based alert filtering, 23 threat categories, a five-question review process, human review, authorization, sandbox simulation, and audit-oriented records.
- The project received an Excellence Award at the national final of the 9th China Collegiate Computing Contest — Artificial Intelligence Creative Competition, Ascend Track (2026).
- Project handoff records described 15 noise-filtering rules and 30/30 passes on a fixed local regression set. That result was limited to the specified cases and is not a general detection-accuracy claim.
- Separate handoff notes described a V2 local prototype with 25 automated tests passing. Those tests did not establish real hardware WebAuthn E2E, production deployment, enterprise log ingestion, or production firewall enforcement.
- A Qwen3.5-0.8B Ascend adaptation and specified NPU/FSDP2 experiments were part of the broader project, not a runtime dependency of this public skill.

## What is included here

Only the public workflow, reference documents, schema, synthetic prompts, and lightweight validator/tests in this repository. The original private taxonomy, application source, model weights, raw logs, customer data, credentials, and hardware environment are not included.

## Claim policy

Do not imply that historical measurements or prototype tests validate this repository. Do not claim production readiness, enterprise deployment, live SIEM/WAF/EDR integration, hardware-key verification, or real containment. Update this file when provenance evidence changes.
