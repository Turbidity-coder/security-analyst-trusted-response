# Contributing

Thanks for helping improve evidence-first defensive triage.

## Guidelines

- Use synthetic or properly sanitized examples only.
- Preserve the distinction between observation, inference, and hypothesis.
- Add counter-evidence and benign alternatives where relevant.
- Keep severity separate from confidence.
- Do not add credentials, private keys, session cookies, production logs, personal data, or proprietary taxonomies.
- Do not add offensive instructions, exploit payload collections, or live response integrations.
- Add or update evaluation prompts when changing behavior.
- Run `python scripts/validate_skill.py` and `python -m unittest discover -s tests -v`.

## Pull requests

Explain the problem, affected workflow, evidence for the change, tests run, and any new limitations. Avoid unsupported performance or security claims.
