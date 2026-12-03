#!/usr/bin/env python3
"""Dependency-free structural validator for the Security Analyst skill."""
from pathlib import Path
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "security-analyst" / "SKILL.md"
REQUIRED_SECTIONS = [
    "## Non-negotiable rules", "## Workflow", "## Output discipline"
]
LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")


def validate():
    errors = []
    if not SKILL.is_file():
        return ["Missing security-analyst/SKILL.md"]
    content = SKILL.read_text(encoding="utf-8")
    for section in REQUIRED_SECTIONS:
        if section not in content:
            errors.append(f"Missing required section: {section}")
    for target in LINK_RE.findall(content):
        if "://" not in target and not target.startswith("#"):
            resolved = (SKILL.parent / target).resolve()
            if not resolved.is_file():
                errors.append(f"Broken skill reference: {target}")
    for path in (ROOT / "security-analyst" / "references").glob("*.json"):
        try:
            json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:
            errors.append(f"Invalid JSON {path.relative_to(ROOT)}: {exc}")
    eval_path = ROOT / "evals" / "evals.json"
    try:
        items = json.loads(eval_path.read_text(encoding="utf-8"))
        if not isinstance(items, list) or not items:
            errors.append("evals/evals.json must be a non-empty array")
        else:
            ids = [x.get("id") for x in items]
            if len(ids) != len(set(ids)):
                errors.append("Evaluation IDs must be unique")
            for item in items:
                if not all(k in item for k in ("id", "category", "prompt", "expected")):
                    errors.append(f"Incomplete evaluation item: {item.get('id')}")
    except Exception as exc:
        errors.append(f"Invalid evals/evals.json: {exc}")
    return errors


if __name__ == "__main__":
    problems = validate()
    if problems:
        print("\n".join(f"ERROR: {p}" for p in problems))
        sys.exit(1)
    print("OK: skill structure, local references, JSON and evaluation cases are valid")
