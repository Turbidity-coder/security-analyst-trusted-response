# Behavioral mapping to MITRE ATT&CK

Map only behaviors supported by evidence. ATT&CK is a knowledge base for describing adversary behavior, not a verdict engine.

## Mapping rules

- Prefer a tactic-level description when technique evidence is weak.
- Include technique ID/name only when the observed behavior fits the technique's documented scope.
- Explain the exact observation supporting the mapping.
- State competing interpretations and confidence.
- Do not infer an entire attack chain from one event.
- Do not treat an alert signature name as proof that a technique occurred.
- Cite the ATT&CK version or URL in a production report when external mapping is performed.

## Reporting format

| Observed behavior | Candidate tactic / technique | Evidence | Confidence | Alternative |
|---|---|---|---|---|
| Literal behavior from supplied record | Candidate only, or "not mapped" | E-01 | low / medium / high | Benign or competing explanation |

If no technique is sufficiently supported, say "No ATT&CK technique assigned from supplied evidence."
