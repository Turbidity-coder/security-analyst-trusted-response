# Evidence ledger

The ledger is the backbone of every assessment. A conclusion must point to one or more ledger entries; a ledger entry must point to a supplied source or be explicitly marked as analyst-provided context.

## Evidence record

| Field | Meaning |
|---|---|
| evidence_id | Stable local identifier, e.g. E-01 |
| source | File, sensor, system, or user-provided context |
| source_locator | Event ID, line number, record key, or page |
| observed_at | Original timestamp string |
| timezone | Explicit source timezone or `unknown` |
| observation | What the record literally contains |
| collection_context | How and when it was obtained, if known |
| reliability | high / medium / low / unknown, with reason |
| limitations | Missing fields, parsing ambiguity, clock skew, sampling, retention |
| supports | Claims this record supports |
| contradicts | Claims this record weakens or contradicts |

## Rules

- Quote or summarize faithfully; retain the original raw record separately.
- Do not upgrade reliability because a record is machine-generated.
- Correlated events are not necessarily independent evidence.
- An absent event is not evidence of absence unless collection coverage is established.
- Record clock skew, NAT, proxying, shared accounts, and asset attribution uncertainty.
- Link each material statement in the report to evidence IDs.
- Record analyst assumptions separately from observations.

## Minimal example

| ID | Source | Observation | Reliability | Limitation |
|---|---|---|---|---|
| E-01 | supplied WAF line 18 | Request to `/search` contains a UNION-like query string; response status 403 | medium | Does not establish backend execution or data access |

Interpretation: E-01 is consistent with an attempted SQL injection probe. It does not establish successful exploitation. Confirming success would require independent server/application evidence.
