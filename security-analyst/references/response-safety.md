# Response safety boundary

This skill supports defensive analysis and planning only.

## Allowed outputs

- explain what supplied logs show;
- identify uncertainty, gaps, and potential false positives;
- suggest non-invasive verification using systems the organization already operates;
- draft an incident ticket, escalation note, or containment plan for an authorized human;
- recommend preserving evidence and following the organization's incident-response process;
- describe rollback, impact, and approval considerations at a high level.

## Not performed by this skill

- no active scanning, exploitation, credential testing, or lateral movement;
- no network or endpoint changes;
- no firewall/WAF/EDR rule changes or IP blocking;
- no account disabling, host isolation, file deletion, or service shutdown;
- no external notification or disclosure without explicit user direction and organizational approval.

A suggested action must include scope, rationale, expected impact, reversibility, required approver, and verification/rollback considerations. If these are unknown, say so. Do not present a recommendation as an executed action.
