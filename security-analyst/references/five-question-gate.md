# Five-question evidence gate

Use this gate before assigning a high-confidence malicious conclusion or recommending a consequential response. It is an analytical control, not a substitute for organizational authorization.

1. **Behavior:** What behavior is directly observed? Is the claim based on raw events or only a label/rule/model output?
2. **Success / corroboration:** Is there evidence the activity succeeded, or only evidence of an attempt? What independent source corroborates the outcome?
3. **Benign alternatives:** Could authorized testing, a health check, scanner, proxy/NAT, retry, misconfiguration, or normal workload explain the event? What evidence distinguishes these possibilities?
4. **Impact and scope:** Which asset, account, tenant, service, and time window are actually evidenced? What is unknown about blast radius?
5. **Response authority:** Who is authorized to approve the proposed action? Is the action proportionate, reversible, scoped, logged, and covered by an approved process?

For each question record **supported**, **partially supported**, or **unknown**, plus evidence IDs. If any required control is unknown, state that the gate is incomplete. Do not turn unknown into pass.
