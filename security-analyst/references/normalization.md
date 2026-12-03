# Log normalization

## Preserve source fidelity

- Keep an immutable copy of the supplied record where permitted.
- Store parsed fields separately from the raw line.
- Preserve original field names and values when mapping into a normalized schema.
- Record parser name/version and parsing warnings when known.
- Do not infer missing fields or silently coerce ambiguous values.

## Suggested common fields

`event_id`, `source_type`, `source_system`, `observed_at_raw`, `timezone`, `ingested_at`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `principal`, `asset_id`, `action`, `outcome`, `http_method`, `http_path`, `status_code`, `rule_id`, `raw_record_ref`.

All fields are optional unless the source actually contains them. Keep a distinction between an absent value, a null value, and a value that failed parsing.

## Time and identity

- Retain original timestamp and timezone.
- Convert to UTC only when the timezone/offset is known; record the conversion.
- Do not treat an IP address as a person or a unique endpoint without corroboration.
- Account for NAT, reverse proxies, load balancers, VPNs, shared credentials, and service accounts.
