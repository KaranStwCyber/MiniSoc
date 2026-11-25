# MiniSOC Threat Model

## Assets & Trust Boundaries

- **Assets**: Normalized telemetry (`events`), alert/audit trail (`alerts`, `alert_history`), API keys (`api_keys`), and host filesystem/processes.
- **Untrusted Inputs**: Raw log lines (`auth.log`, attacker-controlled usernames/messages), `.pcap` packets, external threat intel feeds, and API HTTP requests.

## Threats & Mitigations

| Threat | Mitigation in MiniSOC |
|---|---|
| **SQL Injection via log fields** | Parameterized SQLAlchemy ORM queries everywhere; zero raw SQL string interpolation. |
| **Stored XSS in dashboard** | Streamlit escapes rendered table/text values; no unescaped HTML rendering of log fields. |
| **ReDoS / Memory exhaustion** | Bounded line length (`MAX_LINE_LENGTH = 4096`) and anchored, non-nested regex patterns. |
| **Prompt Injection via log fields** | Logs are sanitized, length-capped (`300` chars), placed inside `<UNTRUSTED_LOG_EVIDENCE>` delimiters, and the AI has zero authority to change alert state. |
| **AI Hallucination** | Output validator verifies all 4 required headings and checks every cited `event_id` exists in the packet; falls back to deterministic template on failure. |
| **Credential / Key Leakage** | `.env` is git-ignored; API keys are stored as SHA-256 hashes and verified with constant-time comparison; API binds `127.0.0.1` by default. |
| **Privilege Escalation of Collector** | `scripts/minisoc-collector.service` runs as non-root user `minisoc` in group `adm` with `NoNewPrivileges=true` and `ProtectSystem=strict`. |

## Honest Blind Spots

- An attacker who gains `root` on the monitored host can tamper with local `/var/log/auth.log` or the local SQLite database. Production deployments should ship logs off-host over TLS.
