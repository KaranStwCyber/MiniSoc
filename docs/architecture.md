# MiniSOC Architecture

## Pipeline Separation

MiniSOC enforces strict separation between four stages:

1. **Collectors (`src/minisoc/collectors/`)**: Gather raw records (`RawRecord`) without interpreting fields. Includes `read_auth_log_file` for deterministic replay, `AuthLogTailer` with inode/offset checkpointing for log rotation safety, `ConnectionsCollector` (`psutil`), and `PersistenceFileWatcher` (SHA-256 baseline hashing).
2. **Parsers & Normalizer (`src/minisoc/parsers/`)**: Convert raw lines into `NormalizedEvent` records with UTC timestamps and SHA-256 fingerprints (`host|source_type|timestamp_utc|raw`). Unparseable or oversized lines raise `ParseError` and land in the `parse_failures` dead-letter table.
3. **Detection Engine (`src/minisoc/detection/`)**: Evaluates declarative YAML rules (`match`, `threshold`, `sequence`, `enrichment`) strictly over `NormalizedEvent` objects and IOC lookups.
4. **Alerting, API, Dashboard & AI (`src/minisoc/alerts/`, `api/`, `dashboard/`, `ai/`)**: Deduplicates burst detections into alerts, tracks analyst triage status and append-only audit history, enriches with threat intelligence, and provides advisory AI summaries.

## Data Flow

```mermaid
sequenceDiagram
    participant Collector
    participant Parser
    participant SQLite
    participant Engine
    participant Alerts
    participant AI

    Collector->>Parser: RawRecord
    Parser-->>SQLite: parse_failures (on ParseError)
    Parser->>SQLite: NormalizedEvent (idempotent fingerprint)
    SQLite->>Engine: Events in lookback window
    Engine->>Alerts: DetectionMatch list
    Alerts->>SQLite: Alert + alert_events + alert_history
    AI->>SQLite: Read capped evidence packet -> Save ai_summaries
```
