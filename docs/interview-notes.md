# Interview Notes & Engineering Tradeoffs

## 1. Why separate collection, parsing, and detection?
Collectors only gather raw text; parsers normalize to a single UTC schema; rules evaluate normalized events. This lets us replay historical `auth.log` fixtures deterministically in tests without touching OS files.

## 2. How do you handle log rotation, duplicates, and syslog timestamps?
- **Log rotation**: `AuthLogTailer` tracks `(inode, byte_offset)` in a JSON checkpoint and resets offset to `0` when the inode changes or file size shrinks.
- **Duplicates**: Every `NormalizedEvent` computes a deterministic SHA-256 fingerprint stored with a `UNIQUE` constraint in SQLite so replaying the same file twice is idempotent.
- **Timestamps**: Standard Linux `auth.log` omits the year and uses local time; `normalize_syslog_timestamp` converts to UTC and handles Dec/Jan year rollover.

## 3. How does the threshold/sequence engine work and scale?
In-memory sliding `deque` windows grouped by `entity_field` (`source_ip`) enforce exact time bounds (`<= window_seconds`). At single-host scale this processes thousands of events/sec; for 1,000+ hosts, we would partition by `host` and move window state into Redis/Flink or PostgreSQL time-bucketed queries.

## 4. How is the AI feature engineered rather than a wrapper?
The detection engine is 100% deterministic. The AI layer builds a bounded, sanitized evidence packet, wraps untrusted log strings in explicit delimiters, validates cited `event_id`s against the packet to catch hallucinations, and degrades gracefully to a template fallback when Ollama is offline.
