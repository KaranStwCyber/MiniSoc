# ADR-0001: Use SQLite First Before PostgreSQL

- **Status**: Accepted
- **Context**: MiniSOC targets single-host homelabs, VMs, and laptop demos without external infrastructure setup.
- **Decision**: Use SQLite via SQLAlchemy 2.x as the default event and alert store, with explicit indexes on `timestamp_utc`, `(source_ip, timestamp_utc)`, and `(status, severity)`.
- **Consequences**: Zero-setup local execution and fast unit/integration tests. Multi-host concurrent writers would require switching `MINISOC_DB_URL` to PostgreSQL (supported by SQLAlchemy ORM with minimal changes).
