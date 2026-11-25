# ADR-0002: Micro-Batch Polling Over Streaming Brokers

- **Status**: Accepted
- **Context**: Real-time SIEM pipelines often introduce Kafka or Redis Streams, adding significant operational complexity for a single-host MVP.
- **Decision**: Poll telemetry sources every 10–30 seconds and evaluate rules over a lookback window.
- **Consequences**: Easy to debug, replay, and run inside a single Python process or Docker Compose stack. Sub-second alerting at fleet scale would justify introducing a message broker later.
