# ADR-0003: Advisory Local AI With Deterministic Template Fallback

- **Status**: Accepted
- **Context**: Sending raw security logs to cloud LLM APIs introduces privacy/cost concerns, while requiring local GPUs breaks portability on 4–8 GB laptops.
- **Decision**: Keep all detections deterministic in YAML rules, integrate Ollama behind an abstract `LLMClient` interface for post-detection summarization, validate cited event IDs, and fall back to a deterministic template whenever Ollama is unavailable or validation fails.
- **Consequences**: Full platform functionality with AI off or offline, verifiable citations, and strict human-in-the-loop control over alert status.
