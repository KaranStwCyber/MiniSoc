"""AI investigation assistant package."""

from minisoc.ai.evidence import EvidencePacket, build_evidence_packet, sanitize_log_text
from minisoc.ai.llm_client import (
    FakeLLMClient,
    LLMClient,
    LLMClientError,
    OllamaClient,
    OpenAICompatibleClient,
    create_llm_client,
)
from minisoc.ai.report import export_markdown_report
from minisoc.ai.validate import (
    ValidationResult,
    build_fallback_summary,
    generate_alert_summary,
    validate_ai_output,
)

__all__ = [
    "EvidencePacket",
    "FakeLLMClient",
    "LLMClient",
    "LLMClientError",
    "OllamaClient",
    "OpenAICompatibleClient",
    "ValidationResult",
    "build_evidence_packet",
    "build_fallback_summary",
    "create_llm_client",
    "export_markdown_report",
    "generate_alert_summary",
    "sanitize_log_text",
    "validate_ai_output",
]
