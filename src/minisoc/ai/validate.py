"""Output validation, hallucination guard, and deterministic fallback summary."""

from __future__ import annotations

import re

from pydantic import BaseModel

from minisoc.ai.evidence import (
    PROMPT_VERSION,
    EvidencePacket,
    build_evidence_packet,
    render_prompt,
)
from minisoc.ai.llm_client import LLMClient, LLMClientError
from minisoc.db.models import AISummaryORM
from minisoc.db.repository import Repository

REQUIRED_HEADINGS = (
    "Incident Summary",
    "Likely Attack Method",
    "Investigation Steps",
    "Response Options",
)

_CITED_ID_RE = re.compile(r"\bevent[_\s#:-]*id\s*[:=#]?\s*(\d+)\b", re.IGNORECASE)
_AI_BANNER = "*AI-generated, verify against evidence.*"
_FALLBACK_BANNER = (
    "*Template summary (AI unavailable or validation failed), verify against evidence.*"
)


class ValidationResult(BaseModel):
    """Result of validating an LLM response against packet evidence."""

    valid: bool
    used_fallback: bool
    reason: str = "ok"
    cited_event_ids: list[int] = []


def validate_ai_output(text: str, packet: EvidencePacket) -> ValidationResult:
    """Verify required headings exist and every cited event_id is present in packet."""
    lowered = text.lower()
    for heading in REQUIRED_HEADINGS:
        if heading.lower() not in lowered:
            return ValidationResult(
                valid=False,
                used_fallback=False,
                reason=f"Missing required heading: {heading}",
            )

    cited = [int(m.group(1)) for m in _CITED_ID_RE.finditer(text)]
    valid_ids = packet.valid_event_ids
    invalid = [eid for eid in cited if eid not in valid_ids]
    if invalid:
        return ValidationResult(
            valid=False,
            used_fallback=False,
            reason=f"Cited non-existent event IDs: {invalid}",
            cited_event_ids=cited,
        )

    return ValidationResult(valid=True, used_fallback=False, reason="ok", cited_event_ids=cited)


def build_fallback_summary(
    packet: EvidencePacket,
    recommended_response: list[str] | None = None,
) -> str:
    """Construct a detailed, evidence-grounded Tier-2 summary without an LLM."""
    cited_list = [f"event_id={e.event_id}" for e in packet.events[:5]]
    cited = ", ".join(cited_list) or "none"
    intel_note = packet.ioc_context or "No matches in synced threat intelligence feeds."

    users = sorted({e.user_name for e in packet.events if e.user_name})
    src_ips = sorted({e.source_ip for e in packet.events if e.source_ip})
    dst_ports = sorted({str(e.dest_port) for e in packet.events if e.dest_port is not None})
    failures = sum(1 for e in packet.events if e.outcome == "failure")
    successes = sum(1 for e in packet.events if e.outcome == "success")
    first_msg = packet.events[0].message if packet.events else "No telemetry message recorded."
    last_msg = packet.events[-1].message if packet.events else first_msg

    scope_parts: list[str] = []
    if src_ips:
        scope_parts.append(f"source IP(s): {', '.join(src_ips[:5])}")
    if users:
        scope_parts.append(f"account(s): {', '.join(users[:5])}")
    if dst_ports:
        port_preview = ", ".join(dst_ports[:8]) + ("..." if len(dst_ports) > 8 else "")
        scope_parts.append(f"destination port(s): {port_preview}")
    scope_text = "; ".join(scope_parts) or f"entity `{packet.entity_key}`"

    response_lines = (
        [f"- {step}" for step in recommended_response]
        if recommended_response
        else [
            "- Verify whether the activity aligns with an approved change or admin session.",
            "- If unauthorized, isolate/block the offending source IP and rotate credentials.",
            "- Document findings in alert notes and set final disposition "
            "(`true_positive` / `false_positive`).",
        ]
    )

    return (
        f"{_FALLBACK_BANNER}\n\n"
        "## Incident Summary\n"
        f"Alert #{packet.alert_id} (**{packet.title}**) triggered rule `{packet.rule_id}` "
        f"at **{packet.severity.upper()}** severity across **{packet.occurrence_count}** event(s) "
        f"between `{packet.first_seen}` and `{packet.last_seen}` UTC. "
        f"Observed outcomes in sampled evidence: {failures} failure(s), {successes} success(es). "
        f"Primary citations: {cited}.\n\n"
        "## Likely Attack Method\n"
        f"Behavior aligns with MITRE ATT&CK `{packet.mitre or 'N/A'}` targeting {scope_text}. "
        f"Initial indicator: `{first_msg}`"
        + (f"; latest indicator: `{last_msg}`." if last_msg != first_msg else ".")
        + "\n\n"
        "## Investigation Steps\n"
        f"- Correlate linked telemetry ({cited}) across host logs and active sessions.\n"
        f"- Threat Intelligence assessment: {intel_note}\n"
        f"- Historical context: {packet.prior_alerts_count} prior alert(s) recorded for "
        f"`{packet.entity_key}`.\n\n"
        "## Response Options\n" + "\n".join(response_lines) + "\n"
    )


def generate_alert_summary(
    repo: Repository,
    alert_id: int,
    llm_client: LLMClient | None = None,
    ai_enabled: bool = True,
    max_events: int = 30,
    max_message_chars: int = 300,
    recommended_response: list[str] | None = None,
) -> tuple[AISummaryORM, ValidationResult]:
    """Generate, validate, and persist an AI or template-fallback summary for an alert."""
    alert = repo.get_alert(alert_id)
    if alert is None:
        raise ValueError(f"Alert {alert_id} not found")

    packet = build_evidence_packet(
        repo,
        alert,
        max_events=max_events,
        max_message_chars=max_message_chars,
    )

    if ai_enabled and llm_client is not None:
        prompt = render_prompt(packet)
        try:
            raw_output = llm_client.generate(prompt)
            check = validate_ai_output(raw_output, packet)
            if check.valid:
                final_text = f"{_AI_BANNER}\n\n{raw_output.strip()}"
                used_model = getattr(llm_client, "last_used_model", None) or llm_client.model_name
                saved = repo.save_ai_summary(
                    alert_id=alert.id,
                    model_name=str(used_model),
                    prompt_version=PROMPT_VERSION,
                    output_text=final_text,
                )
                return saved, check
            fallback_reason = check.reason
        except LLMClientError as exc:
            fallback_reason = str(exc)
    else:
        fallback_reason = "AI disabled or no LLM client configured"

    fallback_text = build_fallback_summary(packet, recommended_response=recommended_response)
    saved = repo.save_ai_summary(
        alert_id=alert.id,
        model_name="template-fallback",
        prompt_version=PROMPT_VERSION,
        output_text=fallback_text,
    )
    return saved, ValidationResult(
        valid=True,
        used_fallback=True,
        reason=fallback_reason,
        cited_event_ids=[e.event_id for e in packet.events[:5]],
    )
