"""Executive Markdown incident report exporter for alerts."""

from __future__ import annotations

from minisoc.ai.evidence import build_evidence_packet
from minisoc.ai.validate import build_fallback_summary
from minisoc.config import get_settings
from minisoc.db.repository import Repository
from minisoc.detection.loader import load_rules


def export_markdown_report(repo: Repository, alert_id: int) -> str:
    """Render a structured, executive-ready Markdown incident report for an alert."""
    alert = repo.get_alert(alert_id)
    if alert is None:
        raise ValueError(f"Alert {alert_id} not found")

    cfg = get_settings()
    rules = load_rules(cfg.paths.rules_dir)
    rule_obj = next((r for r in rules if r.id == alert.rule_id), None)

    events = repo.get_alert_evidence_events(alert.id, limit=50)
    history = repo.get_alert_history(alert.id)
    ai_summary = repo.get_latest_ai_summary(alert.id)

    if ai_summary is not None:
        summary_section = ai_summary.output_text
        summary_meta = f"{ai_summary.model_name} ({ai_summary.prompt_version})"
    else:
        packet = build_evidence_packet(repo, alert)
        summary_section = build_fallback_summary(
            packet,
            recommended_response=rule_obj.recommended_response if rule_obj else None,
        )
        summary_meta = "template-fallback (auto-generated)"

    resolution_str = f" ({alert.resolution})" if alert.resolution else ""
    hosts = sorted({e.host for e in events}) or ["unknown"]
    users = sorted({e.user_name for e in events if e.user_name}) or ["none"]
    src_ips = sorted({e.source_ip for e in events if e.source_ip}) or ["none"]

    rule_label = rule_obj.name if rule_obj else alert.title
    lines = [
        f"# Incident Report: Alert #{alert.id} — {alert.title}",
        "",
        "## 1. Executive Metadata",
        "| Field | Value |",
        "|---|---|",
        f"| **Alert ID** | `#{alert.id}` |",
        f"| **Detection Rule** | `{alert.rule_id}` — {rule_label} |",
        f"| **Severity & Risk** | **{alert.severity.upper()}** ({alert.risk_score}/100) |",
        f"| **Triage Status** | `{alert.status}`{resolution_str} |",
        f"| **MITRE ATT&CK** | `{alert.mitre or 'N/A'}` |",
        f"| **Primary Entity** | `{alert.entity_key}` |",
        f"| **Affected Host(s)** | `{', '.join(hosts)}` |",
        f"| **Observed User(s)** | `{', '.join(users)}` |",
        f"| **Observed Source IP(s)** | `{', '.join(src_ips)}` |",
        f"| **Occurrences** | {alert.occurrence_count} |",
        (
            f"| **Window (UTC)** | `{alert.first_seen.isoformat()}` to "
            f"`{alert.last_seen.isoformat()}` |"
        ),
        f"| **Threat Intelligence** | {alert.ioc_context or 'No active IOC match'} |",
        f"| **Analysis Source** | `{summary_meta}` |",
        "",
        "## 2. Investigation Analysis",
        summary_section.strip(),
        "",
    ]

    if rule_obj and rule_obj.false_positive_notes:
        lines.extend(
            [
                "## 3. False-Positive & Tuning Context",
                f"- **Known Benign Causes:** {rule_obj.false_positive_notes}",
                "",
            ]
        )

    lines.extend(
        [
            "## 4. Chronological Evidence Timeline",
            "| Event ID | Timestamp (UTC) | Host | Action | Outcome | User | Source IP | Message |",
            "|---|---|---|---|---|---|---|---|",
        ]
    )
    for ev in events:
        msg = ev.message.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| `{ev.id}` | `{ev.timestamp_utc.isoformat()}` | `{ev.host}` | "
            f"`{ev.event_action}` | `{ev.event_outcome}` | `{ev.user_name or '-'}` | "
            f"`{ev.source_ip or '-'}` | {msg} |"
        )

    lines.extend(["", "## 5. Analyst Notes & Immutable Audit Trail"])
    if history:
        for h in history:
            detail = f" — {h.note_text}" if h.note_text else ""
            change = (
                f" (`{h.old_value or '-'}` -> `{h.new_value or '-'}`)"
                if (h.old_value or h.new_value)
                else ""
            )
            lines.append(
                f"- `{h.created_at.isoformat()}` **{h.actor}** `{h.action}`{change}{detail}"
            )
    else:
        lines.append("- No audit entries recorded.")

    return "\n".join(lines) + "\n"
