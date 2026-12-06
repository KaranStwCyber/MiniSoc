"""YAML detection rule schema and loader."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, Field, model_validator

from minisoc.models import Severity


class StepSpec(BaseModel):
    """Condition step used inside sequence rules."""

    conditions: dict[str, Any]
    min_count: int = Field(default=1, ge=1)


class DetectionRule(BaseModel):
    """Declarative YAML detection rule definition."""

    id: str
    name: str
    description: str
    enabled: bool = True
    type: Literal["match", "threshold", "sequence", "enrichment"]
    severity: Severity
    mitre: list[str] = Field(min_length=1)
    entity_field: str = "source_ip"
    false_positive_notes: str = ""
    recommended_response: list[str] = Field(default_factory=list)

    # Match / threshold fields
    conditions: dict[str, Any] = Field(default_factory=dict)
    window_seconds: int = Field(default=120, ge=1)
    threshold: int = Field(default=1, ge=1)
    distinct_field: str | None = None

    # Sequence fields
    first_step: StepSpec | None = None
    then_step: StepSpec | None = None

    # Enrichment fields
    check_fields: list[str] = Field(default_factory=lambda: ["source_ip", "dest_ip"])

    @model_validator(mode="after")
    def _validate_by_type(self) -> DetectionRule:
        if self.type in {"match", "threshold"} and not self.conditions:
            raise ValueError(f"Rule {self.id} of type {self.type} requires conditions")
        if self.type == "sequence" and (self.first_step is None or self.then_step is None):
            raise ValueError(f"Rule {self.id} of type sequence requires first_step and then_step")
        if self.type == "enrichment" and not self.check_fields:
            raise ValueError(f"Rule {self.id} of type enrichment requires check_fields")
        return self


def load_rules(rules_dir: Path | str = "rules") -> list[DetectionRule]:
    """Load and validate all YAML detection rules from rules_dir."""
    directory = Path(rules_dir)
    if not directory.exists():
        return []

    rules: list[DetectionRule] = []
    seen_ids: set[str] = set()
    for path in sorted(directory.glob("*.yaml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"Rule file {path} must define a YAML mapping")
        rule = DetectionRule(**raw)
        if rule.id in seen_ids:
            raise ValueError(f"Duplicate rule id {rule.id!r} in {path}")
        seen_ids.add(rule.id)
        if rule.enabled:
            rules.append(rule)
    return rules
