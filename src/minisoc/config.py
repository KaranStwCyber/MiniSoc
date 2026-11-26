"""Configuration management loading YAML defaults and environment overrides."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class AppConfig(BaseModel):
    """Application-level settings."""

    name: str = "minisoc"
    host_name: str = "local-host"
    poll_interval_seconds: int = 15
    max_line_length: int = 4096


class PathsConfig(BaseModel):
    """Filesystem paths."""

    rules_dir: str = "rules"
    data_dir: str = "data"
    checkpoint_file: str = "data/collector_checkpoint.json"
    auth_log_path: str = "/var/log/auth.log"
    watched_files: list[str] = Field(
        default_factory=lambda: ["/etc/passwd", "/etc/sudoers", "/etc/crontab"]
    )


class DatabaseConfig(BaseModel):
    """Database connection settings."""

    url: str = "sqlite:///data/minisoc.db"


class APIConfig(BaseModel):
    """FastAPI server settings."""

    host: str = "127.0.0.1"
    port: int = 8000


class IntelConfig(BaseModel):
    """Threat intelligence feed settings."""

    timeout_seconds: int = 10
    stale_after_days: int = 30
    feeds: dict[str, str] = Field(
        default_factory=lambda: {
            "feodo_tracker": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            "tor_exits": "https://check.torproject.org/torbulkexitlist",
            "spamhaus_drop": "https://www.spamhaus.org/drop/drop.txt",
        }
    )


class AIConfig(BaseModel):
    """Local or optional free-tier AI assistant settings."""

    enabled: bool = True
    provider: str = "ollama"
    ollama_url: str = "http://127.0.0.1:11434"
    model: str = "llama3.2:3b"
    base_url: str = ""
    api_key: str = ""
    timeout_seconds: int = 30
    max_evidence_events: int = 30
    max_message_chars: int = 300


class DetectionConfig(BaseModel):
    """Detection and alerting settings."""

    dedup_window_seconds: int = 300


class Settings(BaseSettings):
    """Resolved MiniSOC configuration combining YAML defaults and env vars."""

    model_config = SettingsConfigDict(
        env_prefix="MINISOC_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app: AppConfig = Field(default_factory=AppConfig)
    paths: PathsConfig = Field(default_factory=PathsConfig)
    database: DatabaseConfig = Field(default_factory=DatabaseConfig)
    api: APIConfig = Field(default_factory=APIConfig)
    intel: IntelConfig = Field(default_factory=IntelConfig)
    ai: AIConfig = Field(default_factory=AIConfig)
    detection: DetectionConfig = Field(default_factory=DetectionConfig)

    # Flat env overrides matching .env.example
    db_url: str | None = None
    api_key: str = "change-me-local-dev-key"
    api_host: str | None = None
    api_port: int | None = None
    ollama_url: str | None = None
    ollama_model: str | None = None
    ai_enabled: bool | None = None
    ai_provider: str | None = None
    ai_model: str | None = None
    ai_base_url: str | None = None
    ai_api_key: str | None = None
    log_level: str = "INFO"

    def model_post_init(self, __context: Any) -> None:
        if self.db_url:
            self.database.url = self.db_url
        if self.api_host:
            self.api.host = self.api_host
        if self.api_port is not None:
            self.api.port = self.api_port
        if self.ollama_url:
            self.ai.ollama_url = self.ollama_url
        if self.ollama_model:
            self.ai.model = self.ollama_model
        if self.ai_enabled is not None:
            self.ai.enabled = self.ai_enabled
        if self.ai_provider:
            self.ai.provider = self.ai_provider.strip().lower()
        if self.ai_model:
            self.ai.model = self.ai_model
        if self.ai_base_url:
            self.ai.base_url = self.ai_base_url
        if self.ai_api_key:
            self.ai.api_key = self.ai_api_key

    def resolved_watched_files(self) -> list[str]:
        """Return watched persistence file paths appropriate for the host OS."""
        watched = list(self.paths.watched_files)
        if os.name == "nt":
            win_defaults = [
                str(Path.home() / ".ssh" / "authorized_keys"),
                r"C:\Windows\System32\drivers\etc\hosts",
            ]
            for item in win_defaults:
                if item not in watched:
                    watched.append(item)
        return watched


def load_settings(config_path: Path | str | None = None) -> Settings:
    """Load settings from YAML file if available, applying env var overrides."""
    path = Path(config_path or os.environ.get("MINISOC_CONFIG", "config/default.yaml"))
    yaml_data: dict[str, Any] = {}
    if path.exists():
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(raw, dict):
            yaml_data = raw
    return Settings(**yaml_data)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached settings instance."""
    return load_settings()
