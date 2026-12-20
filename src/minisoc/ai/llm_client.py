"""LLM client abstraction supporting local Ollama and FreeLLMAPI (OpenAI-compatible)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

import httpx

if TYPE_CHECKING:
    from minisoc.config import Settings


class LLMClientError(Exception):
    """Raised when an LLM backend cannot serve a completion."""


class LLMClient(ABC):
    """Abstract interface for swappable local or router LLM backends."""

    model_name: str

    @abstractmethod
    def generate(self, prompt: str) -> str:
        """Return generated text for the given prompt."""


class OllamaClient(LLMClient):
    """Ollama HTTP API client for local open-weights models."""

    def __init__(
        self,
        base_url: str = "http://127.0.0.1:11434",
        model: str = "qwen2.5:1.5b",
        timeout_seconds: int = 30,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.model_name = model
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def generate(self, prompt: str) -> str:
        """Call Ollama /api/generate synchronously."""
        url = f"{self.base_url}/api/generate"
        payload = {"model": self.model_name, "prompt": prompt, "stream": False}
        timeout = httpx.Timeout(timeout=self.timeout_seconds, connect=2.0)
        try:
            with httpx.Client(timeout=timeout, transport=self._transport) as client:
                resp = client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
                text = str(data.get("response", "")).strip()
                if not text:
                    raise LLMClientError("Empty response from Ollama")
                return text
        except (httpx.HTTPError, OSError, ValueError) as exc:
            raise LLMClientError(f"Ollama request failed: {exc}") from exc


class OpenAICompatibleClient(LLMClient):
    """OpenAI-compatible client for FreeLLMAPI and local/remote routers."""

    def __init__(
        self,
        base_url: str,
        api_key: str,
        model: str = "auto",
        timeout_seconds: int = 30,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        if not base_url.strip():
            raise LLMClientError("MINISOC_AI_BASE_URL is required for OpenAI-compatible provider")
        if not api_key.strip():
            raise LLMClientError("MINISOC_AI_API_KEY is required for OpenAI-compatible provider")
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key.strip()
        self.model_name = model
        self.last_used_model = model
        self.timeout_seconds = timeout_seconds
        self._transport = transport

    def generate(self, prompt: str) -> str:
        """Call /chat/completions using Bearer header authentication."""
        url = (
            self.base_url
            if self.base_url.endswith("/chat/completions")
            else f"{self.base_url}/chat/completions"
        )
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        payload = {
            "model": self.model_name,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.2,
        }
        timeout = httpx.Timeout(timeout=self.timeout_seconds, connect=5.0)
        try:
            with httpx.Client(timeout=timeout, transport=self._transport) as client:
                resp = client.post(url, headers=headers, json=payload)
                resp.raise_for_status()
                data = resp.json()
                routed_model = (
                    data.get("model")
                    or resp.headers.get("x-freellmapi-model")
                    or resp.headers.get("x-model")
                    or self.model_name
                )
                self.last_used_model = str(routed_model).strip() or self.model_name
                choices = data.get("choices") or []
                if not choices:
                    raise LLMClientError("Empty choices in OpenAI-compatible response")
                msg = choices[0].get("message") or {}
                text = str(msg.get("content", "")).strip()
                if not text:
                    raise LLMClientError("Empty message content from provider")
                return text
        except (httpx.HTTPError, OSError, ValueError, KeyError, IndexError) as exc:
            raise LLMClientError(f"OpenAI-compatible request failed: {exc}") from exc


class FakeLLMClient(LLMClient):
    """Deterministic test double implementing LLMClient."""

    def __init__(
        self,
        response_text: str | None = None,
        model_name: str = "fake-llm-test",
        should_fail: bool = False,
    ) -> None:
        self.model_name = model_name
        self.response_text = response_text
        self.should_fail = should_fail
        self.last_prompt: str | None = None

    def generate(self, prompt: str) -> str:
        self.last_prompt = prompt
        if self.should_fail:
            raise LLMClientError("Simulated LLM unavailability")
        if self.response_text is not None:
            return self.response_text
        return (
            "## Incident Summary\n"
            "Automated summary based on verified packet telemetry.\n\n"
            "## Likely Attack Method\n"
            "Suspicious activity matching the configured detection rule.\n\n"
            "## Investigation Steps\n"
            "- Review the linked evidence events and verify source legitimacy.\n\n"
            "## Response Options\n"
            "- Escalate or block source indicator after analyst confirmation.\n"
        )


def create_llm_client(cfg: Settings) -> LLMClient | None:
    """Build the configured LLMClient; return None when remote credentials are missing."""
    if not cfg.ai.enabled:
        return None
    provider = cfg.ai.provider.strip().lower()
    if provider == "ollama":
        return OllamaClient(
            base_url=cfg.ai.ollama_url,
            model=cfg.ai.model,
            timeout_seconds=cfg.ai.timeout_seconds,
        )
    if provider in {"freellmapi", "openai_compat"}:
        if not cfg.ai.api_key.strip() or not cfg.ai.base_url.strip():
            return None
        return OpenAICompatibleClient(
            base_url=cfg.ai.base_url,
            api_key=cfg.ai.api_key,
            model=cfg.ai.model,
            timeout_seconds=cfg.ai.timeout_seconds,
        )
    return None
