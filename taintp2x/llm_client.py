from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Optional

from openai import OpenAI

from .config import TaintP2XConfig


class DeepSeekClient:
    """OpenAI-compatible DeepSeek-V3 client with disk caching and JSON parsing."""

    def __init__(self, config: TaintP2XConfig) -> None:
        self.config = config
        self.cache_dir = Path(config.cache_dir) / "llm"
        if config.cache_llm:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._client: Optional[OpenAI] = None

    @property
    def client(self) -> OpenAI:
        if self._client is None:
            if not self.config.deepseek_api_key:
                raise RuntimeError(
                    "DEEPSEEK_API_KEY is not set. Add it to .env or environment variables."
                )
            self._client = OpenAI(
                api_key=self.config.deepseek_api_key,
                base_url=self.config.deepseek_base_url,
            )
        return self._client

    def _cache_key(self, messages: list[dict[str, str]], model: str, temperature: float) -> str:
        payload = json.dumps(
            {"model": model, "temperature": temperature, "messages": messages},
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode("utf-8")).hexdigest()

    def chat(
        self,
        messages: list[dict[str, str]],
        temperature: float = 0.0,
        json_mode: bool = False,
    ) -> str:
        """Send a chat completion request to DeepSeek, using disk cache when enabled."""
        model = self.config.deepseek_model
        key = self._cache_key(messages, model, temperature)
        cache_file = self.cache_dir / f"{key}.json"

        if self.config.cache_llm and cache_file.exists():
            cached = json.loads(cache_file.read_text(encoding="utf-8"))
            return cached["content"]

        kwargs: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
        }
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        resp = self.client.chat.completions.create(**kwargs)
        content = resp.choices[0].message.content or ""

        if self.config.cache_llm:
            cache_file.write_text(
                json.dumps({"model": model, "content": content}, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        return content

    def chat_json(
        self,
        messages: list[dict[str, str]],
        temperature: float = 0.0,
    ) -> dict[str, Any]:
        """Request a JSON object response and parse it robustly."""
        raw = self.chat(messages, temperature=temperature, json_mode=True)
        return self._extract_json(raw)

    @staticmethod
    def _extract_json(text: str) -> dict[str, Any]:
        text = text.strip()
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
        match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
        if match:
            return json.loads(match.group(1))
        match = re.search(r"(\{.*\})", text, re.DOTALL)
        if match:
            return json.loads(match.group(1))
        raise ValueError(f"Could not parse JSON from LLM response: {text[:200]}")
