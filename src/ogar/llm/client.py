"""OpenAI-compatible chat client plus a scripted stand-in for tests.

The endpoint is local by configuration (LiteLLM/vLLM/Ollama). Proxies from the environment are
ignored. Reasoning text from thinking models is kept for the trace and never sent back.
"""

from __future__ import annotations

import asyncio
import json
import ssl
from collections.abc import Callable
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, Field

from ogar.backends.http import tls_verify, warn_if_unverified
from ogar.config import LlmConfig


def _verify(config: LlmConfig) -> bool | ssl.SSLContext:
    verify = tls_verify(config.ca_path, config.verify_tls)
    warn_if_unverified(config.base_url, verify)
    return verify


class LLMError(Exception):
    pass


#: a call that hit the total deadline is retried once, not twice: the wait is already long
MAX_DEADLINE_ATTEMPTS = 2


class ToolCall(BaseModel):
    id: str
    name: str
    arguments: str  # raw JSON text exactly as the model produced it
    #: opaque provider block (Gemini ``extra_content``). Echoed on the next turn; dropped
    #: when the endpoint did not send one.
    extra_content: dict[str, Any] | None = None


class LLMResponse(BaseModel):
    content: str = ""
    tool_calls: list[ToolCall] = Field(default_factory=list)
    reasoning: str = ""
    prompt_tokens: int = 0
    completion_tokens: int = 0
    #: prompt tokens served from the server's prefix cache (subset of prompt_tokens)
    cached_tokens: int = 0


Message = dict[str, Any]


class LLMClient(Protocol):
    async def chat(
        self,
        *,
        model: str,
        messages: list[Message],
        tools: list[dict[str, Any]],
        params: dict[str, Any] | None = None,
    ) -> LLMResponse: ...


class OpenAIChatClient:
    def __init__(self, config: LlmConfig, transport: httpx.AsyncBaseTransport | None = None):
        headers = {"Content-Type": "application/json"}
        if config.api_key:
            headers["Authorization"] = f"Bearer {config.api_key.get_secret_value()}"
        self._cfg = config
        self._http = httpx.AsyncClient(
            base_url=config.base_url.rstrip("/"),
            headers=headers,
            timeout=config.timeout_s,
            transport=transport,
            trust_env=False,
            verify=_verify(config),
        )

    async def chat(
        self,
        *,
        model: str,
        messages: list[Message],
        tools: list[dict[str, Any]],
        params: dict[str, Any] | None = None,
    ) -> LLMResponse:
        body: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "max_tokens": self._cfg.max_tokens,
            "temperature": self._cfg.temperature,
        } | (params or {})
        if tools:
            body["tools"] = tools
            body["tool_choice"] = "auto"
        last: Exception | None = None
        deadlines = 0
        for attempt in range(3):
            try:
                # A total deadline, on top of httpx's per-read timeout: a server that keeps the
                # connection alive without ever answering never trips a read timeout, and one
                # such call would hold its mission forever.
                async with asyncio.timeout(self._cfg.timeout_s):
                    response = await self._http.post("/chat/completions", json=body)
                if response.status_code >= 500:
                    raise LLMError(f"HTTP {response.status_code}: {response.text[:200]}")
                if response.status_code >= 400:
                    raise LLMError(f"HTTP {response.status_code}: {response.text[:500]}")
                return self._parse(response.json())
            except TimeoutError:
                last = LLMError(f"no complete response within {self._cfg.timeout_s} s")
                deadlines += 1
                if deadlines >= MAX_DEADLINE_ATTEMPTS:
                    break
            except (httpx.HTTPError, LLMError) as exc:
                last = exc
                if isinstance(exc, LLMError) and "HTTP 4" in str(exc):
                    break
                await asyncio.sleep(1.5 * (attempt + 1))
        raise LLMError(f"LLM call failed: {last}")

    @staticmethod
    def _parse(data: dict[str, Any]) -> LLMResponse:
        try:
            message = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise LLMError(f"malformed completion: {str(data)[:200]}") from exc
        calls = []
        for i, raw in enumerate(message.get("tool_calls") or []):
            fn = raw.get("function") or {}
            args = fn.get("arguments", "")
            extra = raw.get("extra_content")
            calls.append(
                ToolCall(
                    id=raw.get("id") or f"call_{i}",
                    name=fn.get("name", ""),
                    arguments=args if isinstance(args, str) else json.dumps(args),
                    extra_content=extra if isinstance(extra, dict) else None,
                )
            )
        usage = data.get("usage") or {}
        return LLMResponse(
            content=message.get("content") or "",
            tool_calls=calls,
            reasoning=message.get("reasoning_content") or message.get("reasoning") or "",
            prompt_tokens=int(usage.get("prompt_tokens", 0)),
            completion_tokens=int(usage.get("completion_tokens", 0)),
            cached_tokens=_cached_tokens(usage),
        )

    async def aclose(self) -> None:
        await self._http.aclose()


def _cached_tokens(usage: Any) -> int:
    """`usage.prompt_tokens_details.cached_tokens`; absent, null or malformed counts as 0."""
    details = usage.get("prompt_tokens_details") if isinstance(usage, dict) else None
    if not isinstance(details, dict):
        return 0
    value = details.get("cached_tokens")
    if isinstance(value, bool) or not isinstance(value, int | float):
        return 0
    return max(int(value), 0)


Script = Callable[[list[Message], list[dict[str, Any]]], LLMResponse]


class ScriptedLLM:
    """Mock LLM: replays a list of responses, or asks a function what to answer."""

    def __init__(self, script: list[LLMResponse] | Script) -> None:
        self._script = script
        self.calls: list[tuple[str, list[Message], list[dict[str, Any]]]] = []
        self.params: list[dict[str, Any]] = []

    async def chat(
        self,
        *,
        model: str,
        messages: list[Message],
        tools: list[dict[str, Any]],
        params: dict[str, Any] | None = None,
    ) -> LLMResponse:
        self.calls.append((model, [dict(m) for m in messages], tools))
        self.params.append(params or {})
        if callable(self._script):
            return self._script(messages, tools)
        if not self._script:
            raise LLMError("scripted LLM ran out of responses")
        return self._script.pop(0)


def call(tool: str, /, **arguments: Any) -> LLMResponse:
    """Shorthand for a scripted response that makes one tool call."""
    return LLMResponse(
        tool_calls=[ToolCall(id=f"c-{tool}", name=tool, arguments=json.dumps(arguments))],
        prompt_tokens=100,
        completion_tokens=20,
    )


async def embed_texts(
    config: LlmConfig, texts: list[str], transport: httpx.AsyncBaseTransport | None = None
) -> list[list[float]] | None:
    """Embeddings from the configured endpoint; None when no embedding model is configured."""
    if config.embedding_model is None or not texts:
        return None
    headers = (
        {"Authorization": f"Bearer {config.api_key.get_secret_value()}"} if config.api_key else {}
    )
    try:
        async with httpx.AsyncClient(
            base_url=config.base_url.rstrip("/"),
            headers=headers,
            timeout=120,
            trust_env=False,
            transport=transport,
            verify=_verify(config),
        ) as client:
            response = await client.post(
                "/embeddings", json={"model": config.embedding_model, "input": texts}
            )
            response.raise_for_status()
            data = sorted(response.json()["data"], key=lambda d: d["index"])
            return [list(map(float, d["embedding"])) for d in data]
    except (httpx.HTTPError, KeyError, ValueError) as exc:
        raise LLMError(f"embedding call failed: {exc}") from exc
