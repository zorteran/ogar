"""The LLM client honours ca_path / verify_tls like every other HTTP client."""

from __future__ import annotations

import ssl
from pathlib import Path

import pytest

from ogar.config import LlmConfig
from ogar.llm import client as llm_client


def test_default_verifies() -> None:
    assert llm_client._verify(LlmConfig(base_url="https://llm.internal/v1")) is True


def test_ca_path_builds_a_context(tmp_path: Path) -> None:
    missing = tmp_path / "ca.pem"
    with pytest.raises((FileNotFoundError, ssl.SSLError)):
        llm_client._verify(LlmConfig(base_url="https://llm.internal/v1", ca_path=missing))


def test_disabled_verification_warns(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level("WARNING"):
        assert llm_client._verify(LlmConfig(base_url="https://llm/v1", verify_tls=False)) is False
    assert "DISABLED" in caplog.text


async def test_chat_gives_up_after_the_total_deadline() -> None:
    """A server that accepts the call and never answers must not hold a mission forever."""
    import asyncio

    import httpx

    calls = 0

    async def never(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        await asyncio.sleep(30)
        return httpx.Response(200, json={})

    client = llm_client.OpenAIChatClient(
        LlmConfig(base_url="http://llm.internal/v1", timeout_s=0.05),
        transport=httpx.MockTransport(never),
    )
    with pytest.raises(llm_client.LLMError, match="no complete response"):
        await client.chat(model="m", messages=[{"role": "user", "content": "x"}], tools=[])
    assert calls == llm_client.MAX_DEADLINE_ATTEMPTS
