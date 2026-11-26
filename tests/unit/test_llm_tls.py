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
