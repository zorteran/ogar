"""Encryption of secrets OGAR has to store (API keys of sources defined in the UI, ADR-020).

Fernet (AES-128-CBC + HMAC-SHA256, authenticated). The key never goes to the database: it comes
from ``OGAR_SECRET_KEY`` or from ``secrets.key_path``, which is created with mode 0600 on first
use. Without the key the stored secrets are unreadable - by design.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from ogar.config import Settings


class SecretError(Exception):
    pass


def _key(settings: Settings, *, create: bool) -> bytes:
    env = os.environ.get("OGAR_SECRET_KEY")
    if env:
        return env.encode()
    path = Path(settings.secrets.key_path)
    if path.exists():
        return path.read_bytes().strip()
    if not create:
        raise SecretError(
            f"no secret key: set OGAR_SECRET_KEY or restore {path} (stored secrets cannot be read)"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    key = Fernet.generate_key()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key + b"\n")
    return key


def seal(settings: Settings, values: dict[str, Any]) -> str:
    """Encrypt a small JSON object. Creates the key file when there is no key yet."""
    try:
        return Fernet(_key(settings, create=True)).encrypt(json.dumps(values).encode()).decode()
    except ValueError as exc:
        raise SecretError(f"the secret key is not a valid Fernet key: {exc}") from exc


def unseal(settings: Settings, token: str | None) -> dict[str, Any]:
    if not token:
        return {}
    try:
        raw = Fernet(_key(settings, create=False)).decrypt(token.encode())
    except InvalidToken as exc:
        raise SecretError("stored secret cannot be decrypted with the current key") from exc
    except ValueError as exc:
        raise SecretError(f"the secret key is not a valid Fernet key: {exc}") from exc
    data = json.loads(raw)
    return data if isinstance(data, dict) else {}
