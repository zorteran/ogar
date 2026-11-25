"""Content-addressed evidence store (sha256). Filesystem implementation.

Raw query results and (later) PCAPs live here; LLM contexts only ever get the hash and a
truncated preview.
"""

from __future__ import annotations

import hashlib
import os
import tempfile
from pathlib import Path
from typing import Protocol

from sqlalchemy.ext.asyncio import AsyncSession

from ogar.db.models import EvidenceObjectRow


class EvidenceCorruptedError(Exception):
    pass


class EvidenceStore(Protocol):
    def put(self, data: bytes) -> tuple[str, str]:
        """Store bytes; return ``(sha256, storage_uri)``. Idempotent."""
        ...

    def get(self, sha256: str) -> bytes: ...


class FilesystemEvidenceStore:
    def __init__(self, root: Path) -> None:
        self.root = root

    def _path(self, sha256: str) -> Path:
        if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            raise ValueError("not a sha256 hex digest")
        return self.root / sha256[:2] / sha256[2:4] / sha256

    def put(self, data: bytes) -> tuple[str, str]:
        digest = hashlib.sha256(data).hexdigest()
        path = self._path(digest)
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=path.parent)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.chmod(tmp, 0o440)
                os.replace(tmp, path)
            except BaseException:
                Path(tmp).unlink(missing_ok=True)
                raise
        return digest, path.resolve().as_uri()

    def get(self, sha256: str) -> bytes:
        data = self._path(sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise EvidenceCorruptedError(sha256)
        return data


async def register(
    session: AsyncSession,
    store: EvidenceStore,
    data: bytes,
    *,
    media_type: str,
    classification: str,
) -> str:
    """Write ``data`` to the store and make sure it has an ``evidence_object`` row."""
    digest, uri = store.put(data)
    if await session.get(EvidenceObjectRow, digest) is None:
        session.add(
            EvidenceObjectRow(
                sha256=digest,
                size=len(data),
                media_type=media_type,
                storage_uri=uri,
                classification=classification,
            )
        )
        await session.flush()
    return digest
