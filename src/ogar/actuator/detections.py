"""Detection-content actions: put a candidate's files into a rules repository (local git or a
GitLab merge request) and create a disabled rule in an allow-listed Kibana space.

Suricata signatures only ever travel as repository changes - there is no action that pushes
anything to a sensor.
"""

from __future__ import annotations

import asyncio
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from ogar.backends.http import tls_verify, warn_if_unverified
from ogar.backends.registry import create_kibana_rule_writer
from ogar.config import Settings
from ogar.domain.models import Operation
from ogar.evidence.store import FilesystemEvidenceStore

REPO_COMMIT = "repo.commit"
GITLAB_MR = "gitlab.merge_request"
GITLAB_ISSUE = "gitlab.issue"
KIBANA_RULE = "kibana.rule_create"

_BRANCH = re.compile(r"^[A-Za-z0-9._/\-]{1,120}$")
_PATH = re.compile(r"^(rules|sigma|suricata|triage|tests)/[A-Za-z0-9._\-]+$")


def _contents(settings: Settings, files: dict[str, str]) -> dict[str, bytes]:
    """Resolve ``{path: sha256}`` from the evidence store, refusing odd paths."""
    store = FilesystemEvidenceStore(settings.evidence.root)
    out = {}
    for path, sha in files.items():
        if not _PATH.match(path):
            raise ValueError(f"refusing to write outside the rule folders: {path!r}")
        out[path] = store.get(sha)
    return out


def _branch(params: dict[str, Any]) -> str:
    branch = str(params["branch"])
    if not _BRANCH.match(branch) or ".." in branch:
        raise ValueError(f"invalid branch name {branch!r}")
    return branch


async def _git(repo: Path, *args: str) -> str:
    proc = await asyncio.create_subprocess_exec(
        "git", "-C", str(repo), "-c", "user.name=OGAR", "-c", "user.email=ogar@localhost", *args,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )  # fmt: skip
    out, _ = await proc.communicate()
    if proc.returncode != 0:
        raise RuntimeError(
            f"git {' '.join(args[:2])} failed: {out.decode(errors='replace')[-300:]}"
        )
    return out.decode(errors="replace").strip()


async def repo_commit(
    settings: Settings, operation: Operation, params: dict[str, Any]
) -> dict[str, Any]:
    """Commit the files on a new branch of the local rules repository."""
    repo = settings.detection.repo_path
    files = _contents(settings, params["files"])
    branch = _branch(params)
    if not (repo / ".git").exists():
        repo.mkdir(parents=True, exist_ok=True)
        await _git(repo, "init", "-q", "-b", "main")
        await _git(
            repo, "commit", "-q", "--allow-empty", "-m", "chore: initialise rules repository"
        )
    base = await _git(repo, "rev-parse", "--abbrev-ref", "HEAD")
    await _git(repo, "checkout", "-q", "-b", branch, "main")
    try:
        for path, data in files.items():
            target = repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        await _git(repo, "add", "--", *files)
        await _git(
            repo, "commit", "-q", "-m", f"{params['title']}\n\n{params.get('description', '')}"
        )
        commit = await _git(repo, "rev-parse", "HEAD")
    finally:
        await _git(repo, "checkout", "-q", base)
    return {"repo": str(repo), "branch": branch, "commit": commit, "files": sorted(files)}


def _gitlab(
    settings: Settings, transport: httpx.AsyncBaseTransport | None = None
) -> tuple[httpx.AsyncClient, str]:
    cfg = settings.detection.gitlab
    if not cfg.url or not cfg.project or cfg.token is None:
        raise ValueError("detection.gitlab url, project and token are required")
    verify = tls_verify(cfg.ca_path, cfg.verify_tls)
    warn_if_unverified(cfg.url, verify)
    client = httpx.AsyncClient(
        base_url=f"{cfg.url.rstrip('/')}/api/v4",
        headers={"PRIVATE-TOKEN": cfg.token.get_secret_value()},
        verify=verify,
        transport=transport,
        trust_env=False,
        timeout=60,
    )
    return client, quote(str(cfg.project), safe="")


async def _post(client: httpx.AsyncClient, path: str, body: dict[str, Any]) -> dict[str, Any]:
    response = await client.post(path, json=body)
    if response.status_code >= 400:
        raise RuntimeError(f"gitlab {path}: HTTP {response.status_code}: {response.text[:300]}")
    data: dict[str, Any] = response.json()
    return data


async def gitlab_merge_request(
    settings: Settings,
    operation: Operation,
    params: dict[str, Any],
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """One commit on a new branch plus a merge request carrying the lifecycle label."""
    cfg = settings.detection.gitlab
    files = _contents(settings, params["files"])
    branch = _branch(params)
    client, project = _gitlab(settings, transport)
    try:
        commit = await _post(
            client,
            f"/projects/{project}/repository/commits",
            {
                "branch": branch,
                "start_branch": cfg.target_branch,
                "commit_message": params["title"],
                "actions": [
                    {"action": "create", "file_path": path, "content": data.decode()}
                    for path, data in files.items()
                ],
            },
        )
        mr = await _post(
            client,
            f"/projects/{project}/merge_requests",
            {
                "source_branch": branch,
                "target_branch": cfg.target_branch,
                "title": params["title"],
                "description": params.get("description", ""),
                "labels": ",".join(params.get("labels", [])),
                "remove_source_branch": True,
            },
        )
    finally:
        await client.aclose()
    return {"commit": commit.get("id"), "merge_request": mr.get("web_url"), "iid": mr.get("iid")}


async def gitlab_issue(
    settings: Settings,
    operation: Operation,
    params: dict[str, Any],
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    client, project = _gitlab(settings, transport)
    try:
        issue = await _post(
            client,
            f"/projects/{project}/issues",
            {
                "title": params["title"],
                "description": params.get("description", ""),
                "labels": ",".join(params.get("labels", [])),
            },
        )
    finally:
        await client.aclose()
    return {"issue": issue.get("web_url"), "iid": issue.get("iid")}


async def kibana_rule_create(
    settings: Settings, operation: Operation, params: dict[str, Any]
) -> dict[str, Any]:
    import json

    space = str(params["space"])
    if space not in settings.detection.kibana_spaces_allowlist:
        raise ValueError(f"Kibana space {space!r} is not on the allowlist")
    rule = json.loads(FilesystemEvidenceStore(settings.evidence.root).get(params["rule_sha256"]))
    writer = create_kibana_rule_writer(settings)
    try:
        result: dict[str, Any] = await writer.create_rule(space, rule)
        return result
    finally:
        await writer.aclose()
