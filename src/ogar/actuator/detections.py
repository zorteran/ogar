"""Detection-content actions: put a candidate's files into a rules repository (local git or a
GitLab merge request) and create a disabled rule in an allow-listed Kibana space.

Suricata signatures only ever travel as repository changes - there is no action that pushes
anything to a sensor.
"""

from __future__ import annotations

import asyncio
import base64
import re
from pathlib import Path
from typing import Any
from urllib.parse import quote, unquote, urlsplit

import httpx

from ogar.backends.base import WriteBlockedError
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
    existed = await _branch_exists(repo, branch)
    if existed:
        await _git(repo, "checkout", "-q", branch)  # commit on top of the earlier publication
    else:
        await _git(repo, "checkout", "-q", "-b", branch, "main")
    try:
        for path, data in files.items():
            target = repo / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        await _git(repo, "add", "--", *files)
        if await _has_staged_changes(repo):
            await _git(
                repo, "commit", "-q", "-m", f"{params['title']}\n\n{params.get('description', '')}"
            )
        commit = await _git(repo, "rev-parse", "HEAD")
    finally:
        await _git(repo, "checkout", "-q", base)
    return {
        "repo": str(repo),
        "branch": branch,
        "commit": commit,
        "files": sorted(files),
        "updated": existed,
    }


async def _branch_exists(repo: Path, branch: str) -> bool:
    try:
        await _git(repo, "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}")
    except RuntimeError:
        return False
    return True


async def _has_staged_changes(repo: Path) -> bool:
    try:
        await _git(repo, "diff", "--cached", "--quiet")
    except RuntimeError:
        return True  # exit code 1: there is a difference
    return False


_SEG = r"[A-Za-z0-9._\-%]+"
#: (method, path below ``/projects/<project>/``) the executor may send; nothing else leaves.
GITLAB_ALLOWLIST: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(rf"repository/branches/{_SEG}")),
    ("GET", re.compile(rf"repository/files/{_SEG}")),
    ("HEAD", re.compile(rf"repository/files/{_SEG}")),
    ("POST", re.compile(r"repository/commits")),
    ("GET", re.compile(r"merge_requests")),
    ("POST", re.compile(r"merge_requests")),
    ("POST", re.compile(r"issues")),
)


class _GitlabClient(httpx.AsyncClient):
    """httpx client that refuses anything off the allowlist before any network I/O."""

    project_prefix = ""

    async def send(self, request: httpx.Request, **kwargs: Any) -> httpx.Response:
        check_gitlab_request(
            request.method, request.url.raw_path.decode().split("?")[0], self.project_prefix
        )
        return await super().send(request, **kwargs)


def check_gitlab_request(method: str, raw_path: str, project_prefix: str) -> None:
    """Raise :class:`WriteBlockedError` unless ``method path`` is an allowed project endpoint."""
    path = raw_path
    if path.startswith(project_prefix):
        rest = path[len(project_prefix) :]
        # encoded slashes of the project/file/branch are fine; traversal never is
        if (
            ".." not in unquote(rest)
            and "\\" not in rest
            and any(m == method and p.fullmatch(rest) for m, p in GITLAB_ALLOWLIST)
        ):
            return
    raise WriteBlockedError(f"{method} {raw_path} is not on the GitLab allowlist")


def _gitlab(
    settings: Settings, transport: httpx.AsyncBaseTransport | None = None
) -> tuple[httpx.AsyncClient, str]:
    cfg = settings.detection.gitlab
    if not cfg.url or not cfg.project or cfg.token is None:
        raise ValueError("detection.gitlab url, project and token are required")
    verify = tls_verify(cfg.ca_path, cfg.verify_tls)
    warn_if_unverified(cfg.url, verify)
    base = f"{cfg.url.rstrip('/')}/api/v4"
    client = _GitlabClient(
        base_url=base,
        headers={"PRIVATE-TOKEN": cfg.token.get_secret_value()},
        verify=verify,
        transport=transport,
        trust_env=False,
        timeout=60,
    )
    project = quote(str(cfg.project), safe="")
    client.project_prefix = f"{urlsplit(base).path}/projects/{project}/"
    return client, project


async def _post(client: httpx.AsyncClient, path: str, body: dict[str, Any]) -> dict[str, Any]:
    response = await client.post(path, json=body)
    if response.status_code >= 400:
        raise RuntimeError(f"gitlab {path}: HTTP {response.status_code}: {response.text[:300]}")
    data: dict[str, Any] = response.json()
    return data


async def _get(
    client: httpx.AsyncClient, path: str, params: dict[str, str] | None = None
) -> Any | None:
    """JSON of a GET, or None for 404."""
    response = await client.get(path, params=params)
    if response.status_code == 404:
        return None
    if response.status_code >= 400:
        raise RuntimeError(f"gitlab {path}: HTTP {response.status_code}: {response.text[:300]}")
    return response.json()


async def _commit_actions(
    client: httpx.AsyncClient, project: str, branch: str, files: dict[str, bytes], *, existing: bool
) -> list[dict[str, str]]:
    """Per-file create/update actions; on an existing branch unchanged files are dropped."""
    actions: list[dict[str, str]] = []
    for path, data in files.items():
        action = "create"
        if existing:
            found = await _get(
                client,
                f"/projects/{project}/repository/files/{quote(path, safe='')}",
                {"ref": branch},
            )
            if found is not None:
                if base64.b64decode(found.get("content", "")) == data:
                    continue
                action = "update"
        actions.append({"action": action, "file_path": path, "content": data.decode()})
    return actions


async def gitlab_merge_request(
    settings: Settings,
    operation: Operation,
    params: dict[str, Any],
    transport: httpx.AsyncBaseTransport | None = None,
) -> dict[str, Any]:
    """Commit on a branch plus a merge request carrying the lifecycle label.

    Re-publishing the same candidate reuses its branch and open merge request: the new
    content is committed on top (nothing when it is identical) and the MR is returned.
    """
    cfg = settings.detection.gitlab
    files = _contents(settings, params["files"])
    branch = _branch(params)
    client, project = _gitlab(settings, transport)
    try:
        existing = await _get(
            client, f"/projects/{project}/repository/branches/{quote(branch, safe='')}"
        )
        actions = await _commit_actions(
            client, project, branch, files, existing=existing is not None
        )
        commit_id: Any
        if existing is None:
            commit = await _post(
                client,
                f"/projects/{project}/repository/commits",
                {
                    "branch": branch,
                    "start_branch": cfg.target_branch,
                    "commit_message": params["title"],
                    "actions": actions,
                },
            )
            commit_id = commit.get("id")
        elif actions:
            commit = await _post(
                client,
                f"/projects/{project}/repository/commits",
                {"branch": branch, "commit_message": params["title"], "actions": actions},
            )
            commit_id = commit.get("id")
        else:
            commit_id = (existing.get("commit") or {}).get("id")
        if existing is not None:
            opened = await _get(
                client,
                f"/projects/{project}/merge_requests",
                {"source_branch": branch, "state": "opened"},
            )
            if opened:
                mr = opened[0]
                return {
                    "commit": commit_id,
                    "merge_request": mr.get("web_url"),
                    "iid": mr.get("iid"),
                    "updated": True,
                }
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
    return {
        "commit": commit_id,
        "merge_request": mr.get("web_url"),
        "iid": mr.get("iid"),
        "updated": existing is not None,
    }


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
    source: str | None = params.get("source")  # requests from before sources: the primary
    if source is None:
        try:
            source = settings.primary_source(operation.environment)
        except KeyError:
            source = None
    writer = create_kibana_rule_writer(settings, source)
    try:
        result: dict[str, Any] = await writer.create_rule(space, rule)
        return result
    finally:
        await writer.aclose()
