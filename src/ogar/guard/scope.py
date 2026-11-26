"""Operation scope checks. Pure functions; the guard pipeline turns failures into rejections."""

from __future__ import annotations

import re
from functools import lru_cache

from ogar.domain.models import Scope, TimeRange


class ScopeViolation(Exception):
    pass


@lru_cache(maxsize=1024)
def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile("".join(".*" if ch == "*" else re.escape(ch) for ch in pattern) + r"\Z")


def _split_cluster(expr: str) -> tuple[str | None, str]:
    cluster, sep, index = expr.partition(":")
    return (cluster, index) if sep else (None, expr)


def target_allowed(target: str, allowed_patterns: list[str]) -> bool:
    """True when every index ``target`` can resolve to is covered by an allowed pattern.

    ``target`` may itself contain wildcards. It is matched as a *literal string* against each
    allowed pattern, so its own ``*`` can only sit where the allowed pattern also has a ``*``:
    ``logs-zeek-*`` is inside ``logs-*``, while ``logs-*`` is not inside ``logs-zeek-*``.
    Remote (``cluster:index``) targets only match allowed patterns that name a cluster.
    """
    t_cluster, t_index = _split_cluster(target)
    for pattern in allowed_patterns:
        p_cluster, p_index = _split_cluster(pattern)
        if (t_cluster is None) != (p_cluster is None):
            continue
        if (
            t_cluster is not None
            and p_cluster is not None
            and not _compile(p_cluster).match(t_cluster)
        ):
            continue
        if _compile(p_index).match(t_index):
            return True
    return False


def cluster_in_scope(alias: str, allowed_patterns: list[str]) -> bool:
    """True when some allowed ``cluster:index`` pattern names a cluster matching ``alias``."""
    for pattern in allowed_patterns:
        cluster, _ = _split_cluster(pattern)
        if cluster is not None and _compile(cluster).match(alias):
            return True
    return False


def check_targets(
    targets: list[str], scope: Scope, source: str | None = None, primary: str | None = None
) -> None:
    """Every target must be inside the scope patterns of ``source`` (None = the primary one)."""
    if not targets:
        raise ScopeViolation("query names no index target")
    allowed = scope.patterns_for(source, primary)
    where = f" on source {source!r}" if source is not None and source != primary else ""
    if not allowed:
        raise ScopeViolation(f"the operation scope has no index patterns for source {source!r}")
    for target in targets:
        if target.startswith("-"):
            continue  # exclusions only narrow the result
        if not target_allowed(target, allowed):
            raise ScopeViolation(
                f"index target {target!r} is outside the operation scope{where} "
                f"(allowed: {', '.join(allowed)})"
            )


def check_time_range(time_range: TimeRange, scope: Scope) -> None:
    if time_range.start < scope.time_from or time_range.end > scope.time_to:
        raise ScopeViolation(
            f"time range {time_range.start.isoformat()} .. {time_range.end.isoformat()} is "
            f"outside the operation window {scope.time_from.isoformat()} .. "
            f"{scope.time_to.isoformat()}"
        )
