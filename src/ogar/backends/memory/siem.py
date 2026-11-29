"""In-memory SIEM backend for tests and offline demos.

Understands a deliberately tiny ES|QL subset::

    FROM <patterns> | WHERE a == "x" AND b != 3 | KEEP a, b | STATS n = COUNT(*) BY a
                    | SORT a [DESC] | LIMIT 10

Documents are flat dicts keyed by dotted ECS field names.
"""

from __future__ import annotations

import fnmatch
import ipaddress
from datetime import datetime
from typing import Any

from ogar.backends.base import (
    DATASET_SAMPLE_SIZE,
    LOCAL_CLUSTER,
    MAX_SAMPLED_DATASETS,
    BackendError,
    Capabilities,
    ClusterResult,
    ClusterStatus,
    Column,
    DatasetInfo,
    DiscoveryReport,
    FieldInfo,
    QueryLanguage,
    QueryRequest,
    QueryResult,
    RemoteClusterInfo,
    RuleInfo,
    StreamInfo,
    ValidationResult,
    flatten_source_paths,
    select_dataset_fields,
    split_cluster,
)
from ogar.backends.warnings import WarningCode, register_pattern
from ogar.domain.models import TimeRange
from ogar.guard import esql_inspect
from ogar.guard.esql_inspect import Command, Token
from ogar.guard.scope import cluster_in_scope, target_allowed

Doc = dict[str, Any]

register_pattern(
    WarningCode.ROWS_DROPPED, r"evaluation of \[(?P<expr>.*)\] failed, treating result as null"
)


def _match_value(cell: Any, wanted: Any) -> bool:
    """Equality as a term query sees it; a CIDR literal matches the addresses inside it."""
    if isinstance(wanted, str) and "/" in wanted and isinstance(cell, str):
        try:
            return ipaddress.ip_address(cell) in ipaddress.ip_network(wanted, strict=False)
        except ValueError:
            pass
    if isinstance(cell, bool) or isinstance(wanted, bool):
        return str(cell).lower() == str(wanted).lower()
    return bool(cell == wanted) or str(cell) == str(wanted)


class _Invalid(Exception):
    pass


def _type_of(value: Any) -> str:
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, int):
        return "long"
    if isinstance(value, float):
        return "double"
    return "keyword"


def _metadata_fields(tokens: tuple[Token, ...]) -> set[str]:
    """Names listed after METADATA on the source command, until the list ends."""
    names: set[str] = set()
    seen = False
    for tok in tokens:
        if tok.kind == "ident" and tok.text.upper() == "METADATA":
            seen = True
            continue
        if not seen:
            continue
        if tok.kind == "op" and tok.text == ",":
            continue
        if tok.text.startswith("_"):
            names.add(tok.text)
            continue
        break
    return names


def _literal(tok: Token) -> Any:
    if tok.kind == "string":
        return tok.text[1:-1]
    if tok.kind == "number":
        return float(tok.text) if "." in tok.text else int(tok.text)
    if tok.kind == "ident" and tok.text.lower() in ("true", "false"):
        return tok.text.lower() == "true"
    raise _Invalid(f"expected a literal, got {tok.text!r}")


def _ts(doc: Doc) -> datetime | None:
    raw = doc.get("@timestamp")
    if isinstance(raw, datetime):
        return raw
    if isinstance(raw, str):
        return datetime.fromisoformat(raw.replace("Z", "+00:00"))
    return None


class MemorySiemBackend:
    name = "memory"

    def __init__(
        self,
        indices: dict[str, list[Doc]] | None = None,
        rules: list[RuleInfo] | None = None,
        remotes: list[RemoteClusterInfo] | None = None,
    ) -> None:
        #: remote indices are stored under ``alias:index`` keys (cross-cluster naming)
        self.indices: dict[str, list[Doc]] = indices or {}
        self.rules: list[RuleInfo] = rules or []
        #: fixture for the cross-cluster concept; a remote with ``connected=False`` answers
        #: nothing (skipped when ``skip_unavailable`` is not False, a hard error otherwise)
        self.remotes: list[RemoteClusterInfo] = remotes or []
        #: tests can force a cluster's reported status (e.g. "partial")
        self.cluster_status: dict[str, ClusterStatus] = {}
        #: aliases for which ES|QL across clusters is refused (as on a Basic licence)
        self.esql_blocked_remotes: set[str] = set()
        self.executed: list[QueryRequest] = []
        #: test hook: warnings attached to every executed result (as an engine would report them)
        self.warnings: list[str] = []

    def warn_rows_dropped(self, expr: str = 'event.action == "start"') -> None:
        """Make every following result carry the warning a real engine gives when a comparison
        on a multi-valued field silently drops rows."""
        self.warnings.append(f"evaluation of [{expr}] failed, treating result as null.")

    # ------------------------------------------------------------------ helpers

    def _unavailable(self, alias: str) -> bool:
        return any(r.alias == alias and not r.connected for r in self.remotes)

    def _resolve(self, patterns: list[str]) -> list[str]:
        include = [p for p in patterns if not p.startswith("-")]
        exclude = [p[1:] for p in patterns if p.startswith("-")]
        return sorted(
            name
            for name in self.indices
            if target_allowed(name, include)
            and not target_allowed(name, exclude)
            and not self._unavailable(split_cluster(name)[0])
        )

    def _cluster_results(self, patterns: list[str]) -> list[ClusterResult]:
        """What Elasticsearch would report in ``_clusters`` for these targets ([] = local only)."""
        remote_patterns = [p.partition(":")[0] for p in patterns if ":" in p and p[:1] != "-"]
        if not remote_patterns:
            return []
        out: list[ClusterResult] = []
        if any(":" not in p and p[:1] != "-" for p in patterns):
            out.append(ClusterResult(alias=LOCAL_CLUSTER, status="successful"))
        known = {r.alias for r in self.remotes} | {
            split_cluster(n)[0] for n in self.indices if ":" in n
        }
        for alias in sorted(known):
            if not cluster_in_scope(alias, [f"{p}:*" for p in remote_patterns]):
                continue
            if self._unavailable(alias):
                skip = next(r.skip_unavailable for r in self.remotes if r.alias == alias)
                if skip is False:
                    raise BackendError(f"Unable to connect to [{alias}]")
                out.append(
                    ClusterResult(
                        alias=alias, status="skipped", reason=f"Unable to connect to [{alias}]"
                    )
                )
            else:
                out.append(
                    ClusterResult(alias=alias, status=self.cluster_status.get(alias, "successful"))
                )
        return out

    def _docs(self, patterns: list[str], time_range: TimeRange | None) -> list[tuple[str, Doc]]:
        out: list[tuple[str, Doc]] = []
        for name in self._resolve(patterns):
            for doc in self.indices[name]:
                ts = _ts(doc)
                if time_range and ts and not (time_range.start <= ts < time_range.end):
                    continue
                out.append((name, doc))
        return out

    def _known_fields(self, patterns: list[str]) -> dict[str, FieldInfo]:
        types: dict[str, set[str]] = {}
        for _, doc in self._docs(patterns, None):
            for key, value in doc.items():
                kind = "date" if key == "@timestamp" else _type_of(value)
                types.setdefault(key, set()).add(kind)
        return {k: FieldInfo(name=k, types=tuple(sorted(v))) for k, v in sorted(types.items())}

    # ------------------------------------------------------------------ protocol

    async def capabilities(self) -> Capabilities:
        return Capabilities(
            backend=self.name,
            version="0",
            languages=(QueryLanguage.ESQL,),
            dry_run=True,
            rules_read=True,
        )

    async def discover(self, patterns: list[str], time_range: TimeRange) -> DiscoveryReport:
        streams = [StreamInfo(name=n, kind="index") for n in self._resolve(patterns)]
        buckets: dict[str, DatasetInfo] = {}
        hosts: dict[str, set[str]] = {}
        host_ips: dict[str, list[str]] = {}
        docs = self._docs(patterns, time_range)
        for index, doc in docs:
            dataset = str(doc.get("event.dataset", "(none)"))
            info = buckets.setdefault(dataset, DatasetInfo(dataset=dataset))
            info.doc_count += 1
            info.module = info.module or doc.get("event.module")
            for attr, key in (
                ("observer_types", "observer.type"),
                ("observer_vendors", "observer.vendor"),
                ("observer_names", "observer.name"),
                ("host_os_types", "host.os.type"),
            ):
                value = doc.get(key)
                if value is not None and value not in getattr(info, attr):
                    getattr(info, attr).append(str(value))
            if doc.get("host.name"):
                hosts.setdefault(dataset, set()).add(str(doc["host.name"]))
                raw_ips = doc.get("host.ip") or []
                for ip in raw_ips if isinstance(raw_ips, list) else [raw_ips]:
                    seen_ips = host_ips.setdefault(str(doc["host.name"]), [])
                    if str(ip) not in seen_ips:
                        seen_ips.append(str(ip))
            if index not in info.indices:
                info.indices.append(index)
            cluster = split_cluster(index)[0]
            info.clusters[cluster] = info.clusters.get(cluster, 0) + 1
            observer = doc.get("observer.name")
            if observer is not None:
                names = info.cluster_observers.setdefault(cluster, [])
                if str(observer) not in names:
                    names.append(str(observer))
            if doc.get("network.community_id"):
                info.community_id_count += 1
            for ns in ("zeek", "suricata"):
                if ns not in info.namespaces and any(k.startswith(ns + ".") for k in doc):
                    info.namespaces.append(ns)
        known = set(self._known_fields(patterns))
        for info in sorted(buckets.values(), key=lambda d: -d.doc_count)[:MAX_SAMPLED_DATASETS]:
            sample = sorted(
                (d for _, d in docs if str(d.get("event.dataset", "(none)")) == info.dataset),
                key=lambda d: str(d.get("@timestamp", "")),
                reverse=True,
            )[:DATASET_SAMPLE_SIZE]
            paths: set[str] = set()
            for doc in sample:
                paths |= flatten_source_paths(doc)
            info.fields = select_dataset_fields(paths, known)
        for dataset, host_set in hosts.items():
            buckets[dataset].host_names = sorted(host_set)[:2000]
            buckets[dataset].host_count = len(host_set)
        return DiscoveryReport(
            streams=streams,
            datasets=sorted(buckets.values(), key=lambda d: d.dataset),
            host_ips=host_ips,
        )

    async def remote_clusters(self) -> list[RemoteClusterInfo]:
        return list(self.remotes)

    async def field_caps(self, patterns: list[str]) -> dict[str, FieldInfo]:
        return self._known_fields(patterns)

    async def validate(self, request: QueryRequest) -> ValidationResult:
        try:
            self._run(request, dry=True)
        except (_Invalid, esql_inspect.EsqlSyntaxError) as exc:
            return ValidationResult(ok=False, error=str(exc))
        return ValidationResult(ok=True)

    async def execute(self, request: QueryRequest) -> QueryResult:
        self.executed.append(request)
        try:
            return self._run(request, dry=False)
        except (_Invalid, esql_inspect.EsqlSyntaxError) as exc:
            raise BackendError(str(exc)) from exc

    async def list_rules(self) -> list[RuleInfo]:
        return list(self.rules)

    def deep_link(self, request: QueryRequest) -> str | None:
        return None

    async def aclose(self) -> None:
        return None

    # ------------------------------------------------------------------ mini engine

    def _run(self, request: QueryRequest, *, dry: bool) -> QueryResult:
        if request.language is not QueryLanguage.ESQL:
            raise _Invalid(f"language {request.language.value} not supported")
        info = esql_inspect.inspect(request.text)
        if info.commands[0].name != "FROM":
            raise _Invalid("query must start with FROM")
        patterns = info.targets
        blocked = sorted(
            {split_cluster(p)[0] for p in patterns if ":" in p} & self.esql_blocked_remotes
        )
        if blocked:
            raise _Invalid(
                "A valid Enterprise license is required to run ES|QL cross-cluster searches. "
                f"License mode is [basic]; remote cluster [{blocked[0]}]"
            )
        known = self._known_fields(patterns)
        # METADATA fields are not index columns. Elasticsearch accepts _id, _index and _version
        # on FROM; the memory double has to as well, or a rule that keeps them for alert dedup
        # dies in the dry-run.
        requested_meta = _metadata_fields(info.commands[0].tokens)
        for name in requested_meta & {"_id", "_index", "_version"}:
            known[name] = FieldInfo(name=name, types=("keyword",))
        rows: list[Doc] = []
        if not dry:
            for i, (name, doc) in enumerate(self._docs(patterns, request.time_range)):
                extra: dict[str, str] = {}
                if "_index" in requested_meta:
                    extra["_index"] = name
                if "_id" in requested_meta:
                    extra["_id"] = f"{name}:{i}"
                if "_version" in requested_meta:
                    extra["_version"] = "1"
                rows.append({**doc, **extra} if extra else doc)
        columns: list[str] | None = None
        available = set(known)

        def need(name: str) -> str:
            if name not in available:
                raise _Invalid(f"Unknown column [{name}]")
            return name

        for cmd in info.commands[1:]:
            toks = list(cmd.tokens)
            if cmd.name == "WHERE":
                rows = [d for d in rows if self._where(toks, d, need)]
                self._where(toks, {}, need)  # validate fields even with no rows
            elif cmd.name == "KEEP":
                columns = [need(t.text) for t in toks if t.text != ","]
                available = set(columns)
            elif cmd.name == "LIMIT":
                rows = rows[: int(_literal(toks[0]))]
            elif cmd.name == "SORT":
                key = need(toks[0].text)
                desc = len(toks) > 1 and toks[1].text.upper() == "DESC"
                rows = sorted(rows, key=lambda d: (d.get(key) is None, d.get(key)), reverse=desc)
            elif cmd.name == "STATS":
                rows, columns = self._stats(cmd, rows, need)
                available = set(columns)
            else:
                raise _Invalid(f"command {cmd.name} not supported by the memory backend")

        names = columns if columns is not None else sorted(available)
        truncated = len(rows) > request.max_rows
        rows = rows[: request.max_rows]
        out_cols = [Column(name=n, type=known[n].types[0] if n in known else "long") for n in names]
        return QueryResult(
            columns=out_cols,
            rows=[[d.get(n) for n in names] for d in rows],
            truncated=truncated,
            clusters=self._cluster_results(patterns),
            warnings=[] if dry else list(self.warnings),
        )

    @staticmethod
    def _where(toks: list[Token], doc: Doc, need: Any) -> bool:
        """``field ==|!= literal`` terms combined with AND / OR and parentheses."""
        pos = 0

        def peek() -> str:
            return toks[pos].text.upper() if pos < len(toks) else ""

        def factor() -> bool:
            nonlocal pos
            if peek() == "(":
                pos += 1
                value = expr()
                if peek() != ")":
                    raise _Invalid("unbalanced parentheses in WHERE")
                pos += 1
                return value
            if peek() == "NOT":
                pos += 1
                return not factor()
            if (
                peek() in ("MATCH", "MV_CONTAINS")
                and pos + 5 < len(toks)
                and toks[pos + 1].text == "("
            ):
                # MATCH(field, literal): true when ANY value of the field equals the literal
                name = need(toks[pos + 2].text.strip("`"))
                if toks[pos + 3].text != "," or toks[pos + 5].text != ")":
                    raise _Invalid("memory backend MATCH supports MATCH(field, literal)")
                wanted = _literal(toks[pos + 4])
                pos += 6
                cell = doc.get(name)
                cells = cell if isinstance(cell, list) else [cell]
                return any(c is not None and _match_value(c, wanted) for c in cells)
            texts = [t.text for t in toks[pos : pos + 10]]
            shape = [x.upper() if x.isidentifier() else x for x in texts]
            if shape[:4] == ["TO_LOWER", "(", "MV_CONCAT", "("]:
                # TO_LOWER(MV_CONCAT(field, "sep")) LIKE "pattern": the values joined, lower-cased
                if len(toks) < pos + 11 or toks[pos + 9].text.upper() != "LIKE":
                    raise _Invalid("memory backend supports TO_LOWER(MV_CONCAT(f, sep)) LIKE p")
                name = need(toks[pos + 4].text.strip("`"))
                sep = str(_literal(toks[pos + 6]))
                pattern = str(_literal(toks[pos + 10]))
                pos += 11
                cell = doc.get(name)
                if cell is None:
                    return False
                cells = cell if isinstance(cell, list) else [cell]
                joined = sep.join(str(c) for c in cells).lower()
                return fnmatch.fnmatchcase(joined, pattern)
            if shape[:2] in (["MV_MAX", "("], ["MV_MIN", "("]) and len(toks) >= pos + 6:
                # MV_MAX(field) > x / MV_MIN(field) < x: some value satisfies the comparison
                name = need(toks[pos + 2].text.strip("`"))
                cmp_op = toks[pos + 4].text
                bound = _literal(toks[pos + 5])
                if toks[pos + 3].text != ")" or cmp_op not in (">", ">=", "<", "<="):
                    raise _Invalid("memory backend supports MV_MAX(f) >|>= x and MV_MIN(f) <|<= x")
                pick = max if shape[0] == "MV_MAX" else min
                pos += 6
                cell = doc.get(name)
                if cell is None or cell == []:
                    return False
                value = pick(cell) if isinstance(cell, list) else cell
                try:
                    return bool(
                        {
                            ">": value > bound,
                            ">=": value >= bound,
                            "<": value < bound,
                            "<=": value <= bound,
                        }[cmp_op]
                    )
                except TypeError:
                    return (
                        str(value) > str(bound)
                        if cmp_op in (">", ">=")
                        else str(value) < str(bound)
                    )
            if pos + 2 >= len(toks):
                raise _Invalid("incomplete condition in WHERE")
            name = need(toks[pos].text.strip("`"))
            op = toks[pos + 1].text.upper()
            if op == "IS":
                rest = [t.text.upper() for t in toks[pos + 2 : pos + 4]]
                negated = rest[:1] == ["NOT"]
                if rest[int(negated) : int(negated) + 1] != ["NULL"]:
                    raise _Invalid("expected IS NULL or IS NOT NULL")
                pos += 4 if negated else 3
                return (doc.get(name) is not None) if negated else (doc.get(name) is None)
            if op == "IN":
                if toks[pos + 2].text != "(":
                    raise _Invalid("IN needs a parenthesised list")
                pos += 3
                values = []
                while peek() != ")":
                    if peek() != ",":
                        values.append(_literal(toks[pos]))
                    pos += 1
                    if pos >= len(toks):
                        raise _Invalid("unterminated IN list")
                pos += 1
                return doc.get(name) in values
            if op == "LIKE":
                pattern = str(_literal(toks[pos + 2]))
                pos += 3
                cell = doc.get(name)
                return cell is not None and fnmatch.fnmatchcase(str(cell), pattern)
            if op not in ("==", "!="):
                raise _Invalid("memory backend WHERE supports only ==, !=, IN, LIKE with AND/OR")
            match = doc.get(name) == _literal(toks[pos + 2])
            pos += 3
            return match if op == "==" else not match

        def term() -> bool:
            nonlocal pos
            value = factor()
            while peek() == "AND":
                pos += 1
                value = factor() and value
            return value

        def expr() -> bool:
            nonlocal pos
            value = term()
            while peek() == "OR":
                pos += 1
                value = term() or value
            return value

        result = expr()
        if pos != len(toks):
            raise _Invalid(f"unexpected token {toks[pos].text!r} in WHERE")
        return result

    @staticmethod
    def _stats(cmd: Command, rows: list[Doc], need: Any) -> tuple[list[Doc], list[str]]:
        """``a = COUNT(*), b = MIN(f), c = MAX(f) [BY field]``."""
        texts = [t.text for t in cmd.tokens]
        upper = [t.upper() for t in texts]
        by_fields = (
            [need(t) for t in texts[upper.index("BY") + 1 :] if t != ","] if "BY" in upper else []
        )
        spec = texts[: upper.index("BY")] if "BY" in upper else texts
        aggs: list[tuple[str, str, str | None]] = []
        i = 0
        while i < len(spec):
            if spec[i] == ",":
                i += 1
                continue
            if i + 5 > len(spec) or spec[i + 1] != "=" or spec[i + 3] != "(":
                raise _Invalid("memory backend STATS supports `name = COUNT(*)|MIN(f)|MAX(f)`")
            func, arg = spec[i + 2].upper(), spec[i + 4]
            if func not in ("COUNT", "MIN", "MAX"):
                raise _Invalid(f"aggregate {func} not supported by the memory backend")
            aggs.append((spec[i], func, None if arg == "*" else need(arg)))
            i += 6

        def reduce(group: list[Doc]) -> Doc:
            out: Doc = {}
            for alias, func, arg in aggs:
                values = [d[arg] for d in group if arg and d.get(arg) is not None]
                if func == "COUNT":
                    out[alias] = len(group) if arg is None else len(values)
                else:
                    out[alias] = (min if func == "MIN" else max)(values) if values else None
            return out

        names = [a[0] for a in aggs]
        if not by_fields:
            return [reduce(rows)], names
        groups: dict[tuple[Any, ...], list[Doc]] = {}
        for doc in rows:
            # a multi-valued BY field puts the document into one group per value, like ES|QL
            keys: list[tuple[Any, ...]] = [()]
            for b in by_fields:
                cell = doc.get(b)
                values = (cell or [None]) if isinstance(cell, list) else [cell]
                keys = [(*k, v) for k in keys for v in values]
            for key in keys:
                groups.setdefault(key, []).append(doc)
        ordered = sorted(groups.items(), key=lambda kv: (-len(kv[1]), str(kv[0])))
        return [reduce(group) | dict(zip(by_fields, key, strict=True)) for key, group in ordered], [
            *names,
            *by_fields,
        ]
