"""detection_engineer: finding -> detection_candidate with validated, tested artefacts."""

from __future__ import annotations

import json
import uuid
from collections.abc import Sequence
from typing import Any

from sqlalchemy import select

from ogar.agents import prompts
from ogar.agents.deps import Deps
from ogar.agents.loop import Tool, ToolError, run_agent
from ogar.analytics.query_builder import BuildError, Filter, render_kql
from ogar.analytics.render import with_hint
from ogar.backends.base import QueryLanguage, QueryRequest
from ogar.db.models import QueryLedgerRow
from ogar.detection import artifacts, consistency, quality
from ogar.detection.backtest import ThresholdBacktestError, backtest_query, backtest_threshold
from ogar.detection.models import (
    Backtest,
    Built,
    ElasticRuleSpec,
    SuricataRuleSpec,
    ThresholdRuleSpec,
    Validation,
)
from ogar.detection.suricata import SuricataRunner, SuricataUnavailableError, make_runner
from ogar.domain.models import Actor, Operation, QueryContext, TimeRange
from ogar.evidence import store as evidence
from ogar.graphs import store
from ogar.graphs.kinds import GLOBAL_SCOPE, AlertGroup, DetectionCandidate, ExistingRule, Graph
from ogar.hunt.service import HuntError, short
from ogar.services.query import QueryStatus, SourceError

ENGINEER = Actor(type="agent", id="detection_engineer")
MEDIA = {"toml": "application/toml", "yml": "application/yaml", "rules": "text/plain",
         "md": "text/markdown", "json": "application/json"}  # fmt: skip


class DetectionError(Exception):
    pass


async def _threat(deps: Deps, technique_ids: list[str]) -> list[dict[str, Any]]:
    async with deps.sessions() as session:
        tactics = {
            n.props["shortname"]: {"id": n.props["tactic_id"], "name": n.props["name"]}
            for n in await store.nodes(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="tactic"
            )
        }
        techniques = []
        for tid in technique_ids:
            node = await store.find_node(
                session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique", dedup_key=tid
            )
            if node is None:
                continue
            props = dict(node.props)
            if "." in tid:
                parent = await store.find_node(
                    session, graph=Graph.THREAT, scope=GLOBAL_SCOPE, kind="technique",
                    dedup_key=tid.split(".")[0],
                )  # fmt: skip
                props["parent_name"] = parent.props["name"] if parent else tid.split(".")[0]
            techniques.append(props)
    return artifacts.threat_block(techniques, tactics)


def _evidence_source(rows: Sequence[QueryLedgerRow], in_scope: Sequence[str], primary: str) -> str:
    """The source a finding's evidence came from: where a rule for it has data to match.

    The most frequent source among the SIEM queries behind the finding's observations; a tie
    goes to the primary source when it is one of them, else to the first by name. Evidence
    with no usable source (rows from before sources, Arkime only) falls back to the primary."""
    counts: dict[str, int] = {}
    for row in rows:
        name = row.source
        if name is not None and name in in_scope and row.backend != "arkime":
            counts[name] = counts.get(name, 0) + 1
    if not counts:
        return primary
    best = max(counts.values())
    tied = sorted(name for name, n in counts.items() if n == best)
    return primary if primary in tied else tied[0]


async def _stored_coverage(
    deps: Deps, operation: Operation
) -> tuple[list[quality.RuleCover], list[quality.AlertCover]]:
    """Enabled rules and detection-engine alert groups already stored for the operation."""
    async with deps.sessions() as session:
        rules: list[quality.RuleCover] = []
        for node in await store.nodes(
            session, graph=Graph.ENV, scope=str(operation.id), kind="existing_rule"
        ):
            rule = ExistingRule.model_validate(node.props)
            if rule.enabled:
                rules.append(
                    quality.RuleCover(name=rule.name, technique_ids=tuple(rule.technique_ids))
                )
        alerts: list[quality.AlertCover] = []
        for node in await store.nodes(
            session, graph=Graph.ENV, scope=str(operation.id), kind="alert_group"
        ):
            group = AlertGroup.model_validate(node.props)
            if group.kind != "detection_engine":
                continue
            alerts.append(
                quality.AlertCover(
                    signature=group.signature,
                    entity=group.entity,
                    technique_ids=tuple(group.technique_ids),
                    count=group.count,
                )
            )
    return rules, alerts


async def engineer_detection(
    deps: Deps,
    operation: Operation,
    mission_id: uuid.UUID,
    finding_ref: str,
    *,
    runner: SuricataRunner | None = None,
    kind: str = "auto",
    hint: str | None = None,
    source: str | None = None,
) -> tuple[uuid.UUID, Built]:
    """Run the detection engineer on one finding; store the candidate and return it.

    ``source`` is the connection the rule is written for: the probe, field lookup, backtest and
    the rule's index patterns all use that source and its scope patterns. Default: the source the
    finding's evidence was queried on (see ``_evidence_source``)."""
    operation.require_writable()
    cfg = deps.settings.detection
    runner = runner or make_runner(cfg)
    snapshot = await deps.hunt.snapshot(mission_id)
    finding = next(
        (
            f
            for f in snapshot.of("finding")
            if f.id.hex.startswith(finding_ref.lower().replace("-", ""))
        ),
        None,
    )
    if finding is None:
        known = ", ".join(short(f.id) for f in snapshot.of("finding")) or "(none)"
        raise DetectionError(
            f"finding {finding_ref!r} not found; findings of this mission: {known}"
        )
    fp = finding.props
    observations = [o for o in snapshot.of("observation") if str(o.id) in fp["observation_ids"]]
    async with deps.sessions() as session:
        ledger = {
            str(r.id): r
            for r in (
                await session.execute(
                    select(QueryLedgerRow).where(QueryLedgerRow.mission_id == mission_id)
                )
            ).scalars()
        }
    finding_ledger = [
        ledger[o.props["ledger_id"]] for o in observations if o.props["ledger_id"] in ledger
    ]
    try:
        in_scope = deps.query.sources_for(operation)
        source_name = source or _evidence_source(
            finding_ledger, in_scope, deps.query.primary_of(operation)
        )
        if source_name not in in_scope:
            raise SourceError(
                f"source {source_name!r} is not in the operation scope "
                f"(in scope: {', '.join(in_scope)})"
            )
        targets = deps.query.targets_for(operation, source_name)
    except SourceError as exc:
        raise DetectionError(str(exc)) from exc
    # remote clusters of the targets where discovery saw ES|QL refused: rules must be EQL there
    blocked = await deps.events.blocked_clusters(operation, source_name, targets)
    scope = operation.scope
    ctx = QueryContext(operation=operation, actor=ENGINEER, mission_id=mission_id)
    pcap_refs = [
        ref["pcap_evidence_ref"]
        for o in observations
        for ref in o.props.get("net_session_refs", [])
        if ref.get("pcap_evidence_ref")
    ]
    pcap_sessions = sum(
        1
        for o in observations
        for ref in o.props.get("net_session_refs", [])
        if pcap_refs and ref.get("pcap_evidence_ref") == pcap_refs[0]
    )
    uid = uuid.uuid4().hex
    sid = cfg.suricata_sid_base + int(uid[:6], 16) % 900_000
    sigma_feedback_given = False  # the model gets ONE retry on an inconsistent Sigma
    quality_told = False  # and ONE retry when a quality gate can still be fixed
    rule_covers, alert_covers = await _stored_coverage(deps, operation)

    def _apply_quality(
        validation: Validation,
        *,
        description: str,
        query: str,
        language: str,
        techniques: list[str],
        entities: list[str],
        variants: list[str],
        extra_fields: list[str] | None = None,
    ) -> None:
        nonlocal quality_told
        problems: list[str] = []
        if language == "esql":
            problems.extend(quality.dedup_problems(query))
            note = quality.dedup_note(query)
            if note is not None:
                validation.notes.append(note)
        problems.extend(
            quality.description_problems(description, query, language, extra_fields or ())
        )
        if problems and not quality_told:
            quality_told = True
            raise ToolError(
                "quality gates failed: "
                + "; ".join(problems)
                + ". Make the description and the query agree. A non-aggregating ES|QL rule "
                "needs FROM <index> METADATA _id, _index, _version and those fields kept. "
                "Then call the tool again."
            )
        if problems:
            validation.errors.extend(problems)
            validation.ok = False
        checks, notes = quality.overlap(techniques, entities, rule_covers, alert_covers)
        validation.checks.extend(checks)
        validation.notes.extend(notes)
        validation.checks.append(f"evasion variants listed: {len(variants)}")

    built: list[Built] = []
    specs: list[ElasticRuleSpec | SuricataRuleSpec | ThresholdRuleSpec] = []

    async def check_techniques(ids: list[str]) -> list[str]:
        try:
            async with deps.sessions() as session:
                return await deps.hunt._check_techniques(session, ids)
        except HuntError as exc:
            raise ToolError(str(exc)) from exc

    async def _sigma_problems(args: ElasticRuleSpec, converted: str) -> list[str]:
        assert args.sigma is not None
        try:
            known: set[str] | None = set(await deps.query.fields_for(operation, source_name))
        except Exception:  # field_caps unavailable: the other checks still run
            known = None
        sources = (await deps.env_overview(operation)).sources
        return consistency.check_sigma(
            args.sigma, converted=converted, language=args.language, query=args.query,
            known_fields=known, sources=sources,
        )  # fmt: skip

    async def propose_elastic(args: ElasticRuleSpec) -> str:
        nonlocal sigma_feedback_given
        if blocked and args.language == "esql":
            raise ToolError(_esql_refusal(blocked, targets))
        techniques = await check_techniques(args.technique_ids)
        language = QueryLanguage(args.language)
        probe = await deps.query.run(
            ctx,
            language=language,
            text=args.query,
            target=",".join(targets) if language is QueryLanguage.EQL else None,
            max_rows=1,
            source=source_name,
        )
        if not probe.ok:
            raise ToolError(
                f"the query was rejected ({probe.status.value}): {probe.reason}"
                f"{with_hint(probe.hint)}"
            )
        validation = Validation(
            ok=True, checks=[f"{args.language} query accepted by the SIEM dry-run"]
        )
        sigma_text = None
        if args.sigma is not None:
            sigma_text = artifacts.sigma_yaml(
                args.sigma, title=args.name, description=args.description,
                technique_ids=techniques, level=args.severity,
            )  # fmt: skip
            ok, detail = artifacts.validate_sigma(sigma_text)
            if not ok:
                validation.skipped.append(f"sigma dropped (invalid: {detail[:200]})")
                sigma_text = None
            else:
                problems = await _sigma_problems(args, detail)
                if not problems:
                    validation.checks.append(
                        f"sigma parsed and converted by pySigma: {detail[:200]}"
                    )
                    validation.checks.append(
                        "sigma consistent with the rule (fields, values, logsource)"
                    )
                elif not sigma_feedback_given:
                    sigma_feedback_given = True
                    raise ToolError(
                        "the rule query is valid, but its Sigma twin is inconsistent with it: "
                        + "; ".join(problems)
                        + ". Fix the `sigma` block (same literal conditions as the query, "
                        "logsource matching the dataset, ECS field names) or omit it, and call "
                        "the tool again."
                    )
                else:
                    validation.skipped.append(
                        "sigma: dropped, inconsistent with the rule: " + "; ".join(problems)[:400]
                    )
                    sigma_text = None
        backtest = await backtest_query(
            deps.query, ctx, language=language, text=args.query, entities=fp["entities"],
            days=cfg.backtest_days, source=source_name,
        )  # fmt: skip
        if backtest.note and "rejected" in backtest.note:
            raise ToolError(backtest.note)
        if not backtest.fires_on_attack:
            raise ToolError(
                f"backtest: the rule returned {backtest.total_hits} hit(s) but none of them "
                f"involves the finding's entities ({', '.join(fp['entities'])}). It does not "
                "detect the activity found. Adjust the conditions and call again."
            )
        _apply_quality(
            validation, description=args.description, query=args.query, language=args.language,
            techniques=techniques, entities=fp["entities"], variants=args.evasion_variants,
        )  # fmt: skip
        slug = artifacts.slugify(args.name)
        pivots = await _pivots(deps, operation, args.query, language, source_name, targets)
        guide = artifacts.triage_guide(
            title=args.name, description=args.description, technique_ids=techniques,
            triage_steps=args.triage_steps, false_positives=args.false_positives,
            evasion_variants=args.evasion_variants, pivots=pivots,
            evidence=_evidence_lines(observations, ledger), language=deps.settings.language,
        )  # fmt: skip
        rule = artifacts.kibana_rule(
            args.model_copy(update={"technique_ids": techniques}),
            rule_id=str(uuid.UUID(uid)),
            index_patterns=targets,
            threat=await _threat(deps, techniques),
            note=guide,
        )
        files = {
            f"rules/{slug}.toml": artifacts.rule_toml(rule),
            f"triage/{slug}.md": guide,
            f"tests/{slug}.backtest.json": backtest.model_dump_json(indent=2),
        }
        if sigma_text:
            files[f"sigma/{slug}.yml"] = sigma_text
        built.append(
            Built(
                kind="elastic",
                slug=slug,
                files=files,
                kibana_rule=rule,
                validation=validation,
                backtest=backtest,
            )
        )
        specs.append(args)
        return f"accepted: backtest {backtest.total_hits} hit(s), {backtest.other_hits} unrelated"

    async def propose_threshold(args: ThresholdRuleSpec) -> str:
        techniques = await check_techniques(args.technique_ids)
        try:
            known = await deps.query.fields_for(operation, source_name)
            kql = render_kql(
                args.dataset,
                [Filter(field=f.field, op=f.op, values=f.values) for f in args.filters],
                known,
            )
            backtest = await backtest_threshold(
                deps.events, deps.query, ctx, args, entities=fp["entities"],
                days=cfg.backtest_days, source=source_name, targets=targets, fields=known,
            )  # fmt: skip
        except (BuildError, ThresholdBacktestError, SourceError) as exc:
            raise ToolError(str(exc)) from exc
        if not backtest.fires_on_attack:
            raise ToolError(
                f"backtest: {backtest.total_hits} (day, group) pair(s) reached the threshold "
                "but none of them involves the finding's entities "
                f"({', '.join(fp['entities'])}). The rule does not detect the activity found. "
                "Adjust min_count, distinct_at_least, the filters or group_by (a group_by field "
                "must carry the entity, e.g. source.ip) and call again."
            )
        validation = Validation(
            ok=True,
            checks=[
                "KQL written by the program from structured filters; fields and types checked",
                f"backtest on {len(backtest.by_day)} day(s): grouped query per day, "
                "threshold applied by the program",
            ],
            skipped=["sigma: not generated for threshold rules"],
        )
        if args.window_minutes < 1440:
            validation.notes.append(
                "the backtest counts per 24-hour day of the window while the rule counts within "
                f"{args.window_minutes} minutes: a group that reaches the threshold only across "
                "a whole day will not fire"
            )
        _apply_quality(
            validation, description=args.description, query=kql, language="kql",
            techniques=techniques, entities=fp["entities"], variants=args.evasion_variants,
            extra_fields=[item.field for item in args.filters],
        )  # fmt: skip
        slug = artifacts.slugify(args.name)
        pivots = await _pivots(deps, operation, kql, QueryLanguage.DSL, source_name, targets)
        guide = artifacts.triage_guide(
            title=args.name, description=args.description, technique_ids=techniques,
            triage_steps=args.triage_steps, false_positives=args.false_positives,
            evasion_variants=args.evasion_variants, pivots=pivots,
            evidence=_evidence_lines(observations, ledger), language=deps.settings.language,
        )  # fmt: skip
        rule = artifacts.kibana_threshold_rule(
            args,
            kql=kql,
            rule_id=str(uuid.UUID(uid)),
            index_patterns=targets,
            threat=await _threat(deps, techniques),
            note=guide,
        )
        files = {
            f"rules/{slug}.toml": artifacts.rule_toml(rule),
            f"triage/{slug}.md": guide,
            f"tests/{slug}.backtest.json": backtest.model_dump_json(indent=2),
        }
        built.append(
            Built(
                kind="elastic",
                slug=slug,
                files=files,
                kibana_rule=rule,
                validation=validation,
                backtest=backtest,
            )
        )
        specs.append(args)
        return (
            f"accepted: backtest {backtest.total_hits} (day, group) hit(s), "
            f"{backtest.other_hits} unrelated"
        )

    async def propose_suricata(args: SuricataRuleSpec) -> str:
        techniques = await check_techniques(args.technique_ids)
        rule, problems = artifacts.normalise_suricata(args, sid)
        if problems:
            raise ToolError("; ".join(problems))
        scoped = consistency.check_suricata_scope(rule, args.scope, deps.settings.language)
        if scoped.problems:
            raise ToolError("; ".join(scoped.problems))
        validation = Validation(ok=True, checks=["rule structure, action=alert, sid/rev assigned"])
        validation.checks.append(f"header matches declared scope '{args.scope}'")
        description = f"{args.description.strip()} {scoped.sentence}.".strip()
        backtest = Backtest(
            window_from=scope.time_from.isoformat(), window_to=scope.time_to.isoformat()
        )
        if runner is None:
            validation.skipped.append("suricata -T not run (detection.suricata_mode is none)")
            backtest.note = "no PCAP replay: Suricata runner not configured"
        else:
            try:
                ok, detail = await runner.test_rule(rule)
                if not ok:
                    raise ToolError(f"suricata -T rejected the rule: {detail[:600]}")
                validation.checks.append("suricata -T passed")
                if pcap_refs:
                    hits = await runner.replay(rule, deps.query.load_blob(pcap_refs[0]), sid)
                    backtest.total_hits = backtest.hits_on_finding_entities = hits
                    backtest.fires_on_attack = hits > 0
                    if hits == 0:
                        raise ToolError(
                            "PCAP replay: the rule did not alert on the captured attack traffic. "
                            "Loosen or correct the match and call again."
                        )
                    validation.checks.append(f"replay of attack PCAP: {hits} alert(s)")
                    known = max((r.hit_count or 0 for r in finding_ledger), default=0) or None
                    backtest.known_events = known
                    note = consistency.low_recall_note(hits, known, pcap_sessions)
                    if note:
                        validation.notes.append(note)
                        description += f" {note}"
                else:
                    validation.skipped.append("no PCAP evidence attached to this finding")
                if cfg.baseline_pcap and cfg.baseline_pcap.exists():
                    quiet = await runner.replay(rule, cfg.baseline_pcap.read_bytes(), sid)
                    backtest.other_hits = quiet
                    backtest.quiet_on_baseline = quiet == 0
                    validation.checks.append(f"replay of baseline PCAP: {quiet} alert(s)")
                else:
                    validation.skipped.append("no baseline PCAP configured")
            except SuricataUnavailableError as exc:
                validation.skipped.append(f"suricata not available: {exc}")
        _apply_quality(
            validation, description=args.description, query=rule, language="suricata",
            techniques=techniques, entities=fp["entities"], variants=args.evasion_variants,
        )  # fmt: skip
        slug = artifacts.slugify(args.name)
        guide = artifacts.triage_guide(
            title=args.name, description=description, technique_ids=techniques,
            triage_steps=args.triage_steps, false_positives=args.false_positives,
            evasion_variants=args.evasion_variants,
            pivots=[("Arkime", f"tags == ogar-mission-{mission_id.hex[:8]} / sid {sid}")],
            evidence=_evidence_lines(observations, ledger), language=deps.settings.language,
        )  # fmt: skip
        files = {
            f"suricata/{slug}.rules": f"# {' '.join(description.split())}\n{rule}\n",
            f"triage/{slug}.md": guide,
            f"tests/{slug}.backtest.json": backtest.model_dump_json(indent=2),
        }
        built.append(
            Built(kind="suricata", slug=slug, files=files, validation=validation, backtest=backtest)
        )
        specs.append(args)
        return "accepted"

    template = (
        f"FROM {', '.join(targets)} METADATA _id, _index, _version"
        ' | WHERE event.dataset == "<dataset>" AND <conditions>'
        " | KEEP _id, _index, _version, @timestamp, host.name, <fields>"
    )
    source_lines: list[str] = []
    if len(in_scope) > 1:  # single-source prompts stay as they were
        source_lines.append(f"RULE SOURCE: {source_name} (index patterns: {', '.join(targets)})")
    if blocked:
        source_lines.append(_language_line(blocked))
    user = "\n".join(
        [
            f"FINDING [{fp['severity']}]: {fp['title']}",
            fp["description"],
            f"ATT&CK: {', '.join(fp['technique_ids']) or 'none recorded'}",
            f"Entities seen: {', '.join(fp['entities'])}",
            "EVIDENCE (observation, then the query that showed it):",
            *[
                f"- {o.props['text']}\n  query: "
                f"{' '.join(ledger[o.props['ledger_id']].query_text.split()) if o.props['ledger_id'] in ledger else '?'}"
                for o in observations
            ],
            f"PCAP evidence available: {'yes' if pcap_refs else 'no'}",
            *source_lines,
            *([] if blocked else [f"QUERY TEMPLATE: {template}"]),
            *([f"ANALYST HINT: {hint}"] if hint else []),
            (await deps.env_overview(operation)).render(),
        ]
    )
    system = (
        "\n\n".join(
            [
                prompts.load("detection_engineer"),
                # where ES|QL is refused the rule is EQL: the ES|QL reference would mislead
                prompts.backend_fragment("elastic", ("eql",) if blocked else ("esql",)),
            ]
        )
        + deps.language_directive()
    )
    all_tools = [
        Tool(
            "propose_elastic_rule",
            "Propose an Elastic detection rule.",
            ElasticRuleSpec,
            propose_elastic,
            terminal=True,
        ),
        Tool(
            "propose_threshold_rule",
            "Propose a Kibana threshold rule (count / distinct count per group in a window); "
            "no query text, the program writes it.",
            ThresholdRuleSpec,
            propose_threshold,
            terminal=True,
        ),
        Tool(
            "propose_suricata_rule",
            "Propose a Suricata signature.",
            SuricataRuleSpec,
            propose_suricata,
            terminal=True,
        ),
    ]
    result = await run_agent(
        deps.llm,
        model=deps.settings.llm.model_for("detection_engineer"),
        llm_params=deps.settings.llm.params_for("detection_engineer"),
        system=system,
        user=user,
        tools=[
            t
            for t in all_tools
            if kind == "auto"
            or kind in t.name
            or (kind == "elastic" and t.name == "propose_threshold_rule")
        ],
        max_steps=8,
        context_budget=deps.settings.llm.context_budget,
        recorder=deps.recorder(
            role="detection_engineer", mission_id=mission_id, operation_id=operation.id
        ),
    )
    if not built:
        last = next((s.text for s in reversed(result.steps) if s.kind == "tool"), "no tool call")
        raise DetectionError(
            f"no valid rule was produced ({result.stop_reason}); last answer: {last[:300]}"
        )
    candidate, spec = built[-1], specs[-1]

    refs: dict[str, str] = {}
    async with deps.sessions() as session, session.begin():
        for path, text in candidate.files.items():
            refs[path] = await evidence.register(
                session,
                deps.query.store,
                text.encode(),
                media_type=MEDIA.get(path.rsplit(".", 1)[-1], "text/plain"),
                classification=operation.classification,
            )
        if candidate.kibana_rule is not None:
            refs["kibana_rule.json"] = await evidence.register(
                session,
                deps.query.store,
                json.dumps(candidate.kibana_rule, indent=2, sort_keys=True).encode(),
                media_type="application/json",
                classification=operation.classification,
            )
        node_id = await store.upsert_node(
            session,
            graph=Graph.HUNT,
            scope=str(mission_id),
            kind="detection_candidate",
            props=DetectionCandidate(
                uid=uid,
                finding_id=str(finding.id),
                title=spec.name,
                kind=candidate.kind,
                source=source_name,
                technique_ids=fp["technique_ids"],
                status="validated" if candidate.validation.ok else "draft",
                artifact_refs=refs,
                validation=candidate.validation.model_dump(),
                backtest=candidate.backtest.model_dump(),
            ),
            classification=operation.classification,
            actor=ENGINEER,
            mission_id=mission_id,
        )
        await store.upsert_edges(session, [(finding.id, node_id, "promotes_to")], actor=ENGINEER)
    return node_id, candidate.model_copy(update={"source": source_name})


def _evidence_lines(observations: list[Any], ledger: dict[str, QueryLedgerRow]) -> list[str]:
    lines: list[str] = []
    seen: set[str] = set()
    for obs in observations:
        row = ledger.get(obs.props["ledger_id"])
        lines.append(f"{obs.props['text']} (sha256 `{obs.props['evidence_ref']}`)")
        if row is not None:
            lines.append(f"  `{' '.join(row.query_text.split())}`")
        for ref in obs.props.get("net_session_refs", []):
            if ref.get("deep_link") and ref["deep_link"] not in seen:
                seen.add(ref["deep_link"])
                lines.append(f"  Arkime: {ref['deep_link']}")
    return lines


def _language_line(blocked: list[str]) -> str:
    """One line for the engineer's prompt: ES|QL cannot run on these remote clusters."""
    return (
        "RULE LANGUAGE: write the rule in EQL (language=eql). ES|QL cross-cluster search is "
        f"blocked by licence on {', '.join(blocked)}, which this rule's index patterns include; "
        "an ES|QL rule is rejected. Rules that COUNT (many events or distinct values per source "
        "in a window) must use propose_threshold_rule; sequences use EQL."
    )


def _esql_refusal(blocked: list[str], targets: list[str]) -> str:
    return (
        f"an ES|QL rule cannot run on this source: its index patterns ({', '.join(targets)}) "
        f"include remote cluster(s) {', '.join(blocked)} where ES|QL cross-cluster search is "
        "blocked by the licence (Kibana ES|QL rules hit the same wall). Write the rule in EQL "
        "(language=eql), which works across clusters, and call the tool again."
    )


async def _pivots(
    deps: Deps,
    operation: Operation,
    query: str,
    language: QueryLanguage,
    source_name: str,
    targets: list[str],
) -> list[tuple[str, str]]:
    scope = operation.scope
    source = ", ".join(targets)
    window = TimeRange(start=scope.time_from, end=scope.time_to)
    pivots: list[tuple[str, str]] = []
    templates = [
        ("Alert context (rule query)", query if language is QueryLanguage.ESQL else None),
        (
            "Host timeline",
            f'FROM {source} | WHERE host.name == "<host>" | SORT @timestamp ASC | LIMIT 200',
        ),
        (
            "Same flow everywhere",
            f'FROM {source} | WHERE network.community_id == "<community_id>" | SORT @timestamp ASC',
        ),
    ]
    for label, text in templates:
        if text is None:
            continue
        link = deps.query.deep_link_for(
            QueryRequest(language=QueryLanguage.ESQL, text=text, time_range=window),
            source_name,
        )
        pivots.append(
            (label, f"`{' '.join(text.split())}`" + (f" — [Kibana]({link})" if link else ""))
        )
    return pivots


__all__ = ["DetectionError", "QueryStatus", "engineer_detection"]
