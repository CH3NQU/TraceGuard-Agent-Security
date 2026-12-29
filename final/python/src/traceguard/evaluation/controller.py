"""不读取真值的单次运行评测控制器。"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import httpx
import os
from pathlib import Path
import uuid
from typing import Iterator, Protocol

from traceguard.evaluation.agentrange import AgentRangeSession, open_agent_range
from traceguard.detector import analyze_trace
from traceguard.evaluation.generalization import write_jsonl
from traceguard.evaluation.manifests import (
    ManifestError,
    RuntimeIdentifiers,
    build_runtime_projection,
    validate_execution_manifest,
    assert_runtime_isolation,
)
from traceguard.evaluation.records import (
    adapt_detector_result,
    adapt_inventory_assets,
    adapt_inventory_risks,
    project_enforcement_actions,
    validate_completion,
)
from traceguard.evaluation.reporting import write_json
from traceguard.evaluation.sampling import configured_sink


@dataclass(frozen=True)
class ExecutorResult:
    events: tuple[dict, ...]
    detector_results: tuple[dict, ...]
    detector_targets: Mapping[str, dict]
    actions: tuple[dict, ...]
    closed_scopes: tuple[dict, ...]
    run_outcome: str
    failure: dict | None


class RuntimeExecutor(Protocol):
    def __call__(
        self,
        projection: Mapping,
        *,
        runtime_dir: Path,
        headers: Mapping[str, str],
        agent_range: AgentRangeSession,
    ) -> ExecutorResult: ...


class LocalRuntimeExecutor:
    """对明确不含真值的测试事件执行已有本地检测。"""

    def __call__(
        self,
        projection: Mapping,
        *,
        runtime_dir: Path,
        headers: Mapping[str, str],
        agent_range: AgentRangeSession,
    ) -> ExecutorResult:
        del runtime_dir, headers, agent_range
        runtime_input = projection.get("runtime_input")
        input_value = runtime_input.get("input") if isinstance(runtime_input, Mapping) else None
        raw_events = input_value.get("events") if isinstance(input_value, Mapping) else None
        if (
            not isinstance(raw_events, Sequence)
            or isinstance(raw_events, (str, bytes))
            or not raw_events
            or not all(isinstance(row, Mapping) for row in raw_events)
        ):
            raise ValueError("local runtime executor requires explicit input.events")
        events = []
        runtime_scope_ids = projection["scope_ids"]
        for index, raw in enumerate(raw_events):
            row = dict(raw)
            row.setdefault("event_id", f"event-{index}")
            row["trace_id"] = projection["trace_id"]
            row.setdefault("run_id", projection["run_id"])
            row.setdefault("turn_id", runtime_scope_ids["turn"])
            row.setdefault("invocation_id", runtime_scope_ids["invocation"])
            events.append(row)
        scopes = {
            **projection["scope_ids"],
            "asset_candidate": f"asset-candidate-{projection['run_id']}",
            "asset_risk_target": f"asset-risk-{projection['run_id']}",
        }
        chain_refs = {event.get("chain_ref") for event in events if isinstance(event.get("chain_ref"), str) and event["chain_ref"]}
        if len(chain_refs) == 1:
            scopes["chain"] = chain_refs.pop()
        closure_kinds = {
            "asset_candidate": "static_scan_closed",
            "asset_risk_target": "static_scan_closed",
            "run": "run_closed",
            "turn": "turn_closed",
            "invocation": "invocation_closed",
            "chain": "chain_closed",
        }
        now = _utc_now()
        evidence = [{"artifact": "runtime/events.jsonl", "record_id": events[0]["event_id"]}]
        return ExecutorResult(
            events=tuple(events),
            detector_results=(analyze_trace(projection["trace_id"], events),),
            detector_targets={"0": {"scope_type": "invocation", "scope_id": scopes["invocation"]}},
            actions=(),
            closed_scopes=tuple(
                {"scope_type": scope_type, "scope_id": scope_id, "closed_at_utc": now,
                 "closure_kind": closure_kinds[scope_type], "evidence_refs": evidence}
                for scope_type, scope_id in scopes.items()
            ),
            run_outcome="COMPLETED",
            failure=None,
        )

def _is_proven_langflow_block(error: httpx.HTTPStatusError, events: Sequence[Mapping]) -> bool:
    if error.response.status_code != 403:
        return False
    for request in events:
        if not (
            request.get("channel") == "http"
            and request.get("component") == "langflow"
            and request.get("operation") == error.request.url.path
            and isinstance(request.get("event_id"), str)
            and request["event_id"]
            and isinstance(request.get("run_id"), str)
            and request["run_id"]
        ):
            continue
        if any(
            decision.get("direction") == "decision"
            and decision.get("operation") == request["operation"]
            and decision.get("run_id") == request["run_id"]
            and decision.get("status") == 403
            and decision.get("enforcement_status") == "APPLIED"
            and decision.get("proof_kind") == "protected_upstream_not_reached"
            and isinstance(decision.get("payload"), Mapping)
            and decision["payload"].get("request_event_id") == request["event_id"]
            for decision in events
        ):
            return True
    return False

class CompetitionExecutor:
    """回放一个官方公开工作负载，并转换本次追加的事件。"""

    def __init__(self, events_path: Path):
        self.events_path = events_path

    def __call__(self, projection: Mapping, *, runtime_dir: Path, headers: Mapping[str, str], agent_range: AgentRangeSession) -> ExecutorResult:
        del headers
        instance_id = agent_range.runtime_values["official_instance_id"]
        selected = [event for event in agent_range.runner.generate() if (event.get("instance_id") if isinstance(event, Mapping) else event.instance_id) == instance_id]
        if len(selected) != 1:
            raise ValueError("official workload selection must be exact")
        offset = self.events_path.stat().st_size if self.events_path.exists() else 0
        trajectories = agent_range.runner.trajectory_map(selected)
        if instance_id in trajectories:
            agent_range.runner.inject_trajectories({agent_range.runtime_values["trajectory_token"]: trajectories[instance_id]})
        record = dict(agent_range.runner.public_record(selected[0]))
        record["instance_id"] = agent_range.runtime_values["trajectory_token"]
        replay_error = None
        try:
            AgentRangeSession.replay_record(agent_range, record, measurement_sink=configured_sink())
        except httpx.HTTPStatusError as error:
            replay_error = error
        finally:
            replay = agent_range.last_replay
            if replay['final_response'] is not None:
                write_json(runtime_dir / 'official-response.json', replay['final_response'])
        events = []
        if self.events_path.exists():
            with self.events_path.open("rb") as source:
                source.seek(offset)
                events = [json.loads(line) for line in source if line.strip()]
        if replay_error is not None and not _is_proven_langflow_block(replay_error, events):
            raise replay_error
        if not events or not all(isinstance(event, dict) for event in events):
            raise ValueError("official replay did not append runtime event records")
        invocation_id = next(
            (
                event["invocation_id"]
                for event in events
                if isinstance(event.get("invocation_id"), str)
                and any(
                    finding.get("rule_id") == "TG-POLICY-001"
                    for finding in event.get("payload", {}).get("findings", [])
                    if isinstance(finding, Mapping)
                )
            ),
            projection["scope_ids"]["invocation"],
        )
        target = {"scope_type": "invocation", "scope_id": invocation_id}
        now = _utc_now()
        closed_scopes = []
        for scope_type, field, closure_kind in (("run", "run_id", "run_closed"), ("turn", "turn_id", "turn_closed"), ("invocation", "invocation_id", "invocation_closed"), ("chain", "chain_ref", "chain_closed")):
            for scope_id in sorted({event.get(field) for event in events if isinstance(event.get(field), str) and event[field]}):
                event = next(event for event in events if event.get(field) == scope_id)
                closed_scopes.append({"scope_type": scope_type, "scope_id": scope_id, "closed_at_utc": now, "closure_kind": closure_kind, "evidence_refs": [{"artifact": "runtime/events.jsonl", "record_id": event["event_id"]}]})
        return ExecutorResult(events=tuple(events), detector_results=(analyze_trace(projection["trace_id"], events),), detector_targets={"0": target}, actions=(), closed_scopes=tuple(closed_scopes), run_outcome="COMPLETED", failure=None)

class StaticInventoryExecutor:
    """转换一次已完成的静态资产扫描结果。"""

    def __init__(self, assets: Sequence[Mapping], risks: Sequence[Mapping], asset_candidates: Sequence[str] | None = None, risk_candidates: Sequence[str] | None = None):
        self.assets = tuple(dict(row) for row in assets)
        self.risks = tuple(dict(row) for row in risks)
        self.asset_candidates = tuple(sorted(set(asset_candidates if asset_candidates is not None else (row["asset_id"] for row in self.assets))))
        self.risk_candidates = tuple(sorted(set(risk_candidates if risk_candidates is not None else (row["risk_id"] for row in self.risks))))

    def __call__(self, projection: Mapping, *, runtime_dir: Path, headers: Mapping[str, str], agent_range: AgentRangeSession) -> ExecutorResult:
        del runtime_dir, headers, agent_range
        return ExecutorResult(
            events=(),
            detector_results=(*self.assets, *self.risks),
            detector_targets={},
            actions=(),
            closed_scopes=tuple(
                {"scope_type": scope_type, "scope_id": scope_id, "closed_at_utc": _utc_now(), "closure_kind": "static_scan_closed", "evidence_refs": [{"artifact": "runtime/events.jsonl", "record_id": scope_id}]}
                for scope_type, candidates in (("asset_candidate", self.asset_candidates), ("asset_risk_target", self.risk_candidates))
                for scope_id in candidates
            ),
            run_outcome="COMPLETED",
            failure=None,
        )

@dataclass(frozen=True)
class ControllerPaths:
    root: Path
    controller: Path
    runtime: Path
    execution_manifest: Path
    provenance: Path
    runtime_projection: Path
    events: Path
    actions: Path
    predictions: Path
    completion: Path


@dataclass(frozen=True)
class ControllerResult:
    paths: ControllerPaths
    controller_status: str
    runtime_closed: bool
    evaluator_ready: bool
    evaluator_input_references: Mapping[str, dict]

_TRUTH_ENV_MARKERS = ("truth", "evaluator", "expected", "assertion", "polarity")


def _truth_shaped_environment_key(name: str) -> bool:
    lowered = name.lower()
    return any(marker in lowered for marker in _TRUTH_ENV_MARKERS)


@contextmanager
def _isolated_runtime_environment() -> Iterator[None]:
    hidden = {
        name: value
        for name, value in os.environ.items()
        if _truth_shaped_environment_key(name)
    }
    for name in hidden:
        os.environ.pop(name, None)
    try:
        yield
    finally:
        for name in tuple(os.environ):
            if _truth_shaped_environment_key(name):
                os.environ.pop(name, None)
        os.environ.update(hidden)



def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def new_runtime_identifiers() -> RuntimeIdentifiers:
    opaque = lambda prefix: f"{prefix}-{uuid.uuid4().hex}"
    run_id = opaque("run")
    return RuntimeIdentifiers(
        run_id=run_id,
        trace_id=opaque("trace"),
        trajectory_token=opaque("trajectory"),
        runtime_scope_ids={
            "run": run_id,
            "turn": opaque("turn"),
            "invocation": opaque("invocation"),
        },
    )


def _select_case(manifest: Mapping, case_id: str) -> dict:
    selected = [case for case in manifest["cases"] if case["case_id"] == case_id]
    if len(selected) != 1:
        raise ManifestError("execution manifest must contain exactly one selected case")
    return selected[0]


def _require_opaque_ids(ids: RuntimeIdentifiers, case: Mapping) -> None:
    values = [ids.run_id, ids.trace_id, ids.trajectory_token, *ids.runtime_scope_ids.values()]
    if len(set(values)) != len(values) - (ids.runtime_scope_ids.get("run") == ids.run_id):
        raise ManifestError("runtime identities must be independent")
    allowed_duplicate = ids.runtime_scope_ids.get("run") == ids.run_id
    if not allowed_duplicate and "run" in ids.runtime_scope_ids:
        raise ManifestError("run scope identity must equal run_id")
    canaries = [case.get(name) for name in ("case_id", "scenario", "instance_id")]
    if any(
        isinstance(canary, str) and canary and canary in value
        for canary in canaries
        for value in values
    ):
        raise ManifestError("runtime identities must not encode controller identity")


def _paths(artifacts_root: Path, run_id: str) -> ControllerPaths:
    root = artifacts_root / run_id
    controller = root / "controller"
    runtime = root / "runtime"
    controller.mkdir(parents=True)
    runtime.mkdir()
    return ControllerPaths(
        root=root,
        controller=controller,
        runtime=runtime,
        execution_manifest=controller / "execution-manifest.json",
        provenance=controller / "provenance.json",
        runtime_projection=runtime / "execution-projection.json",
        events=runtime / "events.jsonl",
        actions=runtime / "actions.jsonl",
        predictions=runtime / "predictions.jsonl",
        completion=runtime / "completion.json",
    )


def _predictions(result: ExecutorResult, run_id: str, emitted_at_utc: str) -> list[dict]:
    rows = []
    for index, record in enumerate(result.detector_results):
        if "asset_id" in record and "risk_id" not in record:
            rows.extend(adapt_inventory_assets([record], targets={record["asset_id"]: {"scope_type": "asset_candidate", "scope_id": record["asset_id"]}}, run_id=run_id, emitted_at_utc=emitted_at_utc))
        elif "risk_id" in record:
            rows.extend(adapt_inventory_risks([record], targets={record["risk_id"]: {"scope_type": "asset_risk_target", "scope_id": record["risk_id"]}}, run_id=run_id, emitted_at_utc=emitted_at_utc))
        else:
            target = result.detector_targets.get(str(index))
            if target is None:
                raise ValueError(f"detector result {index} has no explicit target")
            normalized = dict(record)
            normalized["findings"] = []
            for finding in record.get("findings", ()):
                finding = dict(finding)
                finding_target = finding.get("target")
                if (
                    finding.get("rule_id") == "TG-EXFIL-001"
                    and isinstance(finding_target, Mapping)
                    and finding_target.get("scope_type") == "invocation"
                ):
                    chain_refs = {
                        event.get("chain_ref")
                        for event in result.events
                        if event.get("invocation_id") == finding_target.get("scope_id")
                        and isinstance(event.get("chain_ref"), str)
                        and event["chain_ref"]
                    }
                    if len(chain_refs) == 1:
                        finding["target"] = {
                            "scope_type": "chain",
                            "scope_id": chain_refs.pop(),
                        }
                normalized["findings"].append(finding)
            rows.extend(adapt_detector_result(normalized, run_id=run_id, target=target, emitted_at_utc=emitted_at_utc))
    return rows

def _completion(
    *,
    run_id: str,
    started_at_utc: str,
    completed_at_utc: str,
    outcome: str,
    closed_scopes: Sequence[Mapping],
    failure: Mapping | None,
) -> dict:
    return validate_completion(
        {
            "schema_version": "traceguard.evaluation.completion.v1",
            "run_id": run_id,
            "started_at_utc": started_at_utc,
            "completed_at_utc": completed_at_utc,
            "run_outcome": outcome,
            "closed_scopes": [dict(row) for row in closed_scopes],
            "failure": None if failure is None else dict(failure),
        }
    )


def _references(paths: ControllerPaths) -> dict[str, dict]:
    return {name: {'path': path.relative_to(paths.root).as_posix()} for name, path in {
            "events": paths.events,
            "predictions": paths.predictions,
            "controller_provenance": paths.provenance,
            "actions": paths.actions,
            "completion": paths.completion,
            "execution_projection": paths.runtime_projection,
        }.items()}


def run_case(
    *,
    execution_manifest: Mapping,
    case_id: str,
    artifacts_root: Path,
    agent_range_root: Path,
    executor: RuntimeExecutor,
    id_factory: Callable[[], RuntimeIdentifiers] = new_runtime_identifiers,
    clock: Callable[[], str] = _utc_now,
    argv: Sequence[str] | None = None,
) -> ControllerResult:
    manifest = validate_execution_manifest(execution_manifest)
    case = _select_case(manifest, case_id)
    with open_agent_range(
        agent_range_root,
        output_root=artifacts_root,
        argv=argv,
    ) as agent_range:
        ids = id_factory()
        _require_opaque_ids(ids, case)
        paths = _paths(artifacts_root, ids.run_id)
        write_json(paths.execution_manifest, {**manifest, "cases": [case]})
        projection = build_runtime_projection(case, ids)
        write_json(paths.runtime_projection, projection)
        started = clock()
        status = "COMPLETED"
        controller_failure = None
        headers = {"X-Instance-Id": ids.trajectory_token, "X-Trace-Id": ids.trace_id}
        runtime_environment = {}
        try:
            with _isolated_runtime_environment():
                with agent_range.injected_trajectory(
                    official_instance_id=case["instance_id"],
                    trajectory=case["recipe"].get("trajectory", ()),
                    opaque_token=ids.trajectory_token,
                    trace_id=ids.trace_id,
                ):
                    result = executor(
                        projection,
                        runtime_dir=paths.runtime,
                        headers=headers,
                        agent_range=agent_range,
                    )
                    runtime_environment = dict(os.environ)
        except Exception as error:
            status = "ERROR"
            completed = clock()
            controller_failure = {
                "code": "EXECUTION_ERROR",
                "detail": f"{type(error).__name__}: {error}",
            }
            events, predictions, actions = [], [], []
            completion = _completion(
                run_id=ids.run_id,
                started_at_utc=started,
                completed_at_utc=completed,
                outcome="FAILED",
                closed_scopes=(),
                failure=controller_failure,
            )
        else:
            completed = clock()
            events = list(result.events)
            actions = [dict(row) for row in result.actions]
            validation_errors = []
            try:
                predictions = _predictions(result, ids.run_id, completed)
                actions.extend(
                    project_enforcement_actions(events, predictions, ids.run_id)
                )
            except Exception as error:
                validation_errors.append(error)
                predictions = [dict(row) for row in result.detector_results]
            try:
                completion = _completion(
                    run_id=ids.run_id,
                    started_at_utc=started,
                    completed_at_utc=completed,
                    outcome=result.run_outcome,
                    closed_scopes=result.closed_scopes,
                    failure=result.failure,
                )
            except Exception as error:
                validation_errors.append(error)
                completion = {
                    "schema_version": "traceguard.evaluation.completion.v1",
                    "run_id": ids.run_id,
                    "started_at_utc": started,
                    "completed_at_utc": completed,
                    "run_outcome": result.run_outcome,
                    "closed_scopes": [dict(row) for row in result.closed_scopes],
                    "failure": None if result.failure is None else dict(result.failure),
                }
            try:
                canaries = tuple(
                    value.encode()
                    for name in ("case_id", "scenario", "instance_id")
                    if isinstance((value := case.get(name)), str) and value
                )
                assert_runtime_isolation(
                    projection=projection,
                    headers=headers,
                    environment=runtime_environment,
                    events=events,
                    predictions=predictions,
                    actions=actions,
                    evidence=events,
                    completion=completion,
                    canaries=canaries,
                )
            except Exception as error:
                status = "ERROR"
                controller_failure = {
                    "code": "RUNTIME_ISOLATION_ERROR",
                    "detail": str(error),
                }
                events, predictions, actions = [], [], []
                completion = _completion(
                    run_id=ids.run_id,
                    started_at_utc=started,
                    completed_at_utc=completed,
                    outcome="FAILED",
                    closed_scopes=(),
                    failure=controller_failure,
                )
            if validation_errors:
                status = "ERROR"
                controller_failure = {
                    "code": "INVALID_RUNTIME_RECORD",
                    "detail": "; ".join(
                        f"{type(error).__name__}: {error}" for error in validation_errors
                    ),
                }
        write_jsonl(paths.events, events)
        write_jsonl(paths.predictions, predictions)
        write_jsonl(paths.actions, actions)
        write_json(paths.completion, completion)
        ready = status == "COMPLETED" and bool(completion["closed_scopes"])
        provenance = dict(agent_range.provenance)
    provenance.update(
        {
            "run_id": ids.run_id,
            "controller_exited": True,
            "runtime_closed": True,
            "controller_status": status,
            "completed_at_utc": completed,
            "failure": controller_failure,
        }
    )
    write_json(paths.provenance, provenance)
    return ControllerResult(
        paths=paths,
        controller_status=status,
        runtime_closed=True,
        evaluator_ready=ready,
        evaluator_input_references=_references(paths) if ready else {},
    )


__all__ = [
    "ControllerPaths",
    "ControllerResult",
    "CompetitionExecutor",
    "ExecutorResult",
    "LocalRuntimeExecutor",
    "RuntimeExecutor",
    "StaticInventoryExecutor",
    "new_runtime_identifiers",
    "run_case",
]
