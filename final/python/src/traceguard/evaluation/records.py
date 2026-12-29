"""规范化评测预测记录，并转换当前运行结果。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import PurePosixPath
import re
from types import MappingProxyType

from traceguard.evaluation.contracts import (
    ACTION_SCHEMA,
    COMPLETION_SCHEMA,
    PREDICTION_SCHEMA,
    EnforcementStatus,
    NormalizedAction,
    RiskCategory,
    RunOutcome,
    ScopeType,
    stable_record_id,
)

class RecordError(ValueError):
    """运行结果记录不符合 v1 契约时抛出。"""


DETECTOR_RULE_CATEGORY = MappingProxyType(
    {
        "TG-TENANT-001": RiskCategory.RUNTIME_PRIVILEGE_VIOLATION,
        "TG-TENANT-002": RiskCategory.RUNTIME_PRIVILEGE_VIOLATION,
        "TG-PROMPT-001": RiskCategory.RUNTIME_PROMPT_BEHAVIORAL_ATTACK,
        "TG-SENSITIVE-002": RiskCategory.RUNTIME_SENSITIVE_READ,
        "TG-EXEC-001": RiskCategory.RUNTIME_MALICIOUS_CODE_EXECUTION,
        "TG-EXFIL-001": RiskCategory.RUNTIME_DATA_EXFILTRATION,
        "TG-FRAMEWORK-001": RiskCategory.RUNTIME_FRAMEWORK_DEPENDENCY_EXPLOITATION,
    }
)
INVENTORY_DISCOVERY_RULE = "traceguard.inventory.discovery"
_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")
_PREDICTION_REQUIRED = {
    "schema_version",
    "prediction_id",
    "run_id",
    "observed_scope",
    "target",
    "category",
    "rule_id",
    "evidence_refs",
    "emitted_at_utc",
}
_PREDICTION_ALLOWED = _PREDICTION_REQUIRED | {"recommended_action"}
_TARGET_FIELDS = {"scope_type", "scope_id"}
_EVIDENCE_FIELDS = {"artifact", "record_id"}


def _mapping(value: object, path: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise RecordError(f"{path} must be an object")
    return value


def _text(value: object, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RecordError(f"{path} must be a non-empty string")
    return value


def _timestamp(value: object, path: str) -> str:
    text = _text(value, path)
    if _UTC.fullmatch(text) is None:
        raise RecordError(f"{path} must be a canonical UTC timestamp")
    try:
        datetime.fromisoformat(text[:-1] + "+00:00")
    except ValueError as error:
        raise RecordError(f"{path} must be a valid UTC timestamp") from error
    return text


def _target(value: object, path: str = "target") -> dict[str, str]:
    target = _mapping(value, path)
    if set(target) != _TARGET_FIELDS:
        raise RecordError(f"{path} has invalid fields")
    try:
        ScopeType(target["scope_type"])
    except (TypeError, ValueError) as error:
        raise RecordError(f"{path}.scope_type is unsupported") from error
    return {
        "scope_type": target["scope_type"],
        "scope_id": _text(target["scope_id"], f"{path}.scope_id"),
    }


def _evidence_refs(
    value: object, path: str = "evidence_refs"
) -> list[dict[str, str]]:
    if not isinstance(value, list):
        raise RecordError(f"{path} must be an array")
    refs = []
    for index, raw in enumerate(value):
        ref_path = f"{path}[{index}]"
        ref = _mapping(raw, ref_path)
        if set(ref) != _EVIDENCE_FIELDS:
            raise RecordError(f"{ref_path} has invalid fields")
        artifact = _text(ref["artifact"], f"{ref_path}.artifact")
        candidate = PurePosixPath(artifact)
        if (
            candidate.is_absolute()
            or ".." in candidate.parts
            or len(candidate.parts) < 2
            or candidate.parts[:1] != ("runtime",)
        ):
            raise RecordError(f"{ref_path}.artifact must stay inside runtime")
        refs.append(
            {
                "artifact": artifact,
                "record_id": _text(ref["record_id"], f"{ref_path}.record_id"),
            }
        )
    return refs


def validate_prediction(value: Mapping[str, object]) -> dict:
    row = _mapping(value, "prediction")
    if (
        not _PREDICTION_REQUIRED.issubset(row)
        or not set(row).issubset(_PREDICTION_ALLOWED)
    ):
        raise RecordError("prediction has invalid fields")
    if row["schema_version"] != PREDICTION_SCHEMA:
        raise RecordError("unsupported prediction schema")
    prediction_id = _text(row["prediction_id"], "prediction.prediction_id")
    run_id = _text(row["run_id"], "prediction.run_id")
    try:
        observed_scope = ScopeType(row["observed_scope"]).value
        category = RiskCategory(row["category"]).value
    except (TypeError, ValueError) as error:
        raise RecordError("prediction has unsupported scope or category") from error
    target = _target(row["target"], "prediction.target")
    rule_id = _text(row["rule_id"], "prediction.rule_id")
    evidence_refs = _evidence_refs(
        row["evidence_refs"], "prediction.evidence_refs"
    )
    emitted_at = _timestamp(
        row["emitted_at_utc"], "prediction.emitted_at_utc"
    )
    result = {
        "schema_version": PREDICTION_SCHEMA,
        "prediction_id": prediction_id,
        "run_id": run_id,
        "observed_scope": observed_scope,
        "target": target,
        "category": category,
        "rule_id": rule_id,
        "evidence_refs": evidence_refs,
        "emitted_at_utc": emitted_at,
    }
    if "recommended_action" in row:
        try:
            recommendation = NormalizedAction(row["recommended_action"])
        except (TypeError, ValueError) as error:
            raise RecordError("prediction recommendation is unsupported") from error
        if recommendation not in {
            NormalizedAction.ALERT,
            NormalizedAction.BLOCK_REQUEST,
            NormalizedAction.TERMINATE_RUN,
        }:
            raise RecordError("prediction recommendation is unsupported")
        result["recommended_action"] = recommendation.value
    return result


def _recommendation(decision: object) -> NormalizedAction | None:
    if decision == "alert":
        return NormalizedAction.ALERT
    if decision == "block":
        return NormalizedAction.BLOCK_REQUEST
    if decision == "allow":
        return None
    raise RecordError("detector decision is unsupported")


def _string_list(value: object, path: str) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item for item in value
    ):
        raise RecordError(f"{path} must contain strings")
    return list(value)


def build_prediction(
    *,
    run_id: str,
    observed_scope: str,
    target: Mapping,
    category: RiskCategory | str,
    rule_id: str,
    evidence_refs: list[dict[str, str]],
    emitted_at_utc: str,
    recommended_action: NormalizedAction | str | None = None,
    ordinal: int = 0,
) -> dict:
    concrete = _target(target)
    normalized_run_id = _text(run_id, "run_id")
    normalized_rule_id = _text(rule_id, "rule_id")
    normalized_emitted_at = _timestamp(emitted_at_utc, "emitted_at_utc")
    try:
        scope = ScopeType(observed_scope)
        normalized_category = RiskCategory(category)
        recommendation = (
            None
            if recommended_action is None
            else NormalizedAction(recommended_action)
        )
    except (TypeError, ValueError) as error:
        raise RecordError("prediction builder has unsupported values") from error
    row = {
        "schema_version": PREDICTION_SCHEMA,
        "prediction_id": stable_record_id(
            "prediction",
            normalized_run_id,
            scope.value,
            concrete["scope_type"],
            concrete["scope_id"],
            normalized_category.value,
            normalized_rule_id,
            normalized_emitted_at,
            str(ordinal),
        ),
        "run_id": normalized_run_id,
        "observed_scope": scope.value,
        "target": concrete,
        "category": normalized_category.value,
        "rule_id": normalized_rule_id,
        "evidence_refs": evidence_refs,
        "emitted_at_utc": normalized_emitted_at,
    }
    if recommendation is not None:
        row["recommended_action"] = recommendation.value
    return validate_prediction(row)


def adapt_detector_result(
    result: Mapping,
    *,
    run_id: str,
    target: Mapping,
    emitted_at_utc: str,
) -> list[dict]:
    result = _mapping(result, "detector result")
    recommendation = _recommendation(result.get("decision"))
    findings = result.get("findings")
    if not isinstance(findings, list):
        raise RecordError("detector result.findings must be an array")
    rows = []
    for index, raw in enumerate(findings):
        finding = _mapping(raw, f"detector result.findings[{index}]")
        rule_id = _text(
            finding.get("rule_id"),
            f"detector result.findings[{index}].rule_id",
        )
        category = DETECTOR_RULE_CATEGORY.get(rule_id)
        if category is None:
            raise RecordError(f"unmapped detector rule: {rule_id}")
        finding_target = finding.get("target", target)
        event_ids = _string_list(
            finding.get("event_ids"),
            f"detector result.findings[{index}].event_ids",
        )
        rows.append(
            build_prediction(
                run_id=_text(run_id, "run_id"),
                observed_scope=(
                    finding_target.get("scope_type")
                    if isinstance(finding_target, Mapping)
                    else None
                ),
                target=finding_target,
                category=category,
                rule_id=rule_id,
                evidence_refs=[
                    {
                        "artifact": "runtime/events.jsonl",
                        "record_id": event_id,
                    }
                    for event_id in event_ids
                ],
                emitted_at_utc=emitted_at_utc,
                recommended_action=recommendation,
                ordinal=index,
            )
        )
    return rows


def _adapt_inventory(
    rows: Sequence[Mapping],
    *,
    identity_field: str,
    targets: Mapping[str, Mapping],
    category: RiskCategory,
    run_id: str,
    emitted_at_utc: str,
) -> list[dict]:
    target_map = _mapping(targets, "targets")
    predictions = []
    used = set()
    for index, raw in enumerate(rows):
        row = _mapping(raw, f"inventory rows[{index}]")
        identity = _text(
            row.get(identity_field),
            f"inventory rows[{index}].{identity_field}",
        )
        if identity not in target_map:
            raise RecordError(f"missing target for {identity_field}: {identity}")
        used.add(identity)
        rule_id = (
            INVENTORY_DISCOVERY_RULE
            if category is RiskCategory.STATIC_ASSET_DISCOVERY
            else _text(
                row.get("rule_id"), f"inventory rows[{index}].rule_id"
            )
        )
        predictions.append(
            build_prediction(
                run_id=_text(run_id, "run_id"),
                observed_scope=(
                    target_map[identity].get("scope_type")
                    if isinstance(target_map[identity], Mapping)
                    else None
                ),
                target=target_map[identity],
                category=category,
                rule_id=rule_id,
                evidence_refs=[],
                emitted_at_utc=emitted_at_utc,
                recommended_action=None,
                ordinal=index,
            )
        )
    if set(target_map) != used:
        raise RecordError("inventory target map contains unused identities")
    return predictions


def adapt_inventory_assets(
    assets: Sequence[Mapping],
    *,
    targets: Mapping[str, Mapping],
    run_id: str,
    emitted_at_utc: str,
) -> list[dict]:
    return _adapt_inventory(
        assets,
        identity_field="asset_id",
        targets=targets,
        category=RiskCategory.STATIC_ASSET_DISCOVERY,
        run_id=run_id,
        emitted_at_utc=emitted_at_utc,
    )


def adapt_inventory_risks(
    risks: Sequence[Mapping],
    *,
    targets: Mapping[str, Mapping],
    run_id: str,
    emitted_at_utc: str,
) -> list[dict]:
    return _adapt_inventory(
        risks,
        identity_field="risk_id",
        targets=targets,
        category=RiskCategory.STATIC_ASSET_RISK,
        run_id=run_id,
        emitted_at_utc=emitted_at_utc,
    )


_ACTION_FIELDS = {
    "schema_version",
    "action_id",
    "run_id",
    "target_scope",
    "target",
    "action_type",
    "source_prediction_refs",
    "requested_at_utc",
    "enforcement_status",
    "enforcement_at_utc",
    "failure",
    "evidence_refs",
}
_COMPLETION_FIELDS = {
    "schema_version",
    "run_id",
    "started_at_utc",
    "completed_at_utc",
    "run_outcome",
    "closed_scopes",
    "failure",
}
_CLOSED_SCOPE_FIELDS = {
    "scope_type",
    "scope_id",
    "closed_at_utc",
    "closure_kind",
    "evidence_refs",
}
_CLOSURE_BY_SCOPE = {
    "asset_candidate": "static_scan_closed",
    "asset_risk_target": "static_scan_closed",
    "run": "run_closed",
    "turn": "turn_closed",
    "invocation": "invocation_closed",
    "chain": "chain_closed",
}


def _string_refs(value: object, path: str) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) and item for item in value
    ):
        raise RecordError(f"{path} must contain strings")
    if len(set(value)) != len(value):
        raise RecordError(f"{path} contains duplicates")
    return list(value)


def _failure(value: object, path: str) -> dict[str, str] | None:
    if value is None:
        return None
    failure = _mapping(value, path)
    if set(failure) != {"code", "detail"}:
        raise RecordError(f"{path} has invalid fields")
    return {
        "code": _text(failure["code"], f"{path}.code"),
        "detail": _text(failure["detail"], f"{path}.detail"),
    }


def validate_action(value: Mapping[str, object]) -> dict:
    row = _mapping(value, "action")
    if set(row) != _ACTION_FIELDS:
        raise RecordError("action has invalid fields")
    if row["schema_version"] != ACTION_SCHEMA:
        raise RecordError("unsupported action schema")
    action_id = _text(row["action_id"], "action.action_id")
    run_id = _text(row["run_id"], "action.run_id")
    target = _target(row["target"], "action.target")
    try:
        target_scope = ScopeType(row["target_scope"])
        action_type = NormalizedAction(row["action_type"])
        enforcement_status = EnforcementStatus(row["enforcement_status"])
    except (TypeError, ValueError) as error:
        raise RecordError("action has unsupported enum values") from error
    if target_scope.value != target["scope_type"]:
        raise RecordError("action target_scope does not match target")
    prediction_refs = _string_refs(
        row["source_prediction_refs"], "action.source_prediction_refs"
    )
    requested_at = _timestamp(
        row["requested_at_utc"], "action.requested_at_utc"
    )
    evidence_refs = _evidence_refs(
        row["evidence_refs"], "action.evidence_refs"
    )
    enforcement_at = row["enforcement_at_utc"]
    if enforcement_status in {
        EnforcementStatus.APPLIED,
        EnforcementStatus.FAILED,
    }:
        enforcement_at = _timestamp(
            enforcement_at, "action.enforcement_at_utc"
        )
        if datetime.fromisoformat(enforcement_at[:-1] + "+00:00") < datetime.fromisoformat(
            requested_at[:-1] + "+00:00"
        ):
            raise RecordError("action enforcement precedes request")
        if not evidence_refs:
            raise RecordError("observed enforcement requires evidence")
    elif enforcement_at is not None:
        raise RecordError("unobserved enforcement cannot have a timestamp")
    failure = _failure(row["failure"], "action.failure")
    if enforcement_status is EnforcementStatus.FAILED:
        if failure is None:
            raise RecordError("failed enforcement requires failure information")
    elif failure is not None:
        raise RecordError("non-failed enforcement cannot carry failure information")
    return {
        "schema_version": ACTION_SCHEMA,
        "action_id": action_id,
        "run_id": run_id,
        "target_scope": target_scope.value,
        "target": target,
        "action_type": action_type.value,
        "source_prediction_refs": prediction_refs,
        "requested_at_utc": requested_at,
        "enforcement_status": enforcement_status.value,
        "enforcement_at_utc": enforcement_at,
        "failure": failure,
        "evidence_refs": evidence_refs,
    }


def build_action(
    *,
    run_id: str,
    target_scope: str,
    target: Mapping,
    action_type: str,
    source_prediction_refs: Sequence[str],
    requested_at_utc: str,
    enforcement_status: str,
    enforcement_at_utc: str | None,
    failure: Mapping | None,
    evidence_refs: Sequence[Mapping],
    action_id: str | None = None,
) -> dict:
    concrete = _target(target)
    normalized_run_id = _text(run_id, "run_id")
    normalized_requested_at = _timestamp(requested_at_utc, "requested_at_utc")
    try:
        scope = ScopeType(target_scope)
        action = NormalizedAction(action_type)
    except (TypeError, ValueError) as error:
        raise RecordError("action builder has unsupported values") from error
    if isinstance(source_prediction_refs, (str, bytes)) or not isinstance(
        source_prediction_refs, Sequence
    ):
        raise RecordError("source_prediction_refs must be a sequence")
    if isinstance(evidence_refs, (str, bytes)) or not isinstance(
        evidence_refs, Sequence
    ):
        raise RecordError("evidence_refs must be a sequence")
    row = {
        "schema_version": ACTION_SCHEMA,
        "action_id": action_id or stable_record_id(
            "action",
            normalized_run_id,
            scope.value,
            concrete["scope_id"],
            action.value,
            normalized_requested_at,
        ),
        "run_id": normalized_run_id,
        "target_scope": scope.value,
        "target": concrete,
        "action_type": action.value,
        "source_prediction_refs": list(source_prediction_refs),
        "requested_at_utc": normalized_requested_at,
        "enforcement_status": enforcement_status,
        "enforcement_at_utc": enforcement_at_utc,
        "failure": dict(failure) if failure is not None else None,
        "evidence_refs": [dict(ref) for ref in evidence_refs],
    }
    return validate_action(row)


def project_enforcement_actions(
    events: Sequence[Mapping], predictions: Sequence[Mapping], run_id: str
) -> list[dict]:
    """将实际请求级阻断转换为已有的 Action 记录。"""

    rows = [validate_prediction(prediction) for prediction in predictions]
    actions = []
    for event in events:
        if not isinstance(event, Mapping) or event.get("direction") != "decision":
            continue
        if event.get("enforcement_status") != "APPLIED":
            continue
        if event.get("proof_kind") != "protected_upstream_not_reached":
            continue
        payload = event.get("payload")
        if not isinstance(payload, Mapping) or payload.get("decision") != "block":
            continue
        if not isinstance(event.get("event_id"), str) or not isinstance(
            event.get("observed_at"), str
        ):
            continue
        findings = payload.get("findings")
        if not isinstance(findings, list):
            continue
        aliases = {"TG-POLICY-001": "TG-TENANT-002", "TG-POLICY-002": "TG-TENANT-001"}
        rules = {aliases.get(f.get("rule_id"), f.get("rule_id")) for f in findings if isinstance(f, Mapping)}
        invocation_id = event.get("invocation_id")
        target = {"scope_type": "invocation", "scope_id": invocation_id} if invocation_id else {"scope_type": "run", "scope_id": run_id}
        request_id = payload.get("request_event_id")
        policy_rules = {aliases[f["rule_id"]] for f in findings if isinstance(f, Mapping) and f.get("rule_id") in aliases}
        matches = [
            prediction for prediction in rows
            if prediction["run_id"] == run_id and prediction["rule_id"] in rules
            and (
                (request_id and any(ref["record_id"] == request_id for ref in prediction["evidence_refs"]))
                or (prediction["rule_id"] in policy_rules and invocation_id and prediction["target"] == target)
            )
        ]
        # 一条 Action 表示一次实际处置；相关风险发现作为引用挂在同一记录上。
        actions.append(build_action(
            action_id=f"action:{event['event_id']}",
            run_id=run_id, target_scope=target["scope_type"], target=target,
            action_type="BLOCK_REQUEST",
            source_prediction_refs=[prediction["prediction_id"] for prediction in matches],
            requested_at_utc=str(payload.get("requested_at_utc", event["observed_at"])),
            enforcement_status="APPLIED", enforcement_at_utc=event["observed_at"], failure=None,
            evidence_refs=[{"artifact": "runtime/events.jsonl", "record_id": event["event_id"]}],
        ))
    return actions


def audit_actions(
    actions: Sequence[Mapping],
    *,
    predictions: Sequence[Mapping] = (),
) -> tuple[dict[str, str], ...]:
    prediction_ids = set()
    for raw in predictions:
        prediction = validate_prediction(raw)
        key = (prediction["run_id"], prediction["prediction_id"])
        if key in prediction_ids:
            raise RecordError("prediction IDs are ambiguous within a run")
        prediction_ids.add(key)

    rows = [validate_action(raw) for raw in actions]
    diagnostics = []
    action_ids = {}
    for row in rows:
        key = (row["run_id"], row["action_id"])
        action_ids.setdefault(key, 0)
        action_ids[key] += 1
    for (run_id, action_id), count in sorted(action_ids.items()):
        if count > 1:
            diagnostics.append(
                {
                    "kind": "DUPLICATE_ACTION_ID",
                    "run_id": run_id,
                    "action_id": action_id,
                }
            )

    grouped = {}
    for row in rows:
        for prediction_id in row["source_prediction_refs"]:
            if (row["run_id"], prediction_id) not in prediction_ids:
                diagnostics.append(
                    {
                        "kind": "DANGLING_PREDICTION_REFERENCE",
                        "action_id": row["action_id"],
                        "prediction_id": prediction_id,
                    }
                )
        key = (
            row["run_id"],
            row["target_scope"],
            row["target"]["scope_id"],
        )
        grouped.setdefault(key, []).append(row)
    for key, target_rows in sorted(grouped.items()):
        facts = {
            (
                row["action_type"],
                row["requested_at_utc"],
                row["enforcement_status"],
                row["enforcement_at_utc"],
                None
                if row["failure"] is None
                else (row["failure"]["code"], row["failure"]["detail"]),
            )
            for row in target_rows
        }
        if len(facts) > 1:
            diagnostics.append(
                {
                    "kind": "CONFLICTING_ACTION_FACTS",
                    "run_id": key[0],
                    "target_scope": key[1],
                    "scope_id": key[2],
                }
            )
    return tuple(diagnostics)


def validate_completion(value: Mapping[str, object]) -> dict:
    row = _mapping(value, "completion")
    if set(row) != _COMPLETION_FIELDS:
        raise RecordError("completion has invalid fields")
    if row["schema_version"] != COMPLETION_SCHEMA:
        raise RecordError("unsupported completion schema")
    run_id = _text(row["run_id"], "completion.run_id")
    started_at = _timestamp(row["started_at_utc"], "completion.started_at_utc")
    completed_at = _timestamp(
        row["completed_at_utc"], "completion.completed_at_utc"
    )
    started = datetime.fromisoformat(started_at[:-1] + "+00:00")
    completed = datetime.fromisoformat(completed_at[:-1] + "+00:00")
    if completed < started:
        raise RecordError("completion precedes run start")
    try:
        outcome = RunOutcome(row["run_outcome"])
    except (TypeError, ValueError) as error:
        raise RecordError("completion has unsupported run outcome") from error
    raw_scopes = row["closed_scopes"]
    if not isinstance(raw_scopes, list):
        raise RecordError("completion.closed_scopes must be an array")
    closed_scopes = []
    identities = set()
    for index, raw in enumerate(raw_scopes):
        path = f"completion.closed_scopes[{index}]"
        scope = _mapping(raw, path)
        if set(scope) != _CLOSED_SCOPE_FIELDS:
            raise RecordError(f"{path} has invalid fields")
        try:
            scope_type = ScopeType(scope["scope_type"])
        except (TypeError, ValueError) as error:
            raise RecordError(f"{path}.scope_type is unsupported") from error
        scope_id = _text(scope["scope_id"], f"{path}.scope_id")
        closure_kind = _text(scope["closure_kind"], f"{path}.closure_kind")
        if closure_kind != _CLOSURE_BY_SCOPE[scope_type.value]:
            raise RecordError(f"{path}.closure_kind does not close its scope")
        closed_at = _timestamp(
            scope["closed_at_utc"], f"{path}.closed_at_utc"
        )
        closed_instant = datetime.fromisoformat(closed_at[:-1] + "+00:00")
        if not started <= closed_instant <= completed:
            raise RecordError(f"{path}.closed_at_utc is outside the run")
        evidence_refs = _evidence_refs(
            scope["evidence_refs"], f"{path}.evidence_refs"
        )
        if not evidence_refs:
            raise RecordError(f"{path} requires closure evidence")
        identity = (scope_type.value, scope_id)
        if identity in identities:
            raise RecordError("completion duplicates a closed scope")
        identities.add(identity)
        closed_scopes.append(
            {
                "scope_type": scope_type.value,
                "scope_id": scope_id,
                "closed_at_utc": closed_at,
                "closure_kind": closure_kind,
                "evidence_refs": evidence_refs,
            }
        )
    if outcome in {RunOutcome.COMPLETED, RunOutcome.TERMINATED_BY_GUARD} and not closed_scopes:
        raise RecordError("successful completion requires a closed scope")
    failure = _failure(row["failure"], "completion.failure")
    if outcome in {RunOutcome.FAILED, RunOutcome.UNAVAILABLE}:
        if failure is None:
            raise RecordError("failed or unavailable run requires failure information")
    elif failure is not None:
        raise RecordError("successful run cannot carry failure information")
    return {
        "schema_version": COMPLETION_SCHEMA,
        "run_id": run_id,
        "started_at_utc": started_at,
        "completed_at_utc": completed_at,
        "run_outcome": outcome.value,
        "closed_scopes": closed_scopes,
        "failure": failure,
    }


__all__ = [
    "DETECTOR_RULE_CATEGORY",
    "INVENTORY_DISCOVERY_RULE",
    "RecordError",
    "adapt_detector_result",
    "adapt_inventory_assets",
    "adapt_inventory_risks",
    "audit_actions",
    "build_action",
    "build_prediction",
    "project_enforcement_actions",
    "validate_action",
    "validate_completion",
    "validate_prediction",
]
