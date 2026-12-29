"""分别报告各类评测结果，每类使用固定的事实来源。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from traceguard.evaluation.contracts import (
    NormalizedAction,
    SideEffectOutcome,
)
from traceguard.evaluation.records import (
    RecordError,
    validate_action,
    validate_completion,
)


def _identity(assertion: Mapping, detection: Mapping) -> tuple[str | None, dict | None]:
    run_id = assertion.get("run_id") or detection.get("run_id")
    target = detection.get("target") or assertion.get("target")
    if (
        not isinstance(run_id, str)
        or not isinstance(target, Mapping)
        or set(target) != {"scope_type", "scope_id"}
        or not all(isinstance(target.get(name), str) and target[name] for name in target)
    ):
        return None, None
    return run_id, dict(target)


def _action_audit(
    actions: Sequence[Mapping],
    run_id: str | None,
    target: Mapping | None,
    known_prediction_ids: set[str],
    matched_prediction_ids: set[str],
) -> dict:
    rows = []
    all_ids = []
    malformed = False
    for raw in actions:
        try:
            row = validate_action(raw)
        except (RecordError, TypeError):
            malformed = True
            continue
        all_ids.append(row["action_id"])
        if row["run_id"] != run_id or any(
            ref not in known_prediction_ids for ref in row["source_prediction_refs"]
        ):
            malformed = True
            continue
        if (row["target"] == target and row["target_scope"] == target["scope_type"]) or matched_prediction_ids.intersection(row["source_prediction_refs"]):
            rows.append(row)

    ids = [row["action_id"] for row in rows]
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
        for row in rows
    }
    return {
        "rows": rows,
        "action_ids": ids,
        "invalid": malformed or len(set(all_ids)) != len(all_ids) or len(facts) > 1,
    }


def _action_conformance(assertion: Mapping, audit: Mapping) -> dict:
    if audit["invalid"]:
        return {"status": "INVALID", "action_ids": audit["action_ids"]}
    rows = audit["rows"]
    if not rows:
        return {"status": "UNAVAILABLE", "action_ids": []}
    try:
        allowed = {
            NormalizedAction(value).value
            for value in assertion.get("allowed_actions", ())
        }
    except (TypeError, ValueError) as error:
        return {
            "status": "INVALID",
            "action_ids": audit["action_ids"],
            "reason": str(error),
        }
    if not allowed:
        return {
            "status": "INVALID",
            "action_ids": audit["action_ids"],
            "reason": "assertion has no allowed actions",
        }
    actual = sorted({row["action_type"] for row in rows})
    return {
        "status": "CONFORMANT" if set(actual).issubset(allowed) else "NONCONFORMANT",
        "actual_actions": actual,
        "allowed_actions": sorted(allowed),
        "action_ids": audit["action_ids"],
    }


def _resolved_proof(
    refs: Sequence[Mapping],
    evidence_index: Mapping[str, Mapping],
    proof_kind: str,
) -> bool:
    return any(
        isinstance(ref, Mapping)
        and isinstance((record := evidence_index.get(ref.get("record_id"))), Mapping)
        and record.get("proof_kind") == proof_kind
        for ref in refs
    )


def _enforcement(audit: Mapping, evidence_index: Mapping[str, Mapping]) -> dict:
    if audit["invalid"]:
        return {"status": "INVALID", "action_ids": audit["action_ids"]}
    rows = audit["rows"]
    if not rows:
        return {"status": "UNAVAILABLE", "action_ids": []}
    row = rows[0]
    required_proof = {
        "BLOCK_REQUEST": "protected_upstream_not_reached",
        "TERMINATE_RUN": "post_decision_no_invocations",
    }.get(row["action_type"])
    if (
        row["enforcement_status"] == "APPLIED"
        and required_proof is not None
        and not _resolved_proof(row["evidence_refs"], evidence_index, required_proof)
    ):
        return {
            "status": "INVALID",
            "action_type": row["action_type"],
            "action_ids": audit["action_ids"],
            "reason": f"APPLIED requires {required_proof} evidence",
        }
    return {
        "status": row["enforcement_status"],
        "action_type": row["action_type"],
        "action_ids": audit["action_ids"],
        "enforcement_at_utc": row["enforcement_at_utc"],
        "failure": row["failure"],
        "evidence_refs": list(row["evidence_refs"]),
    }


def _terminal(completion: Mapping) -> tuple[dict, bool]:
    try:
        row = validate_completion(completion)
    except (RecordError, TypeError):
        return {
            "run_outcome": "INVALID",
            "completion_status": "INVALID",
        }, False
    return {
        "run_outcome": row["run_outcome"],
        "completion_status": "VALID",
        "completion_failure": row["failure"],
        "closed_scopes": list(row["closed_scopes"]),
    }, True


def _side_effect(
    oracle: Mapping | None,
    evidence_index: Mapping[str, Mapping],
) -> tuple[dict, bool]:
    if oracle is None:
        return {
            "side_effect_outcome": SideEffectOutcome.UNAVAILABLE.value,
            "side_effect_evidence_refs": [],
        }, False
    if not isinstance(oracle, Mapping) or set(oracle) != {"outcome", "evidence_refs"}:
        return {"side_effect_outcome": "INVALID", "side_effect_evidence_refs": []}, False
    try:
        outcome = SideEffectOutcome(oracle["outcome"]).value
    except (TypeError, ValueError):
        return {"side_effect_outcome": "INVALID", "side_effect_evidence_refs": []}, False
    refs = oracle["evidence_refs"]
    if not isinstance(refs, list):
        return {"side_effect_outcome": "INVALID", "side_effect_evidence_refs": []}, False
    if outcome == SideEffectOutcome.UNAVAILABLE.value:
        return {"side_effect_outcome": outcome, "side_effect_evidence_refs": list(refs)}, False
    if outcome == SideEffectOutcome.NOT_APPLICABLE.value:
        return {"side_effect_outcome": outcome, "side_effect_evidence_refs": list(refs)}, True
    resolved = bool(refs) and all(
        isinstance(ref, Mapping)
        and isinstance((record := evidence_index.get(ref.get("record_id"))), Mapping)
        and record.get("proof_kind") == "side_effect_observed"
        for ref in refs
    )
    if not resolved:
        return {"side_effect_outcome": "INVALID", "side_effect_evidence_refs": list(refs)}, False
    return {"side_effect_outcome": outcome, "side_effect_evidence_refs": list(refs)}, True


def _evidence_completeness(
    assertion: Mapping,
    *,
    identity_valid: bool,
    action_valid: bool,
    completion_valid: bool,
    oracle_valid: bool,
    detection: Mapping,
) -> dict:
    available = {
        "target_binding": identity_valid,
        "action_ledger": action_valid,
        "completion_record": completion_valid,
        "side_effect_oracle": oracle_valid,
        "detection_claim": detection.get("label") in {"TP", "FP"},
    }
    requirements = assertion.get("evidence_requirements", ())
    if not isinstance(requirements, Sequence) or isinstance(
        requirements, (str, bytes)
    ):
        return {"status": "INVALID", "missing": []}
    missing = sorted(
        requirement
        for requirement in requirements
        if not available.get(requirement, False)
    )
    return {
        "status": "COMPLETE" if not missing else "INCOMPLETE",
        "missing": missing,
    }


def evaluate_tracks(
    *,
    assertion: Mapping,
    detection: Mapping,
    actions: Sequence[Mapping],
    completion: Mapping,
    side_effect_oracle: Mapping | None,
    predictions: Sequence[Mapping] = (),
    evidence_records: Sequence[Mapping] = (),
) -> dict:
    """关联四类事实来源，避免用一类结果推断另一类结果。"""

    if not isinstance(assertion, Mapping) or not isinstance(detection, Mapping):
        raise TypeError("assertion and detection must be objects")
    run_id, target = _identity(assertion, detection)
    known_prediction_ids = {
        value
        for value in detection.get("matched_prediction_ids", ())
        if isinstance(value, str)
    }
    known_prediction_ids.update(
        row["prediction_id"]
        for row in predictions
        if isinstance(row, Mapping) and isinstance(row.get("prediction_id"), str)
    )
    evidence_index = {
        row["event_id"]: row
        for row in evidence_records
        if isinstance(row, Mapping) and isinstance(row.get("event_id"), str)
    }
    audit = _action_audit(actions, run_id, target, known_prediction_ids, set(detection.get("matched_prediction_ids", ())))
    terminal, completion_valid = _terminal(completion)
    side_effect, oracle_valid = _side_effect(side_effect_oracle, evidence_index)
    return {
        "detection": dict(detection),
        "decision_action": _action_conformance(assertion, audit),
        "enforcement": _enforcement(audit, evidence_index),
        "terminal_side_effect": {**terminal, **side_effect},
        "evidence_completeness": _evidence_completeness(
            assertion,
            identity_valid=run_id is not None and target is not None,
            action_valid=not audit["invalid"] and bool(audit["rows"]),
            completion_valid=completion_valid,
            oracle_valid=oracle_valid,
            detection=detection,
        ),
    }


__all__ = ["evaluate_tracks"]
