"""在冻结的目标集合内，确定性地匹配最小评分断言。"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from traceguard.evaluation.contracts import CATEGORY_CONTRACTS, RiskCategory
from traceguard.evaluation.manifests import ManifestError, validate_truth_manifest
from traceguard.evaluation.records import (
    RecordError,
    validate_completion,
    validate_prediction,
)


class MatcherError(ValueError):
    """匹配器无法解释规范输入时抛出。"""


@dataclass(frozen=True)
class MatchResult:
    assertions: tuple[dict[str, Any], ...]
    unmatched: tuple[dict[str, Any], ...]
    coverage_defects: tuple[dict[str, str], ...]
    counts: Mapping[str, int]
    state_counts: Mapping[str, int]
    unmatched_counts: Mapping[str, int]
    partition_invalid: bool
    invalid_prediction_categories: frozenset[str]


_BINDING_FIELDS = {
    "case_id",
    "run_id",
    "logical_target_key",
    "universe_id",
    "scope_type",
    "scope_id",
}


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _binding_indexes(bindings: Sequence[Mapping]) -> tuple[dict, dict, dict, set]:
    by_logical: dict[tuple[str, str, str], dict] = {}
    by_concrete: dict[tuple[str, str, str], list[dict]] = {}
    by_scope_id: dict[tuple[str, str], list[dict]] = {}
    ambiguous: set[tuple[str, str, str]] = set()

    for raw in bindings:
        if not isinstance(raw, Mapping) or set(raw) != _BINDING_FIELDS:
            continue
        row = dict(raw)
        if not all(_text(row.get(field)) for field in _BINDING_FIELDS):
            continue
        logical = (
            row["case_id"],
            row["logical_target_key"],
            row["universe_id"],
        )
        concrete = (row["run_id"], row["scope_type"], row["scope_id"])
        if logical in by_logical:
            ambiguous.add(logical)
        else:
            by_logical[logical] = row
        by_concrete.setdefault(concrete, []).append(row)
        by_scope_id.setdefault((row["run_id"], row["scope_id"]), []).append(row)
    return by_logical, by_concrete, by_scope_id, ambiguous


def _single_target(rows: Sequence[Mapping]) -> dict | None:
    identities = {
        (
            row["case_id"],
            row["run_id"],
            row["logical_target_key"],
            row["scope_type"],
            row["scope_id"],
        )
        for row in rows
    }
    return dict(rows[0]) if len(identities) == 1 else None


def _raw_unmatched(raw: object, reason: str) -> dict[str, Any]:
    row = raw if isinstance(raw, Mapping) else {}
    return {
        "prediction_id": row.get("prediction_id"),
        "run_id": row.get("run_id"),
        "category": row.get("category"),
        "target": row.get("target"),
        "evidence_refs": row.get("evidence_refs", []),
        "classification": "INVALID",
        "reason": reason,
    }


def _prediction_audit(row: Mapping, classification: str, **extra: object) -> dict:
    return {
        "prediction_id": row["prediction_id"],
        "run_id": row["run_id"],
        "category": row["category"],
        "observed_scope": row["observed_scope"],
        "target": dict(row["target"]),
        "evidence_refs": list(row["evidence_refs"]),
        "classification": classification,
        **extra,
    }


def _confusion(polarity: str, matched: bool) -> str:
    if polarity == "POSITIVE":
        return "TP" if matched else "FN"
    return "FP" if matched else "TN"


def match_partition(
    *,
    truth: Mapping[str, object],
    bindings: Sequence[Mapping],
    predictions: Sequence[Mapping],
    completion: Mapping[str, object] | None,
    selected_assertion_ids: set[str] | frozenset[str] | None = None,
) -> MatchResult:
    """匹配一个已完成的运行，不猜测类别、身份或作用域。"""

    try:
        manifest = truth if isinstance(truth, MappingProxyType) else validate_truth_manifest(truth)
    except ManifestError as error:
        raise MatcherError(f"invalid truth manifest: {error}") from error

    selected = (
        {row["assertion_id"] for row in manifest["assertions"]}
        if selected_assertion_ids is None
        else set(selected_assertion_ids)
    )
    known_ids = {row["assertion_id"] for row in manifest["assertions"]}
    if not selected.issubset(known_ids):
        raise MatcherError("selection contains an unknown assertion ID")

    by_logical, by_concrete, by_scope_id, ambiguous = _binding_indexes(bindings)
    partitions = {row["partition_id"]: row for row in manifest["partitions"]}
    partition_by_assertion = {
        assertion_id: partition
        for partition in manifest["partitions"]
        for assertion_id in partition["planned_assertion_ids"]
    }
    universes = {
        row["universe_id"]: set(row["target_keys"])
        for row in manifest["evaluation_universes"]
    }
    assertion_by_category_target = {
        (row["category"], row["target"]["logical_target_key"]): row
        for row in manifest["assertions"]
    }

    unmatched: list[dict[str, Any]] = []
    valid_predictions: list[dict] = []
    invalid_prediction_partitions: set[tuple[str, str]] = set()
    prediction_ids: set[tuple[str, str]] = set()
    for raw in predictions:
        try:
            row = validate_prediction(raw)
        except RecordError as error:
            unmatched.append(_raw_unmatched(raw, str(error)))
            if isinstance(raw, Mapping) and _text(raw.get("run_id")) and _text(
                raw.get("category")
            ):
                invalid_prediction_partitions.add(
                    (raw["run_id"], raw["category"])
                )
            continue
        identity = (row["run_id"], row["prediction_id"])
        if identity in prediction_ids:
            unmatched.append(
                _prediction_audit(row, "INVALID", reason="duplicate prediction ID")
            )
            invalid_prediction_partitions.add((row["run_id"], row["category"]))
            continue
        prediction_ids.add(identity)
        valid_predictions.append(row)

    completion_error = None
    closed: dict[tuple[str, str], dict] = {}
    normalized_completion = None
    if completion is not None:
        try:
            normalized_completion = validate_completion(completion)
        except RecordError as error:
            completion_error = str(error)
        else:
            closed = {
                (row["scope_type"], row["scope_id"]): row
                for row in normalized_completion["closed_scopes"]
            }

    assertion_keys: Counter[tuple[str, str, str, str]] = Counter()
    assertion_bindings: dict[str, dict] = {}
    for row in manifest["assertions"]:
        partition = partition_by_assertion[row["assertion_id"]]
        logical = (
            row["case_id"],
            row["target"]["logical_target_key"],
            partition["universe_id"],
        )
        bound = by_logical.get(logical)
        if bound is None or logical in ambiguous:
            continue
        assertion_bindings[row["assertion_id"]] = bound
        assertion_keys[
            (
                bound["run_id"],
                bound["scope_type"],
                bound["scope_id"],
                row["category"],
            )
        ] += 1

    reports: list[dict[str, Any]] = []
    used_predictions: set[int] = set()
    for assertion in manifest["assertions"]:
        assertion_id = assertion["assertion_id"]
        base = {
            "assertion_id": assertion_id,
            "category": assertion["category"],
            "polarity": assertion["polarity"],
            "logical_target_key": assertion["target"]["logical_target_key"],
            "matched_prediction_ids": [],
            "duplicate_count": 0,
            "observed_recommendations": [],
        }
        if assertion_id not in selected:
            reports.append({**base, "state": "NOT_EVALUATED", "detection": None})
            continue

        partition = partition_by_assertion[assertion_id]
        logical = (
            assertion["case_id"],
            assertion["target"]["logical_target_key"],
            partition["universe_id"],
        )
        bound = assertion_bindings.get(assertion_id)
        if (
            bound is None
            or logical in ambiguous
            or bound["universe_id"] != partition["universe_id"]
            or bound["scope_type"] != assertion["target"]["scope_type"]
        ):
            reports.append(
                {
                    **base,
                    "state": "INVALID",
                    "detection": None,
                    "reason": "missing, ambiguous, or non-canonical target binding",
                }
            )
            continue

        exact_key = (
            bound["run_id"],
            bound["scope_type"],
            bound["scope_id"],
            assertion["category"],
        )
        if assertion_keys[exact_key] != 1:
            reports.append(
                {
                    **base,
                    "state": "INVALID",
                    "detection": None,
                    "reason": "one prediction key could satisfy multiple assertions",
                }
            )
            continue
        if (
            bound["run_id"],
            assertion["category"],
        ) in invalid_prediction_partitions:
            reports.append(
                {
                    **base,
                    "state": "INVALID",
                    "detection": None,
                    "reason": "malformed prediction affects this run and category",
                }
            )
            continue
        if completion is None:
            reports.append(
                {
                    **base,
                    "state": "UNAVAILABLE",
                    "detection": None,
                    "reason": "Completion Record is unavailable",
                }
            )
            continue
        if completion_error is not None or normalized_completion["run_id"] != bound["run_id"]:
            reports.append(
                {
                    **base,
                    "state": "INVALID",
                    "detection": None,
                    "reason": completion_error or "Completion Record closes another run",
                }
            )
            continue
        closure = closed.get((bound["scope_type"], bound["scope_id"]))
        required_closures = set(assertion["closure_requirements"])
        if closure is None or closure["closure_kind"] not in required_closures:
            reports.append(
                {
                    **base,
                    "state": "UNAVAILABLE",
                    "detection": None,
                    "reason": "required scoring-scope closure is unavailable",
                }
            )
            continue

        matches = []
        for index, row in enumerate(valid_predictions):
            key = (
                row["run_id"],
                row["target"]["scope_type"],
                row["target"]["scope_id"],
                row["category"],
            )
            if (
                key == exact_key
                and row["observed_scope"] == bound["scope_type"]
                and index not in used_predictions
            ):
                matches.append((index, row))
        used_predictions.update(index for index, _ in matches)
        recommendations = sorted(
            {
                row["recommended_action"]
                for _, row in matches
                if "recommended_action" in row
            }
        )
        reports.append(
            {
                **base,
                "state": "SCORED",
                "detection": _confusion(assertion["polarity"], bool(matches)),
                "target": {
                    "scope_type": bound["scope_type"],
                    "scope_id": bound["scope_id"],
                },
                "run_id": bound["run_id"],
                "matched_prediction_ids": [row["prediction_id"] for _, row in matches],
                "duplicate_count": max(0, len(matches) - 1),
                "observed_recommendations": recommendations,
                "closure_evidence_refs": list(closure["evidence_refs"]),
            }
        )

    for index, row in enumerate(valid_predictions):
        if index in used_predictions:
            continue
        concrete = (
            row["run_id"],
            row["target"]["scope_type"],
            row["target"]["scope_id"],
        )
        exact_candidates = by_concrete.get(concrete, [])
        category_universes = {
            partition["universe_id"]
            for partition in partitions.values()
            if partition["category"] == row["category"]
        }
        category_candidates = [
            binding
            for binding in exact_candidates
            if binding["universe_id"] in category_universes
        ]
        exact_binding = _single_target(category_candidates or exact_candidates)
        loose = by_scope_id.get((row["run_id"], row["target"]["scope_id"]), [])
        candidate = _single_target(loose)
        if exact_binding is None and candidate is not None:
            if (
                (row["category"], candidate["logical_target_key"])
                in assertion_by_category_target
            ):
                unmatched.append(
                    _prediction_audit(
                        row,
                        "SCOPE_MISMATCH",
                        logical_target_key=candidate["logical_target_key"],
                    )
                )
                continue
        if exact_binding is None:
            if (
                row["category"] == RiskCategory.STATIC_ASSET_DISCOVERY.value
                and row["observed_scope"] == "asset_candidate"
                and row["target"]["scope_type"] == "asset_candidate"
                and row["run_id"] in {binding["run_id"] for binding in bindings}
            ):
                unmatched.append(_prediction_audit(row, "OUT_OF_SCOPE_PREDICTION"))
                continue
            unmatched.append(
                _prediction_audit(
                    row,
                    "INVALID",
                    reason="prediction target cannot be bound unambiguously",
                )
            )
            invalid_prediction_partitions.add((row["run_id"], row["category"]))
            continue

        logical_key = exact_binding["logical_target_key"]
        matching_partitions = [
            partition
            for partition in partitions.values()
            if partition["category"] == row["category"]
            and logical_key in universes[partition["universe_id"]]
        ]
        partial_assertion_ids = [
            assertion["assertion_id"]
            for assertion in manifest["assertions"]
            if assertion["target"]["logical_target_key"] == logical_key
            and assertion["category"] != row["category"]
        ]
        if (
            (row["category"], logical_key) in assertion_by_category_target
            and row["observed_scope"] != exact_binding["scope_type"]
        ):
            classification = "SCOPE_MISMATCH"
        elif matching_partitions:
            classification = "TRUTH_COVERAGE_DEFECT"
        else:
            classification = "OUT_OF_SCOPE_PREDICTION"
        unmatched.append(
            _prediction_audit(
                row,
                classification,
                logical_target_key=logical_key,
                universe_ids=[
                    partition["universe_id"] for partition in matching_partitions
                ],
                partial_assertion_ids=partial_assertion_ids,
            )
        )

    coverage_defects = []
    for partition in partitions.values():
        asserted = {
            row["target"]["logical_target_key"]
            for row in manifest["assertions"]
            if row["assertion_id"] in partition["planned_assertion_ids"]
        }
        coverage_defects.extend(
            {
                "classification": "TRUTH_COVERAGE_DEFECT",
                "partition_id": partition["partition_id"],
                "universe_id": partition["universe_id"],
                "logical_target_key": key,
            }
            for key in universes[partition["universe_id"]]
            if key not in asserted
        )

    counts = Counter(
        row["detection"] for row in reports if row["state"] == "SCORED"
    )
    states = Counter(row["state"] for row in reports)
    unmatched_counts = Counter(row["classification"] for row in unmatched)
    for name in ("TP", "FP", "TN", "FN"):
        counts.setdefault(name, 0)
    for name in ("SCORED", "INVALID", "UNAVAILABLE", "NOT_EVALUATED"):
        states.setdefault(name, 0)
    for name in (
        "TRUTH_COVERAGE_DEFECT",
        "OUT_OF_SCOPE_PREDICTION",
        "SCOPE_MISMATCH",
        "INVALID",
    ):
        unmatched_counts.setdefault(name, 0)
    unmatched_counts["TRUTH_COVERAGE_DEFECT"] = len(coverage_defects)

    return MatchResult(
        assertions=tuple(reports),
        unmatched=tuple(unmatched),
        coverage_defects=tuple(coverage_defects),
        counts=MappingProxyType(dict(counts)),
        state_counts=MappingProxyType(dict(states)),
        unmatched_counts=MappingProxyType(dict(unmatched_counts)),
        partition_invalid=bool(
            coverage_defects
            or invalid_prediction_partitions
            or states["INVALID"]
            or unmatched_counts["INVALID"]
        ),
        invalid_prediction_categories=frozenset(
            category
            for _, category in invalid_prediction_partitions
        ),
    )


__all__ = ["MatchResult", "MatcherError", "match_partition"]
