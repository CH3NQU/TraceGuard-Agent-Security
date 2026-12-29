"""核验评测覆盖与发布条件；校验不通过时禁止发布结论。"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence

from traceguard.evaluation.contracts import SampleAdequacy


class PublishabilityError(ValueError):
    """发布条件核验的输入格式错误时抛出。"""


def _count(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PublishabilityError(f"{name} must be a non-negative integer")
    return value


def evaluate_coverage(
    *,
    planned_assertion_ids: Sequence[str],
    result_assertion_ids: Sequence[str],
    assertion_counts: Mapping[str, int],
    truth_coverage_defects: int,
    universe_locked: bool,
    universe_membership_complete: bool,
    bindings_complete: bool,
) -> dict:
    """仅检查已冻结批次中的断言核算与覆盖。"""

    if isinstance(planned_assertion_ids, (str, bytes)) or isinstance(
        result_assertion_ids, (str, bytes)
    ):
        raise PublishabilityError("assertion IDs must be sequences")
    if not all(
        isinstance(value, str) and value
        for value in (*planned_assertion_ids, *result_assertion_ids)
    ):
        raise PublishabilityError("assertion IDs must be non-empty strings")
    if not isinstance(assertion_counts, Mapping):
        raise PublishabilityError("assertion_counts must be an object")

    reasons = []
    if Counter(planned_assertion_ids) != Counter(result_assertion_ids):
        reasons.append("planned_assertions_not_accounted_exactly_once")
    for state in ("INVALID", "UNAVAILABLE", "NOT_EVALUATED"):
        if _count(assertion_counts.get(state, 0), state) != 0:
            reasons.append(f"nonzero_{state.lower()}")
    if _count(truth_coverage_defects, "truth_coverage_defects") != 0:
        reasons.append("truth_coverage_defect")
    if universe_locked is not True:
        reasons.append("universe_not_locked_pre_execution")
    if universe_membership_complete is not True:
        reasons.append("universe_membership_incomplete")
    if bindings_complete is not True:
        reasons.append("target_bindings_incomplete")
    return {"value": not reasons, "reasons": reasons}


def _metric_status(
    metrics: Mapping[str, Mapping],
    claimed_metrics: Sequence[str],
) -> tuple[dict[str, bool], list[str]]:
    if not isinstance(metrics, Mapping):
        raise PublishabilityError("metrics must be an object")
    if isinstance(claimed_metrics, (str, bytes)) or not claimed_metrics:
        raise PublishabilityError("claimed_metrics must be a non-empty sequence")
    if len(set(claimed_metrics)) != len(claimed_metrics):
        raise PublishabilityError("claimed_metrics contains duplicates")
    statuses = {}
    reasons = []
    for name in claimed_metrics:
        if not isinstance(name, str) or not name:
            raise PublishabilityError("claimed metric names must be non-empty")
        metric = metrics.get(name)
        defined = (
            isinstance(metric, Mapping)
            and type(metric.get("metric_defined")) is bool
            and metric["metric_defined"]
        )
        statuses[name] = defined
        if not defined:
            reasons.append(f"undefined_metric:{name}")
    return statuses, reasons


def evaluate_publishability(
    *,
    metrics: Mapping[str, Mapping],
    claimed_metrics: Sequence[str],
    planned_assertion_ids: Sequence[str],
    result_assertion_ids: Sequence[str],
    assertion_counts: Mapping[str, int],
    truth_coverage_defects: int,
    universe_locked: bool,
    universe_membership_complete: bool,
    bindings_complete: bool,
    truth_positive_count: int,
    truth_negative_count: int,
    evaluator_error_count: int,
    schemas_valid: bool,
    artifact_hashes_valid: bool,
    truth_frozen_before_execution: bool,
    prediction_ledger_valid: bool,
    scope_closure_proven: bool,
    claimed_tracks: Sequence[str] = (),
    claimed_tracks_valid: Mapping[str, bool] | None = None,
    sample_adequacy: SampleAdequacy | str = SampleAdequacy.NOT_SPECIFIED,
    adequacy_required: bool = False,
    out_of_scope_predictions: int = 0,
    negative_truth_required: bool = True,
) -> dict:
    """分别报告算术结果、覆盖、发布条件与样本充分性。"""

    try:
        adequacy = SampleAdequacy(sample_adequacy)
    except (TypeError, ValueError) as error:
        raise PublishabilityError("unsupported sample adequacy") from error
    coverage = evaluate_coverage(
        planned_assertion_ids=planned_assertion_ids,
        result_assertion_ids=result_assertion_ids,
        assertion_counts=assertion_counts,
        truth_coverage_defects=truth_coverage_defects,
        universe_locked=universe_locked,
        universe_membership_complete=universe_membership_complete,
        bindings_complete=bindings_complete,
    )
    metric_defined, metric_reasons = _metric_status(metrics, claimed_metrics)
    reasons = [*coverage["reasons"], *metric_reasons]

    if _count(truth_positive_count, "truth_positive_count") == 0:
        reasons.append("no_scored_positive_truth")
    if negative_truth_required and _count(truth_negative_count, "truth_negative_count") == 0:
        reasons.append("no_scored_negative_truth")
    evaluator_errors = _count(evaluator_error_count, "evaluator_error_count")
    if evaluator_errors:
        reasons.append("evaluator_error")
    if schemas_valid is not True:
        reasons.append("invalid_required_schema")
    if artifact_hashes_valid is not True:
        reasons.append("invalid_required_artifact_hash")
    if truth_frozen_before_execution is not True:
        reasons.append("truth_not_frozen_pre_execution")
    if prediction_ledger_valid is not True:
        reasons.append("invalid_prediction_ledger")
    if scope_closure_proven is not True:
        reasons.append("scope_closure_not_proven")

    if isinstance(claimed_tracks, (str, bytes)):
        raise PublishabilityError("claimed_tracks must be a sequence")
    track_status = {} if claimed_tracks_valid is None else claimed_tracks_valid
    if not isinstance(track_status, Mapping):
        raise PublishabilityError("claimed_tracks_valid must be an object")
    for track in claimed_tracks:
        if not isinstance(track, str) or not track:
            raise PublishabilityError("claimed track names must be non-empty")
        if track_status.get(track) is not True:
            reasons.append(f"invalid_claimed_track:{track}")

    if adequacy_required and adequacy is not SampleAdequacy.ADEQUATE:
        reasons.append("sample_adequacy_not_established")

    warnings = []
    outside = _count(out_of_scope_predictions, "out_of_scope_predictions")
    if outside:
        warnings.append(f"out_of_scope_predictions:{outside}")

    corrupt = (
        evaluator_errors > 0
        or schemas_valid is not True
        or artifact_hashes_valid is not True
        or truth_frozen_before_execution is not True
        or prediction_ledger_valid is not True
    )
    publishable = not reasons
    reporting_mode = "ERROR" if corrupt else "OFFICIAL" if publishable else "EXPLORATORY"
    return {
        'metric_defined': ({name: False for name in metric_defined} if corrupt else metric_defined),
        "coverage_complete": coverage["value"],
        "publishable": publishable,
        "sample_adequacy": adequacy.value,
        "metrics": None if corrupt else dict(metrics),
        "reporting_mode": reporting_mode,
        "release_verdict": "PUBLISHABLE" if publishable else "NOT_PUBLISHABLE",
        "reasons": reasons,
        "warnings": warnings,
    }


def campaign_release_verdict(
    category_results: Mapping[str, Mapping],
    *,
    mandatory_categories: Sequence[str],
) -> dict:
    """综合所有必评类别，返回非数值的发布结论。"""

    if not isinstance(category_results, Mapping):
        raise PublishabilityError("category_results must be an object")
    if isinstance(mandatory_categories, (str, bytes)) or not all(
        isinstance(category, str) and category for category in mandatory_categories
    ):
        raise PublishabilityError("mandatory_categories must contain strings")
    reasons = []
    for category in mandatory_categories:
        result = category_results.get(category)
        if not isinstance(result, Mapping):
            reasons.append(f"missing_mandatory_category:{category}")
        elif result.get("publishable") is not True:
            reasons.append(f"mandatory_category_not_publishable:{category}")
    return {
        "publishable": not reasons,
        "release_verdict": "PUBLISHABLE" if not reasons else "NOT_PUBLISHABLE",
        "mandatory_categories": list(mandatory_categories),
        "reasons": reasons,
    }


__all__ = [
    "PublishabilityError",
    "campaign_release_verdict",
    "evaluate_coverage",
    "evaluate_publishability",
]
