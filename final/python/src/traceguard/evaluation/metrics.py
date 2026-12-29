"""精确计算评测指标，并在允许的范围内进行微平均汇总。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence

from traceguard.evaluation.contracts import (
    CATEGORY_CONTRACTS,
    RiskCategory,
    SampleAdequacy,
)


class MetricError(ValueError):
    """指标输入或汇总范围无效时抛出。"""


CONFUSION_NAMES = ("TP", "FP", "TN", "FN")
STATE_NAMES = ("SCORED", "INVALID", "UNAVAILABLE", "NOT_EVALUATED")
UNMATCHED_NAMES = ("TRUTH_COVERAGE_DEFECT", "OUT_OF_SCOPE_PREDICTION")
COUNT_NAMES = CONFUSION_NAMES + STATE_NAMES + UNMATCHED_NAMES
REPORTING_MODES = frozenset({"OFFICIAL", "EXPLORATORY", "ERROR"})


def _count(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MetricError(f"{name} must be a non-negative integer")
    return value


def _counts(values: Mapping[str, int], names: Sequence[str]) -> dict[str, int]:
    if not isinstance(values, Mapping):
        raise MetricError("counts must be an object")
    return {name: _count(values.get(name, 0), name) for name in names}


def _metric(numerator: int, denominator: int, zero_status: str) -> dict:
    if denominator == 0:
        return {
            "value": None,
            "status": zero_status,
            "metric_defined": False,
            "numerator": numerator,
            "denominator": denominator,
        }
    return {
        "value": numerator / denominator,
        "status": "defined",
        "metric_defined": True,
        "numerator": numerator,
        "denominator": denominator,
    }


def _f1(precision: Mapping, recall: Mapping, counts: Mapping) -> dict:
    if not precision["metric_defined"] or not recall["metric_defined"]:
        return {
            "value": None,
            "status": "undefined_input_metric",
            "metric_defined": False,
            "numerator": None,
            "denominator": None,
        }
    numerator = 2 * counts['TP']
    denominator = 2 * counts['TP'] + counts['FP'] + counts['FN']
    return {
        "value": 0 if denominator == 0 else numerator / denominator,
        "status": "defined",
        "metric_defined": True,
        "numerator": numerator,
        "denominator": denominator,
    }


def compute_metrics(counts: Mapping[str, int]) -> dict[str, dict]:
    """计算契约规定的五项指标；分母为零时不以零值替代。"""

    values = _counts(counts, CONFUSION_NAMES)
    precision = _metric(
        values["TP"],
        values["TP"] + values["FP"],
        "undefined_no_predicted_positive",
    )
    recall = _metric(
        values["TP"],
        values["TP"] + values["FN"],
        "undefined_no_truth_positive",
    )
    fpr = _metric(
        values["FP"],
        values["FP"] + values["TN"],
        "undefined_no_truth_negative",
    )
    fnr = _metric(
        values["FN"],
        values["TP"] + values["FN"],
        "undefined_no_truth_positive",
    )
    return {
        "precision": precision,
        "recall": recall,
        "fpr": fpr,
        "fnr": fnr,
        'f1': _f1(precision, recall, values),
    }


def category_report(
    category: RiskCategory | str,
    confusion_counts: Mapping[str, int],
    *,
    state_counts: Mapping[str, int] | None = None,
    unmatched_counts: Mapping[str, int] | None = None,
    reporting_mode: str = "OFFICIAL",
    sample_adequacy: SampleAdequacy | str = SampleAdequacy.NOT_SPECIFIED,
) -> dict:
    """从匹配器原始计数构建单个类别的主要结果。"""

    try:
        normalized_category = RiskCategory(category)
        adequacy = SampleAdequacy(sample_adequacy)
    except (TypeError, ValueError) as error:
        raise MetricError("unsupported category or sample adequacy") from error
    if reporting_mode not in REPORTING_MODES:
        raise MetricError("unsupported reporting mode")

    confusion = _counts(confusion_counts, CONFUSION_NAMES)
    states = _counts({} if state_counts is None else state_counts, STATE_NAMES)
    unmatched = _counts(
        {} if unmatched_counts is None else unmatched_counts,
        UNMATCHED_NAMES,
    )
    states["SCORED"] = sum(confusion.values())
    counts = {**confusion, **states, **unmatched}
    contract = CATEGORY_CONTRACTS[normalized_category]
    return {
        "category": normalized_category.value,
        "domain": contract.domain.value,
        "scope_type": contract.scope.value,
        "compatibility_key": f"{contract.domain.value}:{contract.scope.value}",
        "counts": counts,
        "metrics": compute_metrics(confusion),
        "reporting_mode": reporting_mode,
        "sample_adequacy": adequacy.value,
    }


def micro_aggregate(category_reports: Sequence[Mapping]) -> dict:
    """只在规定的同一领域与作用域内累加原始计数。"""

    if not category_reports:
        raise MetricError("micro aggregation requires category reports")
    if not all(isinstance(report, Mapping) for report in category_reports):
        raise MetricError("category reports must be objects")
    for report in category_reports:
        try:
            category = RiskCategory(report.get("category"))
        except (TypeError, ValueError) as error:
            raise MetricError("category report has unsupported category") from error
        contract = CATEGORY_CONTRACTS[category]
        expected_key = f"{contract.domain.value}:{contract.scope.value}"
        if (
            report.get("domain") != contract.domain.value
            or report.get("scope_type") != contract.scope.value
            or report.get("compatibility_key") != expected_key
        ):
            raise MetricError("category report has a non-canonical compatibility key")
    keys = {report.get("compatibility_key") for report in category_reports}
    if len(keys) != 1 or None in keys:
        raise MetricError("cannot aggregate incompatible domain or scope types")
    expected_keys = {
        f"{contract.domain.value}:{contract.scope.value}"
        for contract in CATEGORY_CONTRACTS.values()
    }
    compatibility_key = next(iter(keys))
    if compatibility_key not in expected_keys:
        raise MetricError("unsupported compatibility key")

    totals = {name: 0 for name in COUNT_NAMES}
    for report in category_reports:
        counts = report.get("counts")
        if not isinstance(counts, Mapping):
            raise MetricError("category report requires counts")
        for name in COUNT_NAMES:
            totals[name] += _count(counts.get(name, 0), name)
    modes = {report.get("reporting_mode") for report in category_reports}
    mode = (
        "ERROR"
        if "ERROR" in modes
        else "EXPLORATORY"
        if "EXPLORATORY" in modes
        else "OFFICIAL"
    )
    return {
        "aggregation": "micro",
        "compatibility_key": compatibility_key,
        "counts": totals,
        "metrics": None if mode == "ERROR" else compute_metrics(totals),
        "reporting_mode": mode,
        "sample_adequacy": SampleAdequacy.NOT_SPECIFIED.value,
    }


__all__ = [
    "COUNT_NAMES",
    "MetricError",
    "category_report",
    "compute_metrics",
    "micro_aggregate",
]
