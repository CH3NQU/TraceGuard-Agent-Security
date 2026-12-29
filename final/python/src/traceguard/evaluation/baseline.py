"""决策基线所需的合成输入与访问控制策略调用。"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from copy import deepcopy
import json
from pathlib import Path
from typing import Any

from traceguard.evaluation.decision import benchmark_decision_case


LoadContext = Callable[[str, Path], dict | None]
EvaluateAccess = Callable[[dict | None, dict], list[dict]]


def write_context_fixture(
    path: Path,
    *,
    target_context: Mapping[str, Any],
    record_count: int = 1000,
) -> None:
    """写入合成身份上下文，并将目标记录放在最后一行。"""

    if (
        isinstance(record_count, bool)
        or not isinstance(record_count, int)
        or record_count <= 0
    ):
        raise ValueError("record_count must be a positive integer")
    if not isinstance(target_context, Mapping):
        raise ValueError("target_context must be a mapping")

    target = deepcopy(dict(target_context))
    target_trace_id = target.get("ref", {}).get("context_id")
    if not isinstance(target_trace_id, str) or not target_trace_id:
        raise ValueError("target_context requires a non-empty trace_id")

    records: list[dict[str, Any]] = []
    used_trace_ids = {target_trace_id}
    for index in range(record_count - 1):
        filler = deepcopy(target)
        filler_trace_id = f"traceguard-benchmark-filler-{index:06d}"
        while filler_trace_id in used_trace_ids:
            filler_trace_id += "-filler"
        used_trace_ids.add(filler_trace_id)
        filler["ref"]["context_id"] = filler_trace_id
        if isinstance(filler.get("event_id"), str):
            filler["event_id"] = f"traceguard-benchmark-event-{index:06d}"
        records.append(filler)
    records.append(target)

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(
            json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n"
            for record in records
        ),
        encoding="utf-8",
    )


def measure_policy_case(
    *,
    case_name: str,
    trace_id: str,
    context_path: Path,
    event: dict,
    expected_outcome: str,
    warmup_iterations: int,
    measured_iterations: int,
    logical_cpus: int,
    load_context: LoadContext | None = None,
    evaluate: EvaluateAccess | None = None,
) -> dict[str, Any]:
    """将上下文加载与策略判定作为一个操作测量。"""

    if load_context is None:
        from traceguard.trusted_context import process_ledger

        load_context = lambda context_id, path: process_ledger(path).resolve(context_id, 'opspilot-app')
    if evaluate is None:
        from traceguard.policy import evaluate_access

        evaluate = evaluate_access

    def operation() -> str:
        context = load_context(trace_id, context_path)
        if context is None:
            raise RuntimeError(f"context not found for trace_id {trace_id!r}")
        findings = evaluate(context, event)
        return "block" if findings else "allow"

    return benchmark_decision_case(
        case_name=case_name,
        operation=operation,
        expected_outcome=expected_outcome,
        warmup_iterations=warmup_iterations,
        measured_iterations=measured_iterations,
        logical_cpus=logical_cpus,
    )


__all__ = [
    "measure_policy_case",
    "write_context_fixture",
]
