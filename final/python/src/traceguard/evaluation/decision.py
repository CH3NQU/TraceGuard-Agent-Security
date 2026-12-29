"""测量本地决策路径的性能。"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any
import time

from traceguard.evaluation import normalize_cpu, summarize_latencies


def _process_rss_bytes() -> tuple[int, int]:
    """从 Linux procfs 读取当前与峰值常驻内存（RSS）。"""

    values: dict[str, int] = {}
    try:
        status = Path("/proc/self/status").read_text(encoding="utf-8")
    except OSError as exc:
        raise RuntimeError("Linux /proc is required for RSS measurement") from exc

    for line in status.splitlines():
        name, separator, remainder = line.partition(":")
        if separator and name in {"VmRSS", "VmHWM"}:
            fields = remainder.split()
            if len(fields) != 2 or fields[1] != "kB":
                raise RuntimeError(f"unexpected /proc RSS value: {line!r}")
            values[name] = int(fields[0]) * 1024

    if "VmRSS" not in values or "VmHWM" not in values:
        raise RuntimeError("/proc/self/status does not expose VmRSS and VmHWM")
    return values["VmRSS"], max(values["VmRSS"], values["VmHWM"])


def benchmark_decision_case(
    *,
    case_name: str,
    operation: Callable[[], str],
    expected_outcome: str,
    warmup_iterations: int,
    measured_iterations: int,
    logical_cpus: int,
) -> dict[str, Any]:
    """测量一次固定的放行或阻断判定。"""

    if not isinstance(case_name, str) or not case_name:
        raise ValueError("case_name must be a non-empty string")
    if not callable(operation):
        raise ValueError("operation must be callable")
    if not isinstance(expected_outcome, str) or not expected_outcome:
        raise ValueError("expected_outcome must be a non-empty string")
    if (
        isinstance(warmup_iterations, bool)
        or not isinstance(warmup_iterations, int)
        or warmup_iterations < 0
    ):
        raise ValueError("warmup_iterations must be a non-negative integer")
    if (
        isinstance(measured_iterations, bool)
        or not isinstance(measured_iterations, int)
        or measured_iterations <= 0
    ):
        raise ValueError("measured_iterations must be a positive integer")
    if (
        isinstance(logical_cpus, bool)
        or not isinstance(logical_cpus, int)
        or logical_cpus <= 0
    ):
        raise ValueError("logical_cpus must be a positive integer")

    for _ in range(warmup_iterations):
        outcome = operation()
        if outcome != expected_outcome:
            raise RuntimeError(
                f"unexpected outcome for {case_name!r}: "
                f"expected {expected_outcome!r}, got {outcome!r}"
            )

    rss_before_bytes, rss_peak_before_bytes = _process_rss_bytes()

    latencies_ns: list[int] = []
    outcomes: Counter[str] = Counter()
    process_start_ns = time.process_time_ns()
    wall_start_ns = time.perf_counter_ns()

    for _ in range(measured_iterations):
        iteration_start_ns = time.perf_counter_ns()
        outcome = operation()
        latencies_ns.append(time.perf_counter_ns() - iteration_start_ns)
        if outcome != expected_outcome:
            raise RuntimeError(
                f"unexpected outcome for {case_name!r}: "
                f"expected {expected_outcome!r}, got {outcome!r}"
            )
        outcomes[outcome] += 1

    wall_elapsed_ns = max(time.perf_counter_ns() - wall_start_ns, 1)
    process_elapsed_ns = time.process_time_ns() - process_start_ns
    rss_after_bytes, rss_peak_after_bytes = _process_rss_bytes()
    rss_peak_bytes = max(
        rss_peak_before_bytes,
        rss_peak_after_bytes,
    )

    return {
        "case": case_name,
        "warmup_iterations": warmup_iterations,
        "measured_iterations": measured_iterations,
        "outcome_counts": dict(sorted(outcomes.items())),
        "samples_ns": latencies_ns,
        "latency": summarize_latencies(latencies_ns),
        "cpu": normalize_cpu(
            process_elapsed_ns / 1_000_000_000,
            wall_elapsed_ns / 1_000_000_000,
            logical_cpus,
        ),
        "memory": {
            "rss_before_bytes": rss_before_bytes,
            "rss_after_bytes": rss_after_bytes,
            "rss_current_bytes": rss_after_bytes,
            "rss_peak_bytes": rss_peak_bytes,
        },
    }
