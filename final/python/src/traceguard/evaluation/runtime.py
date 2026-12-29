"""解析并汇总 AgentRange 运行时基准数据，不执行回放。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
from math import isfinite
import re
from typing import Any

from traceguard.evaluation import (
    parse_size,
    summarize_latencies,
    summarize_resources,
)


DEFAULT_MINIMUM_RUNS = 30
DEFAULT_MINIMUM_SECONDS = 20.0
DEFAULT_MAXIMUM_RUNS = 200
DEFAULT_MINIMUM_RESOURCE_WINDOWS = 5

_INSTANCE_PATTERNS = (
    re.compile(r"\binstance_id\s*[:=]\s*([A-Za-z0-9_.-]+)"),
    re.compile(r"(?:开始回放|回放完成)\s+([A-Za-z0-9_.-]+)"),
)


def _finite_number(value: Any, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    number = float(value)
    if not isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    return number


def measurement_should_continue(
    *,
    run_count: int,
    elapsed_seconds: int | float,
    minimum_runs: int = DEFAULT_MINIMUM_RUNS,
    minimum_seconds: int | float = DEFAULT_MINIMUM_SECONDS,
    maximum_runs: int = DEFAULT_MAXIMUM_RUNS,
) -> bool:
    """判断测量是否还需要再执行一次回放。"""

    for name, value in (
        ("run_count", run_count),
        ("minimum_runs", minimum_runs),
        ("maximum_runs", maximum_runs),
    ):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{name} must be an integer")
    elapsed = _finite_number(elapsed_seconds, name="elapsed_seconds")
    minimum_duration = _finite_number(
        minimum_seconds,
        name="minimum_seconds",
    )

    if run_count < 0 or elapsed < 0:
        raise ValueError("measurement progress must be non-negative")
    if minimum_runs <= 0 or minimum_duration <= 0:
        raise ValueError("measurement minimums must be positive")
    if maximum_runs < minimum_runs:
        raise ValueError("maximum_runs must be at least minimum_runs")

    if run_count >= maximum_runs:
        return False
    return run_count < minimum_runs or elapsed < minimum_duration


def parse_replay_instance_id(output: str) -> str:
    """从回放的标准输出中提取唯一明确的实例标识。"""

    if not isinstance(output, str):
        raise ValueError("output must be a string")

    candidates: list[str] = []
    for line in output.splitlines():
        stripped = line.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                value = json.loads(stripped)
            except json.JSONDecodeError:
                value = None
            if isinstance(value, dict):
                instance_id = value.get("instance_id")
                if isinstance(instance_id, str) and instance_id:
                    candidates.append(instance_id)

        for pattern in _INSTANCE_PATTERNS:
            candidates.extend(pattern.findall(line))

    unique = list(dict.fromkeys(candidates))
    if len(unique) != 1:
        if not unique:
            raise ValueError("replay output does not contain an instance_id")
        raise ValueError(f"replay output contains conflicting instance ids: {unique}")
    return unique[0]


def parse_docker_stats(
    record: Mapping[str, Any],
    *,
    sample_index: int,
    service: str,
) -> dict[str, int | float | str]:
    """把一条 Docker stats JSON 记录转换为统一采样结构。"""

    if not isinstance(record, Mapping):
        raise ValueError("Docker stats record must be a mapping")
    if (
        isinstance(sample_index, bool)
        or not isinstance(sample_index, int)
        or sample_index < 0
    ):
        raise ValueError("sample_index must be a non-negative integer")
    if not isinstance(service, str) or not service:
        raise ValueError("service must be a non-empty string")

    cpu_text = record.get("CPUPerc")
    memory_text = record.get("MemUsage")
    if not isinstance(cpu_text, str) or not cpu_text.strip().endswith("%"):
        raise ValueError("CPUPerc must be a percentage string")
    if not isinstance(memory_text, str) or "/" not in memory_text:
        raise ValueError("MemUsage must contain current and limit values")

    try:
        cpu_percent = float(cpu_text.strip()[:-1])
    except ValueError as exc:
        raise ValueError(f"invalid CPUPerc: {cpu_text!r}") from exc
    if not isfinite(cpu_percent) or cpu_percent < 0:
        raise ValueError("CPUPerc must be finite and non-negative")

    current_memory = memory_text.split("/", 1)[0].strip()
    return {
        "sample_index": sample_index,
        "service": service,
        "cpu_percent": cpu_percent,
        "memory_bytes": parse_size(current_memory),
    }


def summarize_runtime_case(
    replays: Sequence[Mapping[str, Any]],
    resources: Sequence[Mapping[str, Any]],
    *,
    logical_cpus: int,
    minimum_resource_windows: int = DEFAULT_MINIMUM_RESOURCE_WINDOWS,
) -> dict[str, Any]:
    """汇总回放正确性、时延和 Docker 资源采样。"""

    if not replays:
        raise ValueError("replays must not be empty")
    if (
        isinstance(minimum_resource_windows, bool)
        or not isinstance(minimum_resource_windows, int)
        or minimum_resource_windows < 0
    ):
        raise ValueError("minimum_resource_windows must be non-negative")

    durations_ns: list[float] = []
    success_count = 0
    for replay in replays:
        if not isinstance(replay, Mapping):
            raise ValueError("each replay must be a mapping")
        instance_id = replay.get("instance_id")
        duration_ns = replay.get("duration_ns")
        success = replay.get("success")
        if not isinstance(instance_id, str) or not instance_id:
            raise ValueError("each replay requires a non-empty instance_id")
        duration = _finite_number(duration_ns, name="duration_ns")
        if duration < 0:
            raise ValueError("duration_ns must be non-negative")
        if not isinstance(success, bool):
            raise ValueError("success must be a boolean")
        durations_ns.append(duration)
        success_count += int(success)

    sample_windows = {
        resource.get("sample_index")
        for resource in resources
        if isinstance(resource, Mapping)
    }
    if len(sample_windows) < minimum_resource_windows:
        raise ValueError(
            f"runtime measurement requires at least "
            f"{minimum_resource_windows} resource sample windows"
        )

    run_count = len(replays)
    return {
        "run_count": run_count,
        "success_count": success_count,
        "success_rate": success_count / run_count,
        "latency": summarize_latencies(durations_ns),
        "resources": (
            summarize_resources(
                resources,
                logical_cpus=logical_cpus,
            )
            if resources
            else None
        ),
    }


def calculate_latency_overhead(
    *,
    baseline_p50_ms: int | float,
    protected_p50_ms: int | float,
) -> dict[str, float]:
    """比较正常请求在开启防护时的 p50 时延与无防护基线。"""

    baseline = _finite_number(baseline_p50_ms, name="baseline_p50_ms")
    protected = _finite_number(protected_p50_ms, name="protected_p50_ms")
    if baseline <= 0:
        raise ValueError("baseline_p50_ms must be positive")
    if protected < 0:
        raise ValueError("protected_p50_ms must be non-negative")

    added = protected - baseline
    return {
        "added_p50_ms": added,
        "relative_percent": added / baseline * 100,
    }


__all__ = [
    "calculate_latency_overhead",
    "measurement_should_continue",
    "parse_docker_stats",
    "parse_replay_instance_id",
    "summarize_runtime_case",
]
