"""TraceGuard 性能评测共用的统计函数。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from math import ceil, isfinite
from statistics import fmean
from typing import Any
import re


_SIZE_PATTERN = re.compile(r"^([0-9]+(?:\.[0-9]+)?)(B|KiB|MiB|GiB)$")
_SIZE_MULTIPLIERS = {
    "B": 1,
    "KiB": 1024,
    "MiB": 1024**2,
    "GiB": 1024**3,
}


def _finite_number(value: Any, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")

    number = float(value)
    if not isfinite(number):
        raise ValueError(f"{name} must be a finite number")
    return number


def nearest_rank(values: Sequence[int | float], percentile: float) -> int | float:
    """对非空样本按最近秩法计算百分位数。"""

    if not values:
        raise ValueError("values must not be empty")

    percentile_value = _finite_number(percentile, name="percentile")
    if not 0 < percentile_value <= 1:
        raise ValueError("percentile must be in the interval (0, 1]")

    ordered = sorted(
        _finite_number(value, name="sample") for value in values
    )
    index = ceil(percentile_value * len(ordered)) - 1
    return ordered[index]


def summarize_latencies(samples_ns: Sequence[int | float]) -> dict[str, int | float]:
    """将纳秒时延样本换算为毫秒并汇总。"""

    if not samples_ns:
        raise ValueError("samples_ns must not be empty")

    samples = [
        _finite_number(sample, name="latency sample") for sample in samples_ns
    ]
    if any(sample < 0 for sample in samples):
        raise ValueError("latency samples must be non-negative")

    samples_ms = [sample / 1_000_000 for sample in samples]
    return {
        "count": len(samples_ms),
        "mean_ms": fmean(samples_ms),
        "p50_ms": nearest_rank(samples_ms, 0.50),
        "p95_ms": nearest_rank(samples_ms, 0.95),
        "p99_ms": nearest_rank(samples_ms, 0.99),
        "max_ms": max(samples_ms),
    }


def normalize_cpu(
    process_seconds: int | float,
    wall_seconds: int | float,
    logical_cpus: int,
) -> dict[str, float]:
    """返回按单核和整机分别归一化的 CPU 百分比。"""

    process_value = _finite_number(process_seconds, name="process_seconds")
    wall_value = _finite_number(wall_seconds, name="wall_seconds")
    if process_value < 0:
        raise ValueError("process_seconds must be non-negative")
    if wall_value <= 0:
        raise ValueError("wall_seconds must be positive")
    if (
        isinstance(logical_cpus, bool)
        or not isinstance(logical_cpus, int)
        or logical_cpus <= 0
    ):
        raise ValueError("logical_cpus must be a positive integer")

    single_core_percent = process_value / wall_value * 100
    return {
        "single_core_percent": single_core_percent,
        "host_normalized_percent": single_core_percent / logical_cpus,
    }


def parse_size(value: str) -> int:
    """将 ``1.5MiB`` 等 Docker 二进制容量表示解析为字节数。"""

    if not isinstance(value, str):
        raise ValueError("size must be a string")

    match = _SIZE_PATTERN.fullmatch(value.strip())
    if match is None:
        raise ValueError(f"unsupported size: {value!r}")

    amount = float(match.group(1))
    return round(amount * _SIZE_MULTIPLIERS[match.group(2)])


def _summarize_sample_group(
    samples: Sequence[tuple[float, float]],
    *,
    logical_cpus: int,
) -> dict[str, int | float]:
    cpu_values = [cpu for cpu, _ in samples]
    memory_values = [memory for _, memory in samples]
    return {
        "sample_count": len(samples),
        "cpu_mean_percent": fmean(cpu_values),
        "cpu_p95_percent": nearest_rank(cpu_values, 0.95),
        "cpu_peak_percent": max(cpu_values),
        "host_cpu_mean_percent": fmean(cpu_values) / logical_cpus,
        "host_cpu_p95_percent": nearest_rank(cpu_values, 0.95) / logical_cpus,
        "host_cpu_peak_percent": max(cpu_values) / logical_cpus,
        "memory_mean_bytes": round(fmean(memory_values)),
        "memory_peak_bytes": round(max(memory_values)),
    }


def summarize_resources(
    samples: Sequence[Mapping[str, Any]],
    *,
    logical_cpus: int,
) -> dict[str, Any]:
    """分别汇总各服务及合计的 Docker 资源采样。"""

    if not samples:
        raise ValueError("samples must not be empty")
    if (
        isinstance(logical_cpus, bool)
        or not isinstance(logical_cpus, int)
        or logical_cpus <= 0
    ):
        raise ValueError("logical_cpus must be a positive integer")

    by_service: dict[str, list[tuple[float, float]]] = {}
    by_sample: dict[int, list[tuple[float, float]]] = {}

    required_fields = {
        "sample_index",
        "service",
        "cpu_percent",
        "memory_bytes",
    }
    for sample in samples:
        if not isinstance(sample, Mapping) or not required_fields <= sample.keys():
            raise ValueError(f"resource sample requires {sorted(required_fields)}")

        sample_index = sample["sample_index"]
        if (
            isinstance(sample_index, bool)
            or not isinstance(sample_index, int)
            or sample_index < 0
        ):
            raise ValueError("sample_index must be a non-negative integer")

        service = sample["service"]
        if not isinstance(service, str) or not service:
            raise ValueError("service must be a non-empty string")

        cpu_percent = _finite_number(
            sample["cpu_percent"],
            name="cpu_percent",
        )
        memory_bytes = _finite_number(
            sample["memory_bytes"],
            name="memory_bytes",
        )
        if cpu_percent < 0 or memory_bytes < 0:
            raise ValueError("resource values must be non-negative")

        values = (cpu_percent, memory_bytes)
        by_service.setdefault(service, []).append(values)
        by_sample.setdefault(sample_index, []).append(values)

    service_summaries = {
        service: _summarize_sample_group(
            service_samples,
            logical_cpus=logical_cpus,
        )
        for service, service_samples in sorted(by_service.items())
    }
    combined_samples = [
        (
            sum(cpu for cpu, _ in sample_values),
            sum(memory for _, memory in sample_values),
        )
        for _, sample_values in sorted(by_sample.items())
    ]
    return {
        "services": service_summaries,
        "combined": _summarize_sample_group(
            combined_samples,
            logical_cpus=logical_cpus,
        ),
    }


from traceguard.evaluation.decision import benchmark_decision_case


__all__ = [
    "benchmark_decision_case",
    "nearest_rank",
    "normalize_cpu",
    "parse_size",
    "summarize_latencies",
    "summarize_resources",
]
