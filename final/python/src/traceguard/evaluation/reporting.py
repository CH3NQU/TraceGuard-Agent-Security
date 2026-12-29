"""收集环境元数据，并原子写入 JSON 结果文件。"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import json
import math
from pathlib import Path
import platform
import re
import subprocess
from statistics import median
from typing import Any
from traceguard.evaluation import summarize_latencies


def summarize_measurement_records(records, *, expected_counts=None):
    """复用统计消费同轮原始区间；嵌套和不同口径分别统计，不相加。"""
    groups, seen, missing_by_scope = {}, set(), {}
    outcomes = {}
    duplicate = invalid = 0
    for row in records:
        if not isinstance(row, dict) or not row.get("span_id"):
            invalid += 1
            continue
        identity = row["span_id"]
        if identity in seen:
            duplicate += 1
            continue
        seen.add(identity)
        start, end = row.get("start", {}), row.get("end", {})
        elapsed = row.get("elapsed_ms")
        key = str(row.get("kind", "unknown"))
        for label in (row.get("component"), row.get("path")):
            if label:
                key += ":" + str(label)
        if type(row.get("task_request")) is bool:
            key += ":task" if row["task_request"] else ":non_task"
        if (row.get("measurement_valid") is not True or not isinstance(elapsed, (int, float))
                or isinstance(elapsed, bool) or not math.isfinite(elapsed) or elapsed < 0
                or not isinstance(start, dict) or not isinstance(end, dict)
                or not isinstance(start.get("monotonic_ns"), int) or not isinstance(end.get("monotonic_ns"), int)
                or end["monotonic_ns"] < start["monotonic_ns"] or start.get("pid") != end.get("pid")):
            invalid += 1
            missing_by_scope[key] = missing_by_scope.get(key, 0) + 1
            continue
        groups.setdefault(key, []).append((end["monotonic_ns"] - start["monotonic_ns"]))
        outcome = outcomes.setdefault(key, {"error_count": 0, "incomplete_response_count": 0,
                                            "completion_metadata_missing_count": 0})
        outcome["error_count"] += bool(row.get("error"))
        completion = "response_complete" if row.get("kind") in {"official_http_client", "tool_http_client"} else "response_send_completed" if row.get("kind") in {"protected_http_handler", "gateway_task_handler"} else None
        if completion:
            outcome["incomplete_response_count"] += row.get(completion) is False
            outcome["completion_metadata_missing_count"] += type(row.get(completion)) is not bool
        points = row.get("points", {})
        if isinstance(points, dict):
            stages = {"handler_to_decision": (start, points.get("decision_end")),
                      "decision_only": (points.get("decision_start"), points.get("decision_end")),
                      "handler_to_disposition": (start, points.get("disposition")),
                      "decision_to_response_sent": (points.get("decision_end"), points.get("response_sent")),
                      "binding": (points.get("binding_start"), points.get("binding_end")),
                      "upstream_wait": (points.get("upstream_start"), points.get("upstream_end"))}
            for name, (first, last) in stages.items():
                if (isinstance(first, dict) and isinstance(last, dict)
                        and type(first.get("monotonic_ns")) is int and type(last.get("monotonic_ns")) is int
                        and first.get("pid") == last.get("pid") == start.get("pid")
                        and start["monotonic_ns"] <= first["monotonic_ns"] <= last["monotonic_ns"] <= end["monotonic_ns"]):
                    groups.setdefault(key + ":" + name, []).append(last["monotonic_ns"] - first["monotonic_ns"])
                elif isinstance(first, dict) and isinstance(last, dict):
                    stage_key = key + ":" + name
                    missing_by_scope[stage_key] = missing_by_scope.get(stage_key, 0) + 1
    scopes = {}
    for name in sorted(set(groups) | set(expected_counts or {}) | set(missing_by_scope)):
        values = groups.get(name, [])
        expected = (expected_counts or {}).get(name)
        missing = max(0, expected-len(values)) if expected is not None else None
        bad = missing_by_scope.get(name, 0)
        outcome = outcomes.get(name, {})
        exceed = sum(value >= 1_000_000_000 for value in values)
        unknown = not values or bad or missing or any(outcome.values())
        scopes[name] = {
            **(summarize_latencies(values) if values else {"count": 0, **dict.fromkeys(("mean_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms"))}),
            "min_ms": min(values)/1e6 if values else None,
            "median_ms": median(values)/1e6 if values else None,
            "greater_or_equal_1s_count": exceed, "under_1s_count": len(values)-exceed,
            "expected_count": expected, "missing_count": missing, "invalid_count": bad, **outcome,
            "declared_under_1s": {"operator": "<", "threshold_ms": 1000,
                "statistic": "every observed interval", "population": "expected intervals" if expected is not None else "observed intervals only; expected population unknown",
                "verdict": "FAIL" if exceed else "NOT_ESTABLISHED" if unknown else "PASS"},
        }
    return {"scopes": scopes,
            "duplicate_count": duplicate, "invalid_or_missing_count": invalid,
            "verdict": "NOT_ESTABLISHED", "scope": "CURRENT_SUPPLIED_RECORDS; SEPARATE_SCOPES_NOT_ADDED",
            "percentile_method": "nearest-rank; median is arithmetic middle for even counts",
            "official_uncertainty": "Official response boundary, percentile and permitted failures are unspecified; declared comparisons are not official acceptance.",
            "interval_semantics": {
                "official_http_client": "non-streaming response fully read; includes transport and server/model waiting; login and /run have separate paths",
                "official_replay_task": "original replay including login and synchronous model waiting; excludes trajectory administration",
                "handler": "handler entry through response write/flush; excludes socket backlog and client acknowledgement",
                "decision_to_response_sent": "disposition and response write, including any upstream waiting after decision",
                "aggregation": "nested task, client, handler and stage intervals are reported separately, never summed; no model waiting subtracted",
            }}


REPOSITORY_ROOT = Path(__file__).resolve().parents[3]


def _git_output(
    arguments: Sequence[str],
    *,
    repository_root: Path = REPOSITORY_ROOT,
) -> str | None:
    if not (repository_root / ".git").exists():
        return None
    try:
        result = subprocess.run(
            ["git", *arguments],
            cwd=repository_root,
            check=True,
            capture_output=True,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return None
    return result.stdout.strip()


def source_provenance(repository_root: Path) -> dict:
    """Read this checkout or archive's declared version, never a parent repository.

    A ZIP declaration cannot establish that unpacked files remain unmodified.
    """
    root = Path(repository_root)
    head = _git_output(("rev-parse", "HEAD"), repository_root=root)
    if head:
        status = _git_output(("status", "--porcelain"), repository_root=root)
        return {"branch": _git_output(("branch", "--show-current"), repository_root=root),
                "source_head": head, "source_dirty": bool(status) if status is not None else None,
                "source_kind": "git"}
    try:
        fields = dict(line.split("=", 1) for line in (root / "SOURCE_VERSION").read_text().splitlines() if "=" in line)
    except (OSError, UnicodeError):
        fields = {}
    declared = fields.get("commit", "")
    return {"branch": None, "source_head": declared if re.fullmatch(r"[0-9a-f]{40}", declared) else None,
            "source_dirty": None, "source_kind": "source_archive" if fields else "unknown"}


def collect_environment(
    logical_cpus: int,
    *,
    repository_root: Path = REPOSITORY_ROOT,
) -> dict[str, Any]:
    """收集解释基准测量结果所需的主机信息。"""

    source = source_provenance(repository_root)
    return {
        "git_commit": source["source_head"],
        "git_dirty": source["source_dirty"],
        "python_version": platform.python_version(),
        "kernel": platform.release(),
        "logical_cpus": logical_cpus,
    }


def write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + chr(10), encoding='utf-8')


__all__ = [
    "collect_environment",
    "write_json",
]
