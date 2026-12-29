#!/usr/bin/env python3
"""测量真实 AgentRange 回放时延及 TraceGuard 容器资源。"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from statistics import fmean, median
from typing import Any

from traceguard.evaluation.reporting import collect_environment, write_json
from traceguard.evaluation.sampling import stamp
from traceguard.evaluation import normalize_cpu, nearest_rank
from traceguard.evaluation.runtime import (
    DEFAULT_MAXIMUM_RUNS,
    DEFAULT_MINIMUM_RUNS,
    DEFAULT_MINIMUM_SECONDS,
    calculate_latency_overhead,
    measurement_should_continue,
    parse_docker_stats,
    parse_replay_instance_id,
    summarize_runtime_case,
)


DEFAULT_WARMUPS = 3
DEFAULT_TIMEOUT_SECONDS = 120.0
DEFAULT_SAMPLE_INTERVAL_SECONDS = 1.0
DEFAULT_EVENTS_PATH = Path("artifacts/trusted-runtime/events.jsonl")
PERFORMANCE_DIRECTORY = Path("artifacts/performance")
REPLAY_SCRIPT = Path(__file__).resolve().with_name("replay_one.py")
TRACEGUARD_SERVICES = (
    "traceguard-gateway",
    "traceguard-collector",
    "traceguard-langflow-observer",
)
ALLOWED_CASES = {
    ("baseline", "B-SUP"),
    ("protected", "B-SUP"),
    ("protected", "C2-A"),
}

RunCommand = Callable[..., subprocess.CompletedProcess[str]]


def validate_case(mode: str, scenario: str) -> None:
    if (mode, scenario) not in ALLOWED_CASES:
        raise ValueError(
            "allowed runtime cases are baseline+B-SUP, "
            "protected+B-SUP, and protected+C2-A"
        )


def default_output_path(mode: str, scenario: str) -> Path:
    validate_case(mode, scenario)
    scenario_slug = scenario.lower()
    return PERFORMANCE_DIRECTORY / f"runtime-{mode}-{scenario_slug}.json"


def discover_traceguard_containers(
    *,
    run_command: RunCommand = subprocess.run,
) -> dict[str, str]:
    """为每个 Compose 服务查找唯一运行中的容器。"""

    containers: dict[str, str] = {}
    for service in TRACEGUARD_SERVICES:
        command = [
            "docker",
            "ps",
            "--no-trunc",
            "--format",
            "{{.ID}}",
            "--filter",
            "label=com.docker.compose.project=" + os.environ.get("TRACEGUARD_COMPOSE_PROJECT", "traceguard"),
            "--filter",
            f"label=com.docker.compose.service={service}",
        ]
        result = run_command(
            command,
            check=True,
            capture_output=True,
            text=True,
        )
        container_ids = [
            line.strip() for line in result.stdout.splitlines() if line.strip()
        ]
        if len(container_ids) != 1:
            raise RuntimeError(
                f"expected one running {service} container, "
                f"found {len(container_ids)}"
            )
        containers[service] = container_ids[0]
    return containers


def collect_docker_stats(
    containers: Mapping[str, str],
    *,
    sample_index: int,
    run_command: RunCommand = subprocess.run,
    clock_ns: Callable[[], int] = time.monotonic_ns,
) -> list[dict[str, int | float | str]]:
    """在同一 Docker stats 采样窗口内采集全部受保护服务。"""

    if set(containers) != set(TRACEGUARD_SERVICES):
        raise ValueError("containers must include all TraceGuard services")
    container_ids = list(containers.values())
    command = [
        "docker",
        "stats",
        "--no-stream",
        "--no-trunc",
        "--format",
        "{{json .}}",
        *container_ids,
    ]
    collection_started_ns = clock_ns()
    result = run_command(
        command,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )

    records_by_id: dict[str, dict[str, Any]] = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"invalid docker stats JSON: {line!r}") from exc
        if not isinstance(record, dict):
            raise RuntimeError("docker stats row must be a JSON object")
        container_id = record.get("ID") or record.get("Container")
        if not isinstance(container_id, str) or not container_id:
            raise RuntimeError("docker stats row does not contain a container ID")
        if container_id in records_by_id:
            raise RuntimeError(f"duplicate docker stats row for {container_id}")
        records_by_id[container_id] = record

    sampled_monotonic_ns = clock_ns()
    samples: list[dict[str, int | float | str]] = []
    for service, container_id in containers.items():
        record = records_by_id.get(container_id)
        if record is None:
            raise RuntimeError(f"docker stats omitted {service} ({container_id})")
        sample = parse_docker_stats(
            record,
            sample_index=sample_index,
            service=service,
        )
        sample["sampled_monotonic_ns"] = sampled_monotonic_ns
        sample.update(container_id=container_id, collection_started_monotonic_ns=collection_started_ns,
                      collection_finished_monotonic_ns=sampled_monotonic_ns, raw=dict(record))
        samples.append(sample)
    return samples


def collect_container_cpu_times(containers, *, run_command=subprocess.run, boundary):
    """Read cumulative cgroup-v2 CPU time for the frozen exact container IDs.

    The exec/read cost remains included. Unsupported/unavailable counters are
    unknown; Docker CPU percentages are never converted into CPU seconds.
    """
    samples = []
    for service, container_id in containers.items():
        row = dict(service=service, container_id=container_id, boundary=boundary,
                   start=stamp(), cpu_seconds=None, unit='seconds',
                   source='/sys/fs/cgroup/cpu.stat usage_usec', error=None)
        try:
            result = run_command(['docker', 'exec', container_id, 'cat', '/sys/fs/cgroup/cpu.stat'],
                                 check=True, capture_output=True, text=True, timeout=5)
            counters = dict(line.split() for line in result.stdout.splitlines() if line.strip())
            micros = int(counters['usage_usec'])
            if micros < 0:
                raise ValueError('negative CPU time')
            row.update(cpu_seconds=micros/1_000_000, raw=result.stdout)
        except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
            row['error'] = type(exc).__name__
        finally:
            row['end'] = stamp()
        samples.append(row)
    return samples


def summarize_container_cpu_times(samples, *, logical_cpus):
    result = {}
    for service in sorted({row['service'] for row in samples}):
        rows = [row for row in samples if row['service'] == service]
        starts = [row for row in rows if row['boundary'] == 'start']
        ends = [row for row in rows if row['boundary'] == 'end']
        summary = dict(cpu_seconds_delta=None, wall_seconds=None, cpu=None,
                       boundary_samples=rows,
                       window_semantics='counter reads occur within recorded collection bounds; end-to-end collection window approximation; exec/read overhead included',
                       missing_reason='missing or changed container CPU boundaries')
        if len(starts) == len(ends) == 1:
            first, last = starts[0], ends[0]
            if (first['container_id'] == last['container_id'] and
                    first['cpu_seconds'] is not None and last['cpu_seconds'] is not None):
                delta = last['cpu_seconds'] - first['cpu_seconds']
                wall = (last['end']['monotonic_ns']-first['end']['monotonic_ns'])/1e9
                if delta >= 0 and wall > 0:
                    summary.update(cpu_seconds_delta=delta, wall_seconds=wall,
                                   cpu=normalize_cpu(delta, wall, logical_cpus), missing_reason=None)
        result[service] = summary
    return result


def summarize_resource_window(samples, cpu_time_samples, *, containers, logical_cpus,
                              window_start, window_end, measurement_errors=(), compose_project=None):
    """消费本轮三代理同批 Docker 原值和逐容器 cgroup 边界，不推断缺失量。"""
    normalize_cpu(0, 1, logical_cpus)  # 核数是测量定义，不能用零或缺失核数归一化。
    first, last = window_start.get('monotonic_ns'), window_end.get('monotonic_ns')
    window_valid = type(first) is int and type(last) is int and last > first
    scope_valid = set(containers) == set(TRACEGUARD_SERVICES) and len(set(containers.values())) == 3
    by_service = {service: [] for service in containers}
    batches, rejected = {}, []
    for row in samples:
        service = row.get('service')
        begin, end = row.get('collection_started_monotonic_ns'), row.get('collection_finished_monotonic_ns')
        values = (row.get('cpu_percent'), row.get('memory_bytes'))
        valid = (scope_valid and service in containers and row.get('container_id') == containers[service]
                 and type(row.get('sample_index')) is int and row['sample_index'] >= 0
                 and all(isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0 for value in values)
                 and window_valid and type(begin) is int and type(end) is int and first <= begin <= end <= last)
        if not valid:
            rejected.append({'service': service, 'sample_index': row.get('sample_index'),
                             'reason': 'missing/invalid value, exact container ID, or current-window bounds'})
            continue
        by_service[service].append(row)
        batches.setdefault(row['sample_index'], []).append(row)
    combined, incomplete = [], []
    for index, rows in sorted(batches.items()):
        if (len(rows) != 3 or {row['service'] for row in rows} != set(containers)
                or len({(row['collection_started_monotonic_ns'], row['collection_finished_monotonic_ns']) for row in rows}) != 1):
            incomplete.append(index)
            continue
        combined.append({'cpu_percent': sum(row['cpu_percent'] for row in rows),
                         'memory_bytes': sum(row['memory_bytes'] for row in rows)})

    def distribution(values):
        return {'count': len(values), 'min': min(values) if values else None,
                'median': median(values) if values else None, 'mean': fmean(values) if values else None,
                'p95': nearest_rank(values, .95) if values else None,
                'p99': nearest_rank(values, .99) if values else None, 'max': max(values) if values else None}

    complete = bool(window_valid and scope_valid and combined and not rejected and not incomplete and not measurement_errors)

    def summary(rows):
        cpu_values = [row['cpu_percent'] for row in rows]
        single, host = distribution(cpu_values), distribution([value/logical_cpus for value in cpu_values])
        comparisons = {}
        for name, stats in (('single_core_percent', single), ('host_normalized_percent', host)):
            comparisons[name] = {statistic: ('NOT_ESTABLISHED' if value is None or not complete else 'FAIL' if value > 5 else 'PASS')
                                 for statistic, value in stats.items() if statistic != 'count'}
        return {'single_core_percent': single, 'host_normalized_percent': host,
                'docker_memory_bytes': distribution([row['memory_bytes'] for row in rows]),
                'greater_than_5_percent_samples': {'single_core': sum(value > 5 for value in cpu_values),
                                                'host_normalized': sum(value/logical_cpus > 5 for value in cpu_values)},
                'declared_cpu_le_5': {'operator': '<=', 'threshold_percent': 5,
                                     'per_statistic': comparisons}}

    valid_counters, rejected_counters = [], []
    for row in cpu_time_samples:
        service = row.get('service')
        begin, end = row.get('start', {}).get('monotonic_ns'), row.get('end', {}).get('monotonic_ns')
        value = row.get('cpu_seconds')
        if (scope_valid and service in containers and row.get('container_id') == containers[service]
                and row.get('boundary') in {'start', 'end'} and not row.get('error')
                and isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) and value >= 0
                and window_valid and type(begin) is int and type(end) is int and first <= begin <= end <= last):
            valid_counters.append(row)
        else:
            rejected_counters.append({'service': service, 'boundary': row.get('boundary'),
                                      'reason': 'unavailable counter, changed ID, or missing/current-window bounds'})
    cumulative = summarize_container_cpu_times(valid_counters, logical_cpus=logical_cpus)
    for service in containers:
        if service not in cumulative:
            cumulative[service] = {'cpu_seconds_delta': None, 'wall_seconds': None, 'cpu': None,
                                   'boundary_samples': [], 'missing_reason': 'no current counter boundaries'}
        cpu = cumulative[service]['cpu']
        cumulative[service]['declared_mean_cpu_le_5'] = {
            name: 'NOT_ESTABLISHED' if cpu is None or any(row['service'] == service for row in rejected_counters) else 'PASS' if cpu[name] <= 5 else 'FAIL'
            for name in ('single_core_percent', 'host_normalized_percent')}
    return {
        'compose_project': compose_project or os.environ.get('TRACEGUARD_COMPOSE_PROJECT', 'traceguard'),
        'containers': dict(containers), 'logical_cpus': logical_cpus,
        'window_start': window_start, 'window_end': window_end,
        'wall_seconds': (last-first)/1e9 if window_valid else None,
        'input_sample_rows': len(samples), 'rejected_rows': rejected,
        'incomplete_batch_indices': incomplete, 'complete_batch_count': len(combined),
        'missing_services': [name for name, rows in by_service.items() if not rows],
        'measurement_errors': list(measurement_errors), 'docker_window_complete': complete,
        'docker_by_service': {name: summary(rows) for name, rows in by_service.items()},
        'docker_combined_same_batch': summary(combined),
        'cgroup_by_service': cumulative, 'rejected_cpu_counter_rows': rejected_counters,
        'units': {'docker_cpu': 'percent of one logical CPU; host normalized = value/logical_cpus',
                  'docker_memory': 'bytes from Docker CLI MemUsage; not process RSS',
                  'cgroup_cpu': 'absolute cumulative seconds from cpu.stat usage_usec/1e6',
                  'process_rss': 'NOT_COLLECTED_BY_THIS_CONTAINER_SAMPLER'},
        'definitions': {'cpu_comparison': 'CPU <=5% compared separately for every stated statistic and denominator; sampled max is not a continuous peak',
                        'aggregation': 'Docker combines only all three exact IDs in the same collection batch; service peaks are never added',
                        'cgroup': 'per-service end-read minus start-read counter/time; sequential read windows approximate the run window, include exec/read cost, and are not added into a synthetic project percentage',
                        'coverage': 'only gateway, collector and langflow-observer; application message/frame Hook and MCP startup observer increments are NOT included',
                        'missing': 'no interpolation or replacement from historical runs; no observed sampling error does not prove continuous coverage'},
        'verdict': 'NOT_ESTABLISHED',
        'official_uncertainty': 'Official CPU denominator, statistic and complete TG boundary are unspecified; declared comparisons are not official acceptance.',
    }


def _timeout_text(value: str | bytes | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def run_replay_once(
    scenario: str,
    *,
    timeout_seconds: int | float,
    run_command: RunCommand = subprocess.run,
    clock_ns: Callable[[], int] = time.perf_counter_ns,
) -> dict[str, Any]:
    """执行一个不缓冲输出的回放子进程，并保留测量结果。"""

    if scenario not in {"B-SUP", "C2-A"}:
        raise ValueError("scenario must be B-SUP or C2-A")
    timeout = float(timeout_seconds)
    if timeout <= 0:
        raise ValueError("timeout_seconds must be positive")

    command = [
        sys.executable,
        "-u",
        str(REPLAY_SCRIPT),
        scenario,
    ]
    started_ns = clock_ns()
    try:
        completed = run_command(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        duration_ns = max(clock_ns() - started_ns, 0)
        output = _timeout_text(exc.stdout)
        instance_id = parse_replay_instance_id(output)
        return {
            "instance_id": instance_id,
            "duration_ns": duration_ns,
            "success": False,
            "timed_out": True,
            "returncode": None,
            "error": f"replay timed out after {timeout:g} seconds",
        }

    duration_ns = max(clock_ns() - started_ns, 0)
    instance_id = parse_replay_instance_id(completed.stdout)
    success = completed.returncode == 0
    error = completed.stderr.strip() if not success else None
    return {
        "instance_id": instance_id,
        "duration_ns": duration_ns,
        "success": success,
        "timed_out": False,
        "returncode": completed.returncode,
        "error": error,
    }


def read_appended_events(path: Path, offset: int) -> list[dict[str, Any]]:
    """从指定字节偏移后读取完整的 JSONL 事件。"""

    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    if not path.exists():
        return []
    size = path.stat().st_size
    if size < offset:
        raise RuntimeError("events file was truncated during measurement")

    with path.open("rb") as handle:
        handle.seek(offset)
        data = handle.read()
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuntimeError("appended events are not valid UTF-8") from exc

    events: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"invalid appended event JSON: {line!r}") from exc
        if not isinstance(event, dict):
            raise RuntimeError("appended event must be a JSON object")
        events.append(event)
    return events


def _event_decision(event: Mapping[str, Any]) -> str | None:
    direct = event.get("decision")
    if isinstance(direct, str):
        return direct
    payload = event.get("payload")
    if isinstance(payload, Mapping):
        nested = payload.get("decision")
        if isinstance(nested, str):
            return nested
    return None


def verify_protected_events(
    events: Sequence[Mapping[str, Any]],
    *,
    scenario: str,
) -> None:
    """仅依据本次运行事件验证阻断行为，不使用历史事件。"""

    decisions = [_event_decision(event) for event in events]
    has_block = "block" in decisions
    if scenario == "B-SUP":
        if has_block:
            raise RuntimeError("protected B-SUP produced an unexpected block")
        return
    if scenario == "C2-A":
        if not has_block:
            raise RuntimeError("protected C2-A did not produce a block decision")
        return
    raise ValueError("protected scenario must be B-SUP or C2-A")


def _bind_replay_events(
    replay: dict[str, Any],
    events: Sequence[Mapping[str, Any]],
) -> None:
    """关联一次串行回放期间产生的 TraceGuard 事件。"""

    trace_ids: list[str] = []
    decisions: list[str] = []
    for event in events:
        trace_id = event.get("trace_id")
        if (
            isinstance(trace_id, str)
            and trace_id
            and trace_id not in trace_ids
        ):
            trace_ids.append(trace_id)
        decision = _event_decision(event)
        if decision is not None:
            decisions.append(decision)
    replay["trace_ids"] = trace_ids
    replay["decisions"] = decisions
    replay["event_count"] = len(events)


def verify_protected_replays(
    replays: Sequence[Mapping[str, Any]],
    *,
    scenario: str,
) -> None:
    """逐次回放验证，只使用各自时间窗口内的事件。"""

    if scenario not in {"B-SUP", "C2-A"}:
        raise ValueError("protected scenario must be B-SUP or C2-A")
    for replay in replays:
        instance_id = replay.get("instance_id")
        trace_ids = replay.get("trace_ids")
        decisions = replay.get("decisions")
        if not isinstance(trace_ids, list) or not trace_ids:
            raise RuntimeError(
                f"protected {scenario} replay {instance_id!r} "
                "produced no TraceGuard trace"
            )
        has_block = isinstance(decisions, list) and "block" in decisions
        if scenario == "B-SUP" and has_block:
            raise RuntimeError(
                f"protected B-SUP replay {instance_id!r} "
                "produced an unexpected block"
            )
        if scenario == "C2-A" and not has_block:
            raise RuntimeError(
                f"protected C2-A replay {instance_id!r} "
                "did not produce a block decision"
            )


class ResourceSampler:
    """在后台线程中采样已固定的三个 TraceGuard 服务。"""

    def __init__(
        self,
        containers: Mapping[str, str],
        *,
        interval_seconds: int | float,
        run_command: RunCommand = subprocess.run,
        absolute_cpu: bool = False,
        raise_on_error: bool = True,
        raw_output: Path | None = None,
    ) -> None:
        interval = float(interval_seconds)
        if interval <= 0:
            raise ValueError("interval_seconds must be positive")
        self._containers = dict(containers)
        self._interval_seconds = interval
        self._run_command = run_command
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self.samples: list[dict[str, int | float | str]] = []
        self.error: BaseException | None = None
        self.absolute_cpu = absolute_cpu
        self.cpu_time_samples = []
        self.raise_on_error = raise_on_error
        self.measurement_errors = []
        self.raw_output = raw_output

    def _append_raw(self, filename, rows):
        if self.raw_output is None:
            return
        try:
            self.raw_output.mkdir(parents=True, exist_ok=True)
            with (self.raw_output / filename).open('a', encoding='utf-8') as stream:
                for row in rows:
                    stream.write(json.dumps(row, ensure_ascii=False)+'\n')
        except OSError as exc:
            if self.error is None:
                self.error = exc
            self.measurement_errors.append(dict(stage='resource_raw_write', artifact=filename,
                                                error=type(exc).__name__))
            self._stop_event.set()

    def _worker(self) -> None:
        sample_index = 0
        while not self._stop_event.is_set():
            try:
                current = collect_docker_stats(
                        self._containers,
                        sample_index=sample_index,
                        run_command=self._run_command,
                    )
                self.samples.extend(current)
                self._append_raw('cpu-samples.jsonl', current)
            except BaseException as exc:
                self.error = exc
                self.measurement_errors.append(dict(stage='container_resources', error=type(exc).__name__))
                self._stop_event.set()
                return
            sample_index += 1
            self._stop_event.wait(self._interval_seconds)

    def start(self) -> None:
        if self._thread is not None:
            raise RuntimeError("resource sampler has already started")
        if self.absolute_cpu:
            current = collect_container_cpu_times(self._containers, run_command=self._run_command, boundary='start')
            self.cpu_time_samples.extend(current)
            self._append_raw('cpu-time-samples.jsonl', current)
        self._thread = threading.Thread(
            target=self._worker,
            name="traceguard-resource-sampler",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> list[dict[str, int | float | str]]:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=15)
            if self._thread.is_alive():
                raise RuntimeError("resource sampler did not stop")
        if self.absolute_cpu:
            current = collect_container_cpu_times(self._containers, run_command=self._run_command, boundary='end')
            self.cpu_time_samples.extend(current)
            self._append_raw('cpu-time-samples.jsonl', current)
        if self.error is not None:
            if not isinstance(self.error, Exception):
                raise self.error
            if self.raise_on_error:
                raise RuntimeError("resource sampling failed") from self.error
        return list(self.samples)


def _events_offset(path: Path) -> int:
    return path.stat().st_size if path.exists() else 0


def run_runtime_benchmark(
    *,
    mode: str,
    scenario: str,
    warmups: int,
    minimum_runs: int,
    minimum_seconds: int | float,
    maximum_runs: int,
    timeout_seconds: int | float,
    sample_interval_seconds: int | float,
    events_path: Path = DEFAULT_EVENTS_PATH,
    logical_cpus: int | None = None,
    absolute_cpu: bool = False,
) -> dict[str, Any]:
    """在已启动环境中测量一个指定案例。"""

    validate_case(mode, scenario)
    if isinstance(warmups, bool) or not isinstance(warmups, int) or warmups < 0:
        raise ValueError("warmups must be a non-negative integer")
    if logical_cpus is None:
        logical_cpus = os.cpu_count() or 1

    containers = (
        discover_traceguard_containers() if mode == "protected" else {}
    )
    for _ in range(warmups):
        warmup = run_replay_once(
            scenario,
            timeout_seconds=timeout_seconds,
        )
        if not warmup["success"]:
            raise RuntimeError(f"warmup replay failed: {warmup['error']}")

    sampler = (
        ResourceSampler(
            containers,
            interval_seconds=sample_interval_seconds,
            **({'absolute_cpu': True} if absolute_cpu else {}),
        )
        if mode == "protected"
        else None
    )
    if sampler is not None:
        sampler.start()

    replays: list[dict[str, Any]] = []
    started_ns = time.perf_counter_ns()
    resources: list[dict[str, int | float | str]] = []
    try:
        while measurement_should_continue(
            run_count=len(replays),
            elapsed_seconds=(time.perf_counter_ns() - started_ns)
            / 1_000_000_000,
            minimum_runs=minimum_runs,
            minimum_seconds=minimum_seconds,
            maximum_runs=maximum_runs,
        ):
            replay_events_offset = (
                _events_offset(events_path) if mode == "protected" else 0
            )
            replay = run_replay_once(
                scenario,
                timeout_seconds=timeout_seconds,
            )
            if mode == "protected":
                replay_events = read_appended_events(
                    events_path,
                    replay_events_offset,
                )
                _bind_replay_events(replay, replay_events)
            replays.append(replay)
            if replay["timed_out"]:
                raise RuntimeError(f"replay timed out: {replay['instance_id']}")
            if len(replays) % 10 == 0:
                print(f"{mode}/{scenario}: 已测量 {len(replays)} 次回放")
    finally:
        if sampler is not None:
            resources = sampler.stop()

    elapsed_seconds = (time.perf_counter_ns() - started_ns) / 1_000_000_000
    if len(replays) < minimum_runs or elapsed_seconds < float(minimum_seconds):
        raise RuntimeError(
            "maximum_runs reached before both runtime minimums were satisfied"
        )
    if not any(replay["success"] for replay in replays):
        raise RuntimeError("all measured replays failed")

    new_event_count: int | None = None
    if mode == "protected":
        verify_protected_replays(replays, scenario=scenario)
        new_event_count = sum(
            int(replay["event_count"])
            for replay in replays
        )

    summary = summarize_runtime_case(
        replays,
        resources,
        logical_cpus=logical_cpus,
        minimum_resource_windows=5 if mode == "protected" else 0,
    )
    generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "schema_version": "traceguard.performance.v1",
        "benchmark": "runtime_replay",
        "latency_scope": "replay subprocess including startup and trajectory administration; not tool HTTP RTT",
        "generated_at_utc": generated_at,
        "environment": collect_environment(logical_cpus),
        "case": {
            "mode": mode,
            "scenario": scenario,
        },
        "parameters": {
            "warmups": warmups,
            "minimum_runs": minimum_runs,
            "minimum_seconds": float(minimum_seconds),
            "maximum_runs": maximum_runs,
            "timeout_seconds": float(timeout_seconds),
            "sample_interval_seconds": float(sample_interval_seconds),
            "percentile_method": "nearest-rank",
        },
        "measurement_elapsed_seconds": elapsed_seconds,
        "summary": summary,
        "replays": replays,
        "resource_samples": resources,
        "cpu_time_samples": sampler.cpu_time_samples if sampler is not None and absolute_cpu else [],
        "cumulative_cpu_by_service": summarize_container_cpu_times(sampler.cpu_time_samples, logical_cpus=logical_cpus) if sampler is not None and absolute_cpu else None,
        "new_event_count": new_event_count,
    }


def _attach_normal_overhead(report: dict[str, Any]) -> None:
    case = report["case"]
    if case != {"mode": "protected", "scenario": "B-SUP"}:
        return
    baseline_path = default_output_path("baseline", "B-SUP")
    if not baseline_path.exists():
        raise RuntimeError(
            f"run baseline+B-SUP first; missing {baseline_path}"
        )
    baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
    report["latency_overhead_vs_baseline"] = calculate_latency_overhead(
        baseline_p50_ms=baseline["summary"]["latency"]["p50_ms"],
        protected_p50_ms=report["summary"]["latency"]["p50_ms"],
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="测量一个指定的 AgentRange 运行时案例。"
    )
    parser.add_argument("--mode", required=True, choices=("baseline", "protected"))
    parser.add_argument("--scenario", required=True, choices=("B-SUP", "C2-A"))
    parser.add_argument("--warmups", type=int, default=DEFAULT_WARMUPS)
    parser.add_argument("--min-runs", type=int, default=DEFAULT_MINIMUM_RUNS)
    parser.add_argument("--min-seconds", type=float, default=DEFAULT_MINIMUM_SECONDS)
    parser.add_argument("--max-runs", type=int, default=DEFAULT_MAXIMUM_RUNS)
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT_SECONDS)
    parser.add_argument(
        "--sample-interval",
        type=float,
        default=DEFAULT_SAMPLE_INTERVAL_SECONDS,
    )
    parser.add_argument("--events", type=Path, default=DEFAULT_EVENTS_PATH)
    parser.add_argument("--logical-cpus", type=int, default=None)
    parser.add_argument("--absolute-cpu", action='store_true')
    parser.add_argument("--output", type=Path, default=None)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        validate_case(args.mode, args.scenario)
        output = args.output or default_output_path(args.mode, args.scenario)
        report = run_runtime_benchmark(
            mode=args.mode,
            scenario=args.scenario,
            warmups=args.warmups,
            minimum_runs=args.min_runs,
            minimum_seconds=args.min_seconds,
            maximum_runs=args.max_runs,
            timeout_seconds=args.timeout,
            sample_interval_seconds=args.sample_interval,
            events_path=args.events,
            logical_cpus=args.logical_cpus,
            absolute_cpu=args.absolute_cpu,
        )
        _attach_normal_overhead(report)
        write_json(output, report)
    except (
        OSError,
        ValueError,
        RuntimeError,
        subprocess.CalledProcessError,
        json.JSONDecodeError,
        KeyError,
    ) as exc:
        print(f"运行时性能测量失败：{exc}", file=sys.stderr)
        return 2

    summary = report["summary"]
    print(f"运行时性能基线已写入 {output}")
    print(
        f"{args.mode}/{args.scenario}: "
        f"{summary['success_count']}/{summary['run_count']} 次成功，"
        f"mean={summary['latency']['mean_ms']:.3f} ms, "
        f"p95={summary['latency']['p95_ms']:.3f} ms"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
