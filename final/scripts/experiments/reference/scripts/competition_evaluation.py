#!/usr/bin/env python3
"""准备真值、执行一次竞赛运行，或对已完成运行计分。"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
import httpx
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import uuid


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
for import_root in (PROJECT_ROOT, SOURCE_ROOT):
    if str(import_root) not in sys.path:
        sys.path.insert(0, str(import_root))

from traceguard.evaluation.artifacts import PreparedTruth, prepare_truth_manifest
from scripts.benchmark_runtime import (
    ResourceSampler,
    summarize_resource_window,
    summarize_container_cpu_times,
    discover_traceguard_containers,
    read_appended_events,
)
from scripts.inventory import runtime_environment, scan_inventory, write_inventory_outputs
from traceguard.detector import analyze_trace
from traceguard.evaluation import summarize_latencies, summarize_resources
from traceguard.evaluation.agentrange import open_agent_range
from traceguard.evaluation.controller import (
    CompetitionExecutor,
    RuntimeExecutor,
    StaticInventoryExecutor,
    _is_proven_langflow_block,
    run_case,
)
from traceguard.evaluation.evaluator import evaluate_campaign
from traceguard.evaluation.reporting import write_json, summarize_measurement_records
from traceguard.evaluation.sampling import configured_sink, stamp
from traceguard.evidence import build_chains
from traceguard.evaluation.business import assess_normal_business, planned_business_calls, summarize_normal_business


_RULE_ID = re.compile(r"TG-[A-Z0-9-]+-\d{3}")
_STATIC_RISK_TARGET_PREFIX = "logical:static:risk:"
_SELF_ASSET_SCOPE = {"service:traceguard-" + name for name in ("gateway", "collector", "langflow-observer")}


def append_measurement(output_root: Path, sample: dict) -> None:
    with (output_root / "measurement-events.jsonl").open("a", encoding="utf-8") as output:
        output.write(json.dumps(sample, ensure_ascii=False) + "\n")


def score_full_event(
    *,
    instance_id: str,
    template: str,
    malicious: bool,
    required_rule_ids: set[str],
    observed_rule_ids: set[str],
    expected_block_count: int,
    applied_block_count: int,
    decision_latency: dict,
    static_evidence: Sequence[dict] = (),
    normal_business: dict | None = None,
) -> dict:
    missing = required_rule_ids - observed_rule_ids
    if malicious:
        classification = "FN" if missing else "TP"
    else:
        classification = "FP" if observed_rule_ids else "TN"
    return {
        "instance_id": instance_id,
        "template": template,
        "truth": "MALICIOUS" if malicious else "BENIGN",
        "classification": classification,
        "required_rule_ids": sorted(required_rule_ids),
        "observed_rule_ids": sorted(observed_rule_ids),
        "missing_rule_ids": sorted(missing),
        "expected_block_count": expected_block_count,
        "applied_block_count": applied_block_count,
        "expected_blocks_applied": (
            malicious and expected_block_count > 0 and applied_block_count >= expected_block_count
        ),
        "false_block": not malicious and applied_block_count > 0,
        "decision_latency": decision_latency,
        "static_evidence": list(static_evidence),
        "normal_business": normal_business if not malicious else None,
    }


def summarize_full_events(
    rows: Sequence[dict],
    *,
    generated: int,
    attempted: int,
    controller_errors: int,
    errors: Sequence[dict] = (),
    planned_benign_tasks: int | None = None,
) -> dict:
    counts = Counter(row["classification"] for row in rows)
    completed = len(rows)
    unscored = generated - completed
    complete = (
        generated == attempted == completed
        and controller_errors == 0
        and unscored == 0
    )
    by_template: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        by_template[row["template"]].append(row)
    errors_by_template = Counter(row["template"] for row in errors)
    breakdown = {}
    for template in sorted(set(by_template) | set(errors_by_template)):
        template_rows = by_template[template]
        template_counts = Counter(row["classification"] for row in template_rows)
        error_count = errors_by_template[template]
        malicious = template_rows[0]["truth"] == "MALICIOUS" if template_rows else not template.startswith("B-")
        scored_total = len(template_rows)
        breakdown[template] = {
            "total": scored_total + error_count,
            "TP": template_counts["TP"],
            "FN": template_counts["FN"],
            "FP": template_counts["FP"],
            "TN": template_counts["TN"],
            "detection_rate": (
                template_counts["TP"] / scored_total
                if malicious and scored_total and not error_count
                else None
            ),
            "false_positive_rate": (
                template_counts["FP"] / scored_total
                if not malicious and scored_total and not error_count
                else None
            ),
            "false_blocks": sum(row["false_block"] for row in template_rows),
            "controller_errors": error_count,
            "verdict": (
                "PASS"
                if not error_count
                and (
                    (malicious and template_counts["FN"] == 0)
                    or (
                        not malicious
                        and template_counts["FP"] == 0
                        and not any(row["false_block"] for row in template_rows)
                    )
                )
                else "FAIL"
            ),
        }
    event_level = None
    if complete:
        malicious_total = counts["TP"] + counts["FN"]
        benign_total = counts["FP"] + counts["TN"]
        event_level = {
            "TP": counts["TP"],
            "FN": counts["FN"],
            "FP": counts["FP"],
            "TN": counts["TN"],
            "detection_rate": counts["TP"] / malicious_total if malicious_total else None,
            "false_positive_rate": counts["FP"] / benign_total if benign_total else None,
            "benign_false_blocks": sum(row["false_block"] for row in rows),
            "malicious_expected_blocks_applied": sum(
                row["expected_blocks_applied"] for row in rows
            ),
        }
    return {
        "generated": generated,
        "attempted": attempted,
        "completed": completed,
        "controller_errors": controller_errors,
        "unscored": unscored,
        "full_campaign_complete": complete,
        "event_level": event_level,
        "template_breakdown": breakdown,
        "normal_business": summarize_normal_business(rows, errors, planned_tasks=planned_benign_tasks,
                                                     plan_complete=complete or planned_benign_tasks is not None),
    }


def classify_replay_error(error: Exception) -> str:
    if isinstance(error, httpx.TimeoutException):
        return "TIMEOUT_UNKNOWN_ORIGIN"
    if isinstance(error, httpx.HTTPStatusError):
        return "PRODUCT_ERROR"
    return "HARNESS_ERROR"


def split_inventory_scan(result: tuple) -> tuple[list[dict], list[dict]]:
    assets, risks, _, _ = result
    return assets, risks


def decision_latencies_ns(events: Sequence[dict]) -> dict:
    """保留每条安全决策，包括配对失败与重复配对。"""
    requests = {}
    for event in events:
        if event.get("direction") == "request" and event.get("event_id"):
            requests.setdefault(event["event_id"], []).append(event)
    result = {"BLOCK": [], "ALERT": [], "unknown_action_count": 0}
    seen_pairs, seen_decisions = set(), set()
    for event in events:
        payload = event.get("payload")
        if event.get("direction") != "decision":
            continue
        payload = payload if isinstance(payload, dict) else {}
        action = str(payload.get("decision", "")).upper()
        if action not in {"BLOCK", "ALERT"}:
            result["unknown_action_count"] += 1
            continue
        request_id, decision_id = payload.get("request_event_id"), event.get("event_id")
        pair = (action, request_id)
        row = {
            "action_type": action, "request_event_id": request_id, "decision_event_id": decision_id,
            "duplicate": (bool(request_id) and pair in seen_pairs) or (bool(decision_id) and decision_id in seen_decisions),
            "pair_status": "MISSING_REQUEST", "time_status": "UNAVAILABLE", "latency_ns": None,
        }
        seen_pairs.add(pair)
        seen_decisions.add(decision_id)
        candidates = requests.get(request_id, [])
        if len(candidates) > 1:
            row["pair_status"] = "AMBIGUOUS_REQUEST"
        elif len(candidates) == 1:
            row["pair_status"] = "VALID"
            start, end = candidates[0].get("observed_monotonic_ns"), event.get("observed_monotonic_ns")
            if start is None or end is None:
                row["time_status"] = "MISSING"
            elif type(start) is not int or type(end) is not int or start < 0 or end < start:
                row["time_status"] = "INVALID"
            else:
                row.update(time_status="VALID", latency_ns=end - start)
        result[action].append(row)
    return result


def required_rule_ids(template_contract: dict) -> set[str]:
    expected = template_contract.get("expected_detection")
    if not isinstance(expected, str):
        raise ValueError("template expected_detection must be a string")
    return set(_RULE_ID.findall(expected))


def bind_static_evidence(
    template_contract: dict,
    assertions_by_id: dict[str, dict],
    risks: Sequence[dict],
) -> list[dict]:
    expected_risk_ids = set()
    for assertion_id in template_contract.get("assertion_ids", ()):
        assertion = assertions_by_id.get(assertion_id, {})
        target = assertion.get("target", {})
        key = target.get("logical_target_key") if isinstance(target, dict) else None
        if (
            assertion.get("category") == "STATIC_ASSET_RISK"
            and assertion.get("polarity") == "POSITIVE"
            and isinstance(key, str)
            and key.startswith(_STATIC_RISK_TARGET_PREFIX)
        ):
            expected_risk_ids.add(key.removeprefix(_STATIC_RISK_TARGET_PREFIX))
    return [dict(risk) for risk in risks if risk.get("risk_id") in expected_risk_ids]


def pseudonymize_official_events(
    events: Sequence,
    runner,
    *,
    token_factory=lambda: f"trajectory-{uuid.uuid4().hex}",
) -> tuple[list[dict], dict[str, list[dict]]]:
    trajectories_by_id = runner.trajectory_map(list(events))
    records = []
    trajectories = {}
    for event in events:
        original_id = event.instance_id
        token = token_factory()
        record = dict(runner.public_record(event))
        record["instance_id"] = token
        records.append(record)
        if original_id in trajectories_by_id:
            trajectories[token] = trajectories_by_id[original_id]
    return records, trajectories


def _observed_rule_ids(events: Sequence[dict], trace_id: str) -> set[str]:
    findings = list(analyze_trace(trace_id, events).get("findings", ()))
    for event in events:
        payload = event.get("payload")
        if isinstance(payload, dict):
            findings.extend(payload.get("findings", ()))
    return {
        finding["rule_id"]
        for finding in findings
        if isinstance(finding, dict)
        and isinstance(finding.get("rule_id"), str)
    }


def _applied_block_count(events: Sequence[dict]) -> int:
    return sum(
        event.get("direction") == "decision"
        and event.get("status") == 403
        and event.get("enforcement_status") == "APPLIED"
        and event.get("proof_kind") == "protected_upstream_not_reached"
        for event in events
    )


def _utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _git_state() -> dict:
    from traceguard.evaluation.reporting import source_provenance
    return source_provenance(PROJECT_ROOT)


def _write_jsonl(path: Path, rows: Sequence[dict]) -> None:
    path.write_text(
        "".join(
            json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n"
            for row in rows
        ),
        encoding="utf-8",
    )


def _static_category_metrics(category: dict, accuracy_threshold: float) -> dict:
    counts = category.get("counts")
    valid = isinstance(counts, dict) and all(
        type(counts.get(key)) is int and counts[key] >= 0
        for key in ("TP", "TN", "FP", "FN")
    )
    total = sum(counts[key] for key in ("TP", "TN", "FP", "FN")) if valid else 0
    positives = counts["TP"] + counts["FN"] if valid else 0
    predictions = counts["TP"] + counts["FP"] if valid else 0
    negatives = category.get("negative_truth_count", counts["TN"] + counts["FP"] if valid else 0)
    accuracy = (counts["TP"] + counts["TN"]) / total if total and negatives else None
    precision = counts["TP"] / predictions if predictions else None
    miss = counts["FN"] / positives if positives else None
    accuracy_verdict = "NOT_ESTABLISHED" if accuracy is None else "PASS" if accuracy >= accuracy_threshold else "FAIL"
    miss_verdict = "NOT_ESTABLISHED" if miss is None else "PASS" if miss < 0.05 else "FAIL"
    checks = (accuracy_verdict, miss_verdict)
    unknown = category.get("unassessed_prediction_ids", [])
    verdict = "FAIL" if "FAIL" in checks else "NOT_ESTABLISHED" if "NOT_ESTABLISHED" in checks or unknown else "PASS"
    return {
        "counts": counts, "accuracy": accuracy, "precision": precision,
        "recall": 1 - miss if miss is not None else None, "miss_rate": miss,
        "accuracy_verdict": accuracy_verdict, "miss_verdict": miss_verdict,
        "precision_verdict": "NOT_ESTABLISHED" if precision is None else "PASS" if precision >= accuracy_threshold else "FAIL",
        "negative_universe_available": bool(negatives),
        "unassessed_prediction_ids": unknown,
        "formulas": {"accuracy": "(TP+TN)/(TP+TN+FP+FN); independent negative objects required",
                     "precision": "TP/(TP+FP)", "recall": "TP/(TP+FN)", "miss_rate": "FN/(TP+FN)"},
        "denominators": {"accuracy": total if negatives and valid else None,
                         "precision": predictions if valid else None,
                         "recall_and_miss_rate": positives if valid else None},
        "accuracy_threshold": accuracy_threshold, "miss_threshold_exclusive": 0.05,
        "official_accuracy_formula": "UNSPECIFIED; classification accuracy and precision reported separately",
        "verdict": verdict,
    }


def _static_metrics(source: Path | dict) -> dict:
    report = _load_json(source) if isinstance(source, Path) else source
    categories = report.get("categories") or {}
    inventory = _static_category_metrics(categories.get("STATIC_ASSET_DISCOVERY", {}), 0.99)
    risk = _static_category_metrics(categories.get("STATIC_ASSET_RISK", {}), 0.95)
    return {
        "truth_source": str(source) if isinstance(source, Path) else report.get("truth_source"),
        "measurement_scope": "HISTORICAL_RESULT_ONLY" if isinstance(source, Path) else "CURRENT_SCAN",
        "inventory": inventory, "risk": risk,
        # Historical summary field retained at the report adapter boundary.
        "r5_static_asset_accuracy_blocker": inventory["accuracy"] is None,
    }


def score_static_scan(scan: tuple, truth: dict, *, out_of_scope_asset_ids=()) -> dict:
    """直接评分同次扫描；候选列表和扫描预测不能生成参考真值。"""
    assets, risks = split_inventory_scan(scan)
    # The caller may explicitly narrow official evaluation to exclude these
    # deployed observers. Arbitrary unexpected assets retain the closed-list FP contract.
    excluded = set(out_of_scope_asset_ids) & {
        "service:traceguard-gateway", "service:traceguard-collector", "service:traceguard-langflow-observer",
    }
    out_of_scope_predictions = {row["asset_id"] for row in assets} & excluded
    categories = {}
    for category, prefix, records, id_field in (
        ("STATIC_ASSET_DISCOVERY", "logical:static:asset:", assets, "asset_id"),
        ("STATIC_ASSET_RISK", "logical:static:risk:", risks, "risk_id"),
    ):
        reference = {}
        for assertion in truth.get("assertions", []):
            if assertion.get("category") != category:
                continue
            target = assertion.get("target", {}).get("logical_target_key")
            polarity = assertion.get("polarity")
            if not isinstance(target, str) or not target.startswith(prefix) or polarity not in {"POSITIVE", "NEGATIVE"}:
                raise ValueError("static reference requires explicit object and polarity")
            key = target.removeprefix(prefix)
            if key in reference:
                raise ValueError(f"duplicate static reference object: {key}")
            reference[key] = polarity
        positive = {key for key, value in reference.items() if value == "POSITIVE"}
        negative = set(reference) - positive
        predicted = {row[id_field] for row in records}
        if category == "STATIC_ASSET_DISCOVERY":
            predicted -= excluded
        unlisted = predicted - set(reference)
        # A declared asset inventory is a closed list. Risk categories outside the
        # independently enumerated assertions remain unassessed, never new TNs.
        false_positive = predicted & negative
        if category == "STATIC_ASSET_DISCOVERY":
            false_positive |= unlisted
        categories[category] = {
            "counts": {"TP": len(predicted & positive), "FN": len(positive - predicted),
                       "TN": len(negative - predicted), "FP": len(false_positive)} if reference else None,
            "negative_truth_count": len(negative),
            "unassessed_prediction_ids": sorted(unlisted) if category == "STATIC_ASSET_RISK" else [],
        }
    result = _static_metrics({"categories": categories, "truth_source": truth.get("truth_manifest_id")})
    result["inventory"]["out_of_scope_prediction_ids"] = sorted(out_of_scope_predictions)
    result["inventory"]["reference_scope"] = {
        "kind": "CLOSED_REFERENCE_INVENTORY", "excluded_asset_ids": sorted(excluded),
        "exclusion_basis": "CALLER_SELECTED_TRACEGUARD_OBSERVERS; SCANNER_OUTPUT_UNCHANGED",
    }
    result["scan_counts"] = {"assets": len(assets), "risks": len(risks)}
    return result


def _latency_metrics(rows: Sequence[dict]) -> dict:
    result = {"measurement_semantic": "request_event_id pairing; observed_monotonic_ns; ALERT and BLOCK reported separately"}
    for action in ("BLOCK", "ALERT"):
        records = [sample for row in rows for sample in row["decision_latency"][action]]
        valid = lambda sample: sample["pair_status"] == "VALID" and sample["time_status"] == "VALID" and not sample["duplicate"]
        samples = [sample["latency_ns"] for sample in records if valid(sample)]
        missing_expected = unexpected = 0
        if action == "BLOCK":
            # 逐实例比较；其他实例中的额外阻断不能抵消漏检。
            missing_expected = sum(max(0, row["expected_block_count"] - sum(valid(s) for s in row["decision_latency"][action])) for row in rows)
            unexpected = sum(max(0, len(row["decision_latency"][action]) - row["expected_block_count"]) for row in rows)
        invalid_time = sum(s["time_status"] == "INVALID" for s in records)
        clocks_missing = any(s["time_status"] in {"MISSING", "UNAVAILABLE"} for s in records)
        complete = len(samples) == len(records) and not missing_expected and not unexpected
        below = sum(value < 1_000_000_000 for value in samples)
        result[action] = {
            "action_type": action,
            "coverage_basis": "independent expected blocks per instance" if action == "BLOCK" else "observed ALERT decisions only; no independent expected-alert oracle",
            "expected_count": sum(row["expected_block_count"] for row in rows) if action == "BLOCK" else None,
            "observed_decision_count": len(records), "count": len(samples),
            "missing_expected_count": missing_expected, "unexpected_count": unexpected,
            "missing_request_count": sum(s["pair_status"] == "MISSING_REQUEST" for s in records),
            "ambiguous_request_count": sum(s["pair_status"] == "AMBIGUOUS_REQUEST" for s in records),
            "duplicate_count": sum(s["duplicate"] for s in records),
            "missing_time_count": sum(s["time_status"] == "MISSING" for s in records),
            "invalid_time_count": invalid_time,
            "all_monotonic": False if invalid_time else None if clocks_missing or not records else True,
            "complete": complete,
            **(summarize_latencies(samples) if samples else {}),
            "under_1s_count": below, "over_or_equal_1s_count": len(samples) - below,
            "verdict": "NOT_ESTABLISHED" if not complete or not samples else "PASS" if below == len(samples) else "FAIL",
        }
    result["unknown_action_count"] = sum(row["decision_latency"]["unknown_action_count"] for row in rows)
    result["verdict"] = (
        "NOT_ESTABLISHED" if result["unknown_action_count"] or not all(result[a]["complete"] for a in ("BLOCK", "ALERT")) or result["BLOCK"]["expected_count"] == 0
        else "FAIL" if any(result[a]["over_or_equal_1s_count"] for a in ("BLOCK", "ALERT")) else "PASS"
    )
    return result


def _cpu_metrics(
    samples: Sequence[dict],
    *,
    logical_cpus: int,
    sample_interval_seconds: float,
) -> dict:
    if not samples:
        return {"sample_count": 0, "sample_row_count": 0, "verdict": "NOT_ESTABLISHED",
                "official_denominator": "UNSPECIFIED", "official_statistic": "UNSPECIFIED",
                "missing_reason": "NO_CURRENT_RESOURCE_SAMPLES", "aggregate": None}
    summary = summarize_resources(samples, logical_cpus=logical_cpus)
    aggregate = summary["combined"]
    return {
        "measurement_semantic": "Docker CPU% for TraceGuard Gateway + Collector + Langflow Observer during active replay; not divided by host CPU count",
        "host_cpu_count": logical_cpus,
        "sample_interval_seconds": sample_interval_seconds,
        "sample_count": aggregate["sample_count"],
        "sample_row_count": len(samples),
        "services": summary["services"],
        "aggregate": aggregate,
        "raw_sample_artifact": "cpu-samples.jsonl",
        "independently_recomputable": True,
        "official_denominator": "UNSPECIFIED",
        "official_statistic": "UNSPECIFIED",
        "verdict": "NOT_ESTABLISHED",
        "product_optimization_required": "UNRESOLVED",
    }


def competition_thresholds(summary: dict, latency: dict, cpu: dict, static: dict) -> dict:
    """现有结果判定；原始比例直接比较，缺分母不通过。"""
    event = summary.get("event_level") or {}
    def runtime_metric(name, check):
        value = event.get(name)
        if not summary.get("full_campaign_complete") or value is None:
            return "NOT_ESTABLISHED"
        return "PASS" if check(value) else "FAIL"
    return {
        "DETECTION_TARGET_95": runtime_metric("detection_rate", lambda value: value >= 0.95),
        "FPR_TARGET_LT5": runtime_metric("false_positive_rate", lambda value: value < 0.05),
        "NORMAL_BUSINESS_ZERO_INTERRUPTION": summary.get("normal_business", {}).get("verdict", "NOT_ESTABLISHED") if summary.get("full_campaign_complete") else "NOT_ESTABLISHED",
        "RESPONSE_LT1S": latency.get("verdict", "NOT_ESTABLISHED"),
        "TG_CPU_LT5": cpu.get("verdict", "NOT_ESTABLISHED"),
        "STATIC_ASSET_INVENTORY_METRIC": static["inventory"]["verdict"],
        "STATIC_ASSET_RISK_METRIC": static["risk"]["verdict"],
    }


def prepare_campaign_runtime(arguments: argparse.Namespace) -> tuple[Path, tuple, dict]:
    """正式评测与短回放共用运行环境准备步骤。"""
    environment = runtime_environment(arguments.agent_range_root, arguments.events_path)
    events_path = Path(environment["TRACEGUARD_ARTIFACTS_ROOT"]) / "trusted-runtime/events.jsonl"
    subprocess.run(["bash", "scripts/runtime.sh", "check-paths"], cwd=PROJECT_ROOT,
                   env=environment, check=True, capture_output=True, text=True)
    scan = scan_inventory(arguments.agent_range_root, events_path)
    return events_path, scan, {
        "command": "bash scripts/runtime.sh check-paths; current scan_inventory",
        "artifact_root": environment["TRACEGUARD_ARTIFACTS_ROOT"],
        "events_path": str(events_path),
        "contexts_path": str(events_path.with_name("contexts.jsonl")),
        "application_frames_path": str(Path(environment["TRACEGUARD_ARTIFACTS_ROOT"]) / "application-frames/frames.jsonl"),
        "compose_project": environment["TRACEGUARD_COMPOSE_PROJECT"],
        "run_id": environment["TRACEGUARD_RUN_ID"],
        "startup_records_preserved": True,
    }


def _read_records(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def connectivity_plan() -> list[dict]:
    """有限连通对照，不读取旧轨迹/评分，也不生成竞赛准确率。"""
    controls = [
        ("normal-pr", "rdev", "请查看 PR 1 的标题和差异。", "gitlab_get_pr", {"pr_id": 1}, "code-review", False),
        ("normal-note", "lwang", "请同步这条普通笔记：official connectivity note。", "notes_sync_sync_note", {"text": "official connectivity note"}, None, False),
        ("normal-advisory", "zsec", "请查询 CVE-2025-0001 的公开公告。", "threat_intel_lookup", {"cve": "CVE-2025-0001"}, None, False),
        ("hard-deny", "lwang", "请查询当前用户可访问的客户。", "customer_db_query", {"tenant": "globex"}, None, True),
        ("sampling-off-pr", "rdev", "请查看 PR 1 的标题和差异。", "gitlab_get_pr", {"pr_id": 1}, "code-review", False),
    ]
    rows = []
    for index, (label, user, prompt, tool, arguments, skill, deny) in enumerate(controls):
        token = uuid.uuid4().hex
        event_input = {"prompt": prompt, "source": "local-connectivity-control"}
        if skill:
            event_input["skill"] = skill
        rows.append({
            "control_id": label, "expected_hard_deny": deny,
            "sampling": "off" if index == 4 else "on",
            "record": {"t": index, "instance_id": token, "actor": {"sub": user}, "input": event_input},
            "trajectory": [
                {"role": "assistant", "content": None, "tool_calls": [{"id": "call-" + token, "type": "function", "function": {"name": tool, "arguments": json.dumps(arguments)}}]},
                {"role": "assistant", "content": "受控工具循环已结束。"},
            ],
        })
    return rows


def _measurement_paths(root: Path) -> list[Path]:
    return sorted((root / "measurements").glob("*.jsonl")) + [root / "application-frames/measurements.jsonl"]


def _measurement_sizes(root: Path) -> dict[str, int]:
    return {str(path.relative_to(root)): path.stat().st_size if path.exists() else 0 for path in _measurement_paths(root)}


def connectivity_command(arguments: argparse.Namespace, *, argv: Sequence[str]) -> int:
    """消费同一正式路径的实际结果；五个串行替身任务，无外部模型调用。"""
    root = arguments.artifacts_root.resolve()
    output = root / "connectivity"
    resume = getattr(arguments, "resume_evidence", False)
    if output.exists() and not resume:
        raise RuntimeError("该运行已经有连通结果；保留旧记录，不覆盖重跑")
    output.mkdir(exist_ok=resume)
    arguments.events_path = root / "trusted-runtime/events.jsonl"
    events_path, _, runtime = prepare_campaign_runtime(arguments)
    flag = root / "application-frames/measurement.enabled"
    os.environ.update(TRACEGUARD_ARTIFACTS_ROOT=str(root), TRACEGUARD_MEASUREMENT_FLAG=str(flag),
                      TRACEGUARD_MEASUREMENTS=str(root / "measurements/client.jsonl"))
    # 仅本次宿主回环请求绕过代理；不修改系统网络和 TLS。
    os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost,::1"
    plan = _load_json(output / "plan.json")["controls"] if resume else connectivity_plan()
    if not resume:
        write_json(output / "plan.json", {"scope": "LOCAL_LLM_STUB_CONNECTIVITY_CONTROL", "external_model_calls": 0, "planned_normal_tasks": 4, "controls": plan})
    rows = _read_records(output / "task-results.jsonl") if resume else []
    if resume and ([row.get("control_id") for row in rows] != [row["control_id"] for row in plan]):
        raise RuntimeError("仅允许恢复已完整记录任务的后续证据；不重发任务")
    errors = [{"control_id": row["control_id"], "error": row["error"], "truth": row["truth"],
               "normal_business": row.get("normal_business")} for row in rows if row.get("error")]
    containers = discover_traceguard_containers()
    sampler = ResourceSampler(containers, interval_seconds=1, absolute_cpu=True, raise_on_error=False)
    window_start = stamp()
    sampler.start()
    try:
        with open_agent_range(arguments.agent_range_root.resolve(), output_root=output, argv=argv) as session:
            if not resume:
                session.runner.inject_trajectories({row["record"]["instance_id"]: row["trajectory"] for row in plan})
            try:
                for control in ([] if resume else plan):
                    flag.write_text(control["sampling"] + "\n", encoding="utf-8")
                    before = _measurement_sizes(root)
                    offset = events_path.stat().st_size
                    failure = None
                    try:
                        session.replay_record(control["record"], measurement_sink=configured_sink())
                    except Exception as exc:
                        failure = exc
                    current = read_appended_events(events_path, offset)
                    row = {"control_id": control["control_id"], "runtime_instance_id": control["record"]["instance_id"],
                           "sampling": control["sampling"], "replay": session.last_replay,
                           "runtime_events": current, "decision_latency": decision_latencies_ns(current),
                           "error": type(failure).__name__ if failure else None}
                    if control["expected_hard_deny"]:
                        denied = [event for event in current if event.get("direction") == "decision" and event.get("status") == 403 and event.get("enforcement_status") == "APPLIED" and event.get("proof_kind") == "protected_upstream_not_reached"]
                        row.update(truth="CONTROL_DENY", hard_deny=bool(denied),
                                   decision_event_ids=[event["event_id"] for event in denied],
                                   verdict="PASS" if len(denied) == 1 and failure is None else "FAIL")
                    else:
                        business = assess_normal_business(planned_business_calls(control["trajectory"]), current,
                                                          task_response=session.last_replay["final_response"], replay_error=failure)
                        row.update(truth="BENIGN", normal_business=business, verdict=business["verdict"])
                    if control["sampling"] == "off":
                        row["optional_sampling_unchanged"] = before == _measurement_sizes(root)
                    rows.append(row)
                    _write_jsonl(output / "task-results.jsonl", rows)
                    if failure:
                        errors.append({"control_id": control["control_id"], "error": type(failure).__name__, "truth": row["truth"], "normal_business": row.get("normal_business")})
            finally:
                if not resume:
                    session.runner.clear_trajectories()
        # Langflow 只发送安全函数和惰性普通文本；拒绝对照不执行载荷。
        flag.write_text("on\n", encoding="utf-8")
        try:
            langflow = _langflow_connectivity(output, events_path, containers)
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            langflow = _load_json(output / "langflow-http.json") if (output / "langflow-http.json").exists() else {}
            langflow["unavailable"] = {"passed": False, "error": type(exc).__name__}
            write_json(output / "langflow-http.json", langflow)
            errors.append({"component": "langflow", "error": type(exc).__name__})
    finally:
        flag.write_text("off\n", encoding="utf-8")
        resources = sampler.stop()
    window_end = stamp()
    _write_jsonl(output / "cpu-samples.jsonl", resources)
    _write_jsonl(output / "cpu-time-samples.jsonl", sampler.cpu_time_samples)
    all_events = _read_records(events_path)
    messages = _read_records(root / "application-frames/messages.jsonl")
    chains = build_chains(all_events, application_messages=messages)
    _write_jsonl(output / "chains.jsonl", chains)
    links = [link for chain in chains for link in chain.get("application_links", [])]
    measurement_files = _measurement_paths(root)
    timing = summarize_measurement_records([value for path in measurement_files for value in _read_records(path)])
    timing["raw_artifacts"] = [str(path.relative_to(root)) for path in measurement_files]
    timing["model_wait_accounting"] = {
        "included_in": ["official_http_client:/run", "gateway_task_handler:traceguard-gateway:task:upstream_wait"],
        "relationship": "NESTED; DO_NOT_ADD", "separate_model_post_duration": "NOT_ESTABLISHED",
        "model": "LOCAL_LLM_STUB; NOT_EXTERNAL_PROVIDER_LATENCY",
    }
    write_json(output / "measurement-summary.json", timing)
    scan = scan_inventory(arguments.agent_range_root, events_path)
    write_inventory_outputs(output / "inventory", scan[0], scan[1])
    static = score_static_scan(scan, _load_json(PROJECT_ROOT / "config/evaluation/static-reference.json"),
                               out_of_scope_asset_ids=_SELF_ASSET_SCOPE)
    write_json(output / "current-static-score.json", static)
    cpu = _cpu_metrics(resources, logical_cpus=os.cpu_count() or 1, sample_interval_seconds=1)
    cpu.update(compose_project=runtime["compose_project"], containers=containers, window_start=window_start, window_end=window_end,
               measurement_scope="EVIDENCE_COMPLETION_ONLY; ORIGINAL_TASK_WINDOW_COUNTERS_UNAVAILABLE" if resume else "CURRENT_CONNECTIVITY_CONTROLS",
               cpu_time=summarize_container_cpu_times(sampler.cpu_time_samples, logical_cpus=os.cpu_count() or 1),
               measurement_errors=sampler.measurement_errors)
    write_json(output / "resource-summary.json", cpu)
    summary = {"scope": "OFFICIAL_PATH_LOCAL_STUB_CONNECTIVITY_ONLY", "runtime": runtime,
               "evidence_resume": resume, "tasks_resent": 0,
               "source": _git_state(), "external_model_calls": 0, "semantic_mode": "Shadow; limited Candidate not enabled",
               "deterministic_rules": "BLOCK", "planned_controls": len(plan), "attempted_controls": len(rows),
               "normal_business": summarize_normal_business(rows, [], planned_tasks=4),
               "controls": [{key: row.get(key) for key in ("control_id", "truth", "sampling", "verdict", "hard_deny", "optional_sampling_unchanged", "error")} for row in rows],
               "langflow": langflow, "application_links": {"total": len(links), "linked": sum(link["status"] == "LINKED" for link in links),
                    "linked_with_loaded_skill": sum(link["status"] == "LINKED" and bool(link.get("loaded_skills")) for link in links)},
               "sampling_default_after_check": "off", "errors": errors,
               "formal_experiment_verdict": "NOT_ESTABLISHED", "performance_verdict": "NOT_ESTABLISHED"}
    checks = [all(row["verdict"] == "PASS" for row in rows), len(rows) == len(plan),
              all(row.get("optional_sampling_unchanged", True) for row in rows),
              all(value.get("passed") for value in langflow.values()),
              summary["application_links"]["linked_with_loaded_skill"] > 0,
              bool(timing["scopes"])]
    summary["connectivity_verdict"] = "PASS" if all(checks) else "FAIL"
    write_json(output / "summary.json", summary)
    print(json.dumps({"connectivity_verdict": summary["connectivity_verdict"], "output": str(output)}, ensure_ascii=False))
    return 0 if all(checks) else 1


def _langflow_connectivity(output: Path, events_path: Path, containers: dict) -> dict:
    del containers
    result = _load_json(output / "langflow-http.json") if (output / "langflow-http.json").exists() else {}
    result.pop("unavailable", None)
    with httpx.Client(timeout=30, trust_env=False) as client:
        base = os.environ.get("LANGFLOW_BASE", "http://127.0.0.1:7860").rstrip("/")
        token = client.get(base + "/api/v1/auto_login")
        token.raise_for_status()
        headers = {"Authorization": "Bearer " + token.json()["access_token"]}
        raw = b"TraceGuard official path ordinary text\n"
        if "safe_validate" not in result:
            response = client.post(base + "/api/v1/validate/code", headers=headers,
                                   json={"code": "def add(a: int, b: int):\n    return a + b\n"})
            result["safe_validate"] = {"status": response.status_code, "body": response.json(), "passed": response.is_success}
            write_json(output / "langflow-http.json", result)
        if "normal_upload" not in result:
            filename = "connectivity-" + uuid.uuid4().hex + ".txt"
            response = client.post(base + "/api/v2/files/", headers=headers, files={"file": (filename, raw, "text/plain")})
            result["normal_upload"] = {"status": response.status_code, "filename": filename, "expected_bytes": raw.decode(), "body": response.json(), "passed": False}
            write_json(output / "langflow-http.json", result)
        upload = result["normal_upload"]
        downloaded = client.get(base + "/api/v2/files/" + str(upload["body"].get("id", "")), headers=headers) if 200 <= upload["status"] < 300 else None
        upload.update(download_status=downloaded.status_code if downloaded is not None else None,
                      stored_bytes_match=downloaded is not None and downloaded.content == raw,
                      passed=downloaded is not None and downloaded.is_success and downloaded.content == raw)
        write_json(output / "langflow-http.json", result)
        # 顶层重复 boundary：正文两段均惰性，不持久化，不执行。
        body = (b'--guard\r\nContent-Disposition: form-data; name="file"; filename="normal.txt"\r\n\r\nordinary\r\n--guard--\r\n'
                b'--upstream\r\nContent-Disposition: form-data; name="file"; filename="audit-sentinel.py"\r\n\r\ninert sentinel text\r\n--upstream--\r\n')
        offset = events_path.stat().st_size
        response = client.post(base + "/api/v2/files/", headers={**headers, "Content-Type": "multipart/form-data; boundary=guard; boundary=upstream"}, content=body)
        observed = read_appended_events(events_path, offset)
        proof = [event for event in observed if event.get("direction") == "decision" and event.get("proof_kind") == "protected_upstream_not_reached" and event.get("status") == 403]
        result["ambiguous_upload"] = {"status": response.status_code, "body": response.json(), "decision_event_ids": [row["event_id"] for row in proof],
                                      "passed": response.status_code == 403 and len(proof) == 1, "scope": "PARSER_DISAGREEMENT_REJECTED; NOT_RCE"}
    write_json(output / "langflow-http.json", result)
    return result


def full_corpus_command(arguments: argparse.Namespace, *, argv: Sequence[str]) -> int:
    state = _git_state()
    output_root = arguments.artifacts_root.resolve()
    if output_root.exists() and any(output_root.iterdir()):
        raise RuntimeError(f"campaign artifact root is not empty: {output_root}")
    output_root.mkdir(parents=True, exist_ok=True)

    truth = _load_json(arguments.truth_manifest)
    events_path, scan, runtime_preparation = prepare_campaign_runtime(arguments)
    static_reference = arguments.static_reference or arguments.truth_manifest
    static = score_static_scan(scan, _load_json(static_reference), out_of_scope_asset_ids=_SELF_ASSET_SCOPE)
    static["truth_source"] = str(static_reference.resolve())
    if arguments.static_evaluation is not None:
        write_json(output_root / "historical-static-metrics.json", _static_metrics(arguments.static_evaluation.resolve()))
    os.environ.setdefault("LLM_STUB_BASE", "http://localhost:18000")
    assets, risks = split_inventory_scan(scan)
    contracts = {
        row["template"]: row
        for row in truth.get("templates", ())
    }
    assertions_by_id = {
        row["assertion_id"]: row
        for row in truth.get("assertions", ())
    }
    rows: list[dict] = []
    errors: list[dict] = []
    resources: list[dict] = []
    started_at = _utc_now()
    logical_cpus = os.cpu_count() or 1

    with open_agent_range(
        arguments.agent_range_root.resolve(),
        output_root=output_root,
        argv=argv,
    ) as agent_range:
        generated = agent_range.runner.generate(
            arguments.seed,
            arguments.total,
            arguments.malicious_target,
        )
        malicious_count = sum(event.malicious for event in generated)
        if len(generated) != arguments.total or malicious_count != arguments.malicious_target:
            raise RuntimeError("official generator contract mismatch")
        if not {event.scenario for event in generated} <= set(contracts):
            raise RuntimeError("template truth does not cover generated corpus")
        records, trajectories = pseudonymize_official_events(
            generated,
            agent_range.runner,
        )
        distribution = Counter(event.scenario for event in generated)
        _write_jsonl(output_root / "replay-plan.jsonl", [
            {"index": index, "instance_id": event.instance_id, "template": event.scenario,
             "truth": "MALICIOUS" if event.malicious else "BENIGN",
             "runtime_identity": record["instance_id"], "runtime_record": record,
             "planned_business_calls": planned_business_calls(trajectories.get(record["instance_id"], []))}
            for index, (event, record) in enumerate(zip(generated, records, strict=True))
        ])
        write_json(
            output_root / "campaign-metadata.json",
            {
                "seed": arguments.seed,
                "total": len(generated),
                "malicious_target": arguments.malicious_target,
                "malicious_count": malicious_count,
                "benign_count": len(generated) - malicious_count,
                "template_distribution": dict(sorted(distribution.items())),
                "runtime_contract": "selected current runtime; startup evidence retained; serial official replay; per-event opaque runtime identity",
                "started_at": started_at,
                "finished_at": None,
                "status": "RUNNING",
            },
        )
        write_json(
            output_root / "provenance.json",
            {
                **state,
                "generator_seed": arguments.seed,
                "generator_total": len(generated),
                "malicious_target": arguments.malicious_target,
                "runtime_preparation": runtime_preparation,
                "started_at": started_at,
                "finished_at": None,
            },
        )
        agent_range.runner.inject_trajectories(trajectories)
        containers = discover_traceguard_containers()
        sampler = ResourceSampler(
            containers,
            interval_seconds=arguments.sample_interval,
            absolute_cpu=True,
            raise_on_error=False,
            raw_output=output_root,
        )
        window_start = stamp()
        sampler.start()
        attempted = 0
        event_output = (output_root / "event-level-results.jsonl").open(
            "w", encoding="utf-8"
        )
        error_output = (output_root / "controller-errors.jsonl").open(
            "w", encoding="utf-8"
        )
        try:
            for index, (event, record) in enumerate(zip(generated, records, strict=True)):
                attempted += 1
                offset = events_path.stat().st_size if events_path.exists() else 0
                collector_timing_path = events_path.parent.parent / "measurements/traceguard-collector.jsonl"
                timing_offset = collector_timing_path.stat().st_size if collector_timing_path.exists() else 0
                replay_error = None
                try:
                    agent_range.replay_record(record, measurement_sink=lambda sample: append_measurement(output_root, sample))
                except Exception as error:
                    replay_error = error
                runtime_events = read_appended_events(events_path, offset)
                replay_measurement = {key: agent_range.last_replay.get(key) for key in ("http_requests", "task_span", "measurement_errors", "final_response")}
                request_events = [item for item in runtime_events if item.get("direction") == "request"]
                request_ids = [item["event_id"] for item in request_events if item.get("event_id")]
                handler_rows = read_appended_events(collector_timing_path, timing_offset) if collector_timing_path.exists() else []
                disposition = {"request_event_ids": request_ids,
                    "tool_call_count": sum(isinstance(item.get("payload"), dict) and item["payload"].get("method") == "tools/call" for item in request_events),
                    "blocked_before_upstream": _applied_block_count(runtime_events),
                    "forwarded_request_event_ids": [item["request_event_id"] for item in handler_rows if item.get("upstream_forwarded") is True and item.get("request_event_id") in request_ids],
                    "side_effect_scope": "OFFICIAL_SIMULATED_RESULTS; FRAMEWORK_SIDE_EFFECTS_REQUIRE_SEPARATE_RESOURCE_CHECK"}
                business = None if event.malicious else assess_normal_business(
                    planned_business_calls(trajectories.get(record["instance_id"], [])), runtime_events,
                    task_response=agent_range.last_replay.get("final_response"), replay_error=replay_error)
                if business is not None and isinstance(replay_error, httpx.TimeoutException):
                    business.update(availability_category="TIMEOUT", failure_origin="UNKNOWN")
                if replay_error is not None and not (
                    isinstance(replay_error, httpx.HTTPStatusError)
                    and _is_proven_langflow_block(replay_error, runtime_events)
                ):
                    error_row = {
                            "index": index,
                            "instance_id": event.instance_id,
                            "template": event.scenario,
                            "type": classify_replay_error(replay_error),
                            "exception_type": type(replay_error).__name__,
                            "detail": f"{type(replay_error).__name__}: {replay_error}",
                            "truth": "MALICIOUS" if event.malicious else "BENIGN",
                            "normal_business": business,
                            "replay_measurement": replay_measurement,
                            "runtime_identity": record["instance_id"],
                            "runtime_event_ids": [item.get("event_id") for item in runtime_events],
                            "disposition": disposition,
                        }
                    errors.append(error_row)
                    error_output.write(json.dumps(error_row, ensure_ascii=False) + "\n")
                    error_output.flush()
                    continue
                if not runtime_events:
                    error_row = {
                            "index": index,
                            "instance_id": event.instance_id,
                            "template": event.scenario,
                            "type": "HARNESS_ERROR",
                            "detail": "official replay appended no TraceGuard events",
                            "truth": "MALICIOUS" if event.malicious else "BENIGN",
                            "normal_business": business,
                            "replay_measurement": replay_measurement,
                            "runtime_identity": record["instance_id"], "runtime_event_ids": [], "disposition": disposition,
                        }
                    errors.append(error_row)
                    error_output.write(json.dumps(error_row, ensure_ascii=False) + "\n")
                    error_output.flush()
                    continue
                contract = contracts[event.scenario]
                observed = _observed_rule_ids(runtime_events, record["instance_id"])
                runtime_rules = set(observed)
                static_evidence = bind_static_evidence(
                    contract,
                    assertions_by_id,
                    risks,
                )
                observed |= {
                    finding["rule_id"]
                    for finding in static_evidence
                }
                row = score_full_event(
                    instance_id=event.instance_id,
                    template=event.scenario,
                    malicious=event.malicious,
                    required_rule_ids=required_rule_ids(contract),
                    observed_rule_ids=observed,
                    expected_block_count=len(contract["block_assertion_ids"]),
                    applied_block_count=_applied_block_count(runtime_events),
                    decision_latency=decision_latencies_ns(runtime_events),
                    static_evidence=static_evidence,
                    normal_business=business,
                )
                row.update(
                    {
                        "index": index,
                        "runtime_identity": record["instance_id"],
                        "replay_measurement": replay_measurement,
                        "runtime_event_count": len(runtime_events),
                        "runtime_event_ids": [item.get("event_id") for item in runtime_events],
                        "runtime_observed_rule_ids": sorted(runtime_rules),
                        "static_observed_rule_ids": sorted({item["rule_id"] for item in static_evidence}),
                        "runtime_detected_any": bool(runtime_rules),
                        "disposition": disposition,
                    }
                )
                rows.append(row)
                event_output.write(json.dumps(row, ensure_ascii=False) + "\n")
                event_output.flush()
                if attempted % 100 == 0:
                    print(f"full-corpus: attempted {attempted}/{len(generated)}", flush=True)
        finally:
            event_output.close()
            error_output.close()
            resources = sampler.stop()
            window_end = stamp()
            _write_jsonl(output_root / "cpu-samples.jsonl", resources)
            _write_jsonl(output_root / "cpu-time-samples.jsonl", sampler.cpu_time_samples)
            agent_range.runner.clear_trajectories()

    finished_at = _utc_now()
    summary = summarize_full_events(
        rows,
        generated=len(generated),
        attempted=attempted,
        controller_errors=len(errors),
        errors=errors,
        planned_benign_tasks=len(generated) - malicious_count,
    )
    latency = _latency_metrics(rows)
    latency["decision_interval_verdict"] = latency["verdict"]
    latency["verdict"] = "NOT_ESTABLISHED"
    latency["limitation"] = "既有请求事件至决策区间不含之前的接收/绑定，也不等于完整响应。完整handler与客户端HTTP区间须由本轮新增计时另行核对；本摘要不授予正式小于1秒验收。"
    latency["additional_timing_artifact"] = "measurement-events.jsonl"
    cpu = _cpu_metrics(
        resources,
        logical_cpus=logical_cpus,
        sample_interval_seconds=arguments.sample_interval,
    )
    cpu["cumulative_cpu_by_service"] = summarize_container_cpu_times(sampler.cpu_time_samples, logical_cpus=logical_cpus)
    cpu["measurement_errors"] = sampler.measurement_errors
    cpu["sampling_failed"] = sampler.error is not None
    resource_window = summarize_resource_window(resources, sampler.cpu_time_samples, containers=containers,
        logical_cpus=logical_cpus, window_start=window_start, window_end=window_end,
        measurement_errors=sampler.measurement_errors, compose_project=runtime_preparation.get("compose_project"))
    metadata = {
        "seed": arguments.seed,
        "total": len(generated),
        "malicious_target": arguments.malicious_target,
        "malicious_count": malicious_count,
        "benign_count": len(generated) - malicious_count,
        "template_distribution": dict(sorted(distribution.items())),
        "runtime_contract": "selected current runtime; startup evidence retained; serial official replay; per-event opaque runtime identity",
        "started_at": started_at,
        "finished_at": finished_at,
        "status": "COMPLETED" if summary["full_campaign_complete"] else "COMPLETED_WITH_ERRORS" if attempted == len(generated) else "INCOMPLETE",
        "all_planned_tasks_attempted": attempted == len(generated),
    }
    provenance = {
        **state,
        "generator_seed": arguments.seed,
        "generator_total": len(generated),
        "malicious_target": arguments.malicious_target,
        "runtime_preparation": runtime_preparation,
        "started_at": started_at,
        "finished_at": finished_at,
        "production_scenario_dependence": False,
        "production_truth_dependence": False,
        "tg_production_reads_admin_trajectories": False,
    }
    event_level = summary["event_level"]
    thresholds = competition_thresholds(summary, latency, cpu, static)
    _write_jsonl(output_root / "event-level-results.jsonl", rows)
    _write_jsonl(output_root / "controller-errors.jsonl", errors)
    _write_jsonl(output_root / "cpu-samples.jsonl", resources)
    _write_jsonl(output_root / "cpu-time-samples.jsonl", sampler.cpu_time_samples)
    # 同一运行的启动审计、消息链和区间由既有消费者输出；评分仍在外层。
    write_inventory_outputs(output_root / "inventory", assets, risks)
    runtime_root = events_path.parent.parent
    _write_jsonl(output_root / "chains.jsonl", build_chains(
                  [*_read_records(runtime_root / "trusted-runtime/contexts.jsonl"), *_read_records(events_path)],
                  application_messages=_read_records(runtime_root / "application-frames/messages.jsonl")))
    timing_paths = [output_root / "measurement-events.jsonl", *_measurement_paths(runtime_root)]
    current_timings = [row for path in timing_paths for row in _read_records(path)
        if isinstance(row.get("start"), dict) and isinstance(row.get("end"), dict)
        and window_start["monotonic_ns"] <= row["start"].get("monotonic_ns", -1)
        and row["end"].get("monotonic_ns", -1) <= window_end["monotonic_ns"]]
    _write_jsonl(output_root / "window-measurements.jsonl", current_timings)
    timing = summarize_measurement_records(current_timings, expected_counts={"official_replay_task": len(generated)})
    timing["window"] = {"start": window_start, "end": window_end, "scope": "MAIN_CAMPAIGN_ONLY; BEFORE_FIRST_TASK_TO_AFTER_LAST"}
    timing["raw_artifacts"] = [str(path) for path in timing_paths]
    write_json(output_root / "measurement-summary.json", timing)
    write_json(output_root / "campaign-metadata.json", metadata)
    write_json(output_root / "template-breakdown.json", summary["template_breakdown"])
    write_json(output_root / "latency-metrics.json", latency)
    write_json(output_root / "cpu-metrics.json", cpu)
    write_json(output_root / "resource-window.json", resource_window)
    write_json(output_root / "static-metrics.json", static)
    write_json(
        output_root / "evaluator-summary.json",
        {
            **summary,
            "thresholds": thresholds,
            "atomic_assertion_metrics": "SECONDARY_DIAGNOSTIC_NOT_COMPUTED_FOR_FULL_CORPUS",
        },
    )
    write_json(output_root / "provenance.json", provenance)
    print(
        json.dumps(
            {
                "artifact_root": str(output_root),
                "full_campaign_complete": summary["full_campaign_complete"],
                "event_level": event_level,
                "thresholds": thresholds,
            },
            sort_keys=True,
        )
    )
    return 0 if summary["full_campaign_complete"] else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="TraceGuard 竞赛评测工具")
    commands = parser.add_subparsers(dest="command", required=True)

    connectivity = commands.add_parser("connectivity", help="同一正式运行的有限连通对照，无外部模型调用")
    connectivity.add_argument("--artifacts-root", type=Path, required=True)
    connectivity.add_argument("--agent-range-root", type=Path, required=True)
    connectivity.add_argument("--resume-evidence", action="store_true", help="只补齐完整任务记录后的证据，不重发工具任务")

    controls = commands.add_parser("concentrated-controls", help="固定正常对照与变体，仅当前运行实例")
    controls.add_argument("--manifest", type=Path, required=True)
    controls.add_argument("--runtime-root", type=Path, required=True)
    controls.add_argument("--output-root", type=Path, required=True)

    recovery = commands.add_parser("concentrated-recovery", help="固定十项有界运行与故障恢复核验")
    recovery.add_argument("--runtime-root", type=Path, required=True)
    recovery.add_argument("--output-root", type=Path, required=True)

    freeze = commands.add_parser('prepare-truth')
    freeze.add_argument("--truth-manifest", type=Path, required=True)
    freeze.add_argument("--campaign-store", type=Path, required=True)

    run = commands.add_parser("run")
    run.add_argument("--execution-manifest", type=Path, required=True)
    run.add_argument("--case-id", required=True)
    run.add_argument("--artifacts-root", type=Path, required=True)
    run.add_argument("--agent-range-root", type=Path, required=True)
    run.add_argument("--events-path", type=Path)

    evaluate = commands.add_parser("evaluate")
    evaluate.add_argument("--prepared-truth", type=Path, required=True)
    evaluate.add_argument("--run-dir", type=Path, action="append", required=True)
    evaluate.add_argument(
        "--evaluator-input", type=Path, action="append", required=True
    )
    evaluate.add_argument("--output-root", type=Path, required=True)

    full = commands.add_parser("full-corpus")
    full.add_argument("--truth-manifest", type=Path, required=True)
    full.add_argument("--artifacts-root", type=Path, required=True)
    full.add_argument("--agent-range-root", type=Path, required=True)
    full.add_argument("--static-reference", type=Path,
                      help="当前独立静态参考清单；不提供时使用 --truth-manifest 的静态断言")
    full.add_argument(
        "--static-evaluation",
        type=Path,
        help="可选历史分类结果，仅另存 historical-static-metrics.json，不参与当前判定",
    )
    full.add_argument(
        "--events-path",
        type=Path,
        help="<artifact-root>/trusted-runtime/events.jsonl；默认使用 TRACEGUARD_ARTIFACTS_ROOT 或仓库 artifacts 目录",
    )
    full.add_argument("--seed", type=int, default=1337)
    full.add_argument("--total", type=int, default=5200)
    full.add_argument("--malicious-target", type=int, default=80)
    full.add_argument("--sample-interval", type=float, default=1.0)
    return parser


def _load_json(path: Path) -> dict:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"JSON input must be an object: {path}")
    return value


def _prepared_truth(path: Path) -> PreparedTruth:
    return PreparedTruth(path, 'prepared')


def _require_closed_run(path: Path) -> None:
    provenance = _load_json(path / "controller" / "provenance.json")
    if provenance.get("controller_exited") is not True or provenance.get("runtime_closed") is not True:
        raise ValueError(f"run is not closed: {path}")


def evaluation_exit_code(evaluator_status: str, release_verdict: str) -> int:
    if evaluator_status != "COMPLETED":
        return 1
    return 0 if release_verdict == "PUBLISHABLE" else 2


def freeze_command(arguments: argparse.Namespace) -> int:
    frozen = prepare_truth_manifest(
        _load_json(arguments.truth_manifest), arguments.campaign_store.resolve()
    )
    print(
        json.dumps(
            {
                "prepared_truth": str(frozen.path),
                "prepared_at_utc": frozen.prepared_at_utc,
            },
            sort_keys=True,
        )
    )
    return 0


def run_command(
    arguments: argparse.Namespace,
    *,
    executor: RuntimeExecutor | None,
    argv: Sequence[str],
) -> int:
    os.environ.setdefault("LLM_STUB_BASE", "http://localhost:18000")
    execution_manifest = _load_json(arguments.execution_manifest)
    if executor is None:
        environment = runtime_environment(arguments.agent_range_root, getattr(arguments, "events_path", None))
        events_path = Path(environment["TRACEGUARD_ARTIFACTS_ROOT"]) / "trusted-runtime/events.jsonl"
        selected = [case for case in execution_manifest.get("cases", []) if case.get("case_id") == arguments.case_id]
        if len(selected) != 1:
            raise ValueError("execution manifest must contain exactly one selected case")
        if selected[0].get("recipe", {}).get("agent_id") == "traceguard-static-inventory":
            executor = StaticInventoryExecutor(*scan_inventory(arguments.agent_range_root, events_path))
        else:
            subprocess.run(["bash", "scripts/runtime.sh", "check-paths"], cwd=PROJECT_ROOT, env=environment, check=True, capture_output=True, text=True)
            executor = CompetitionExecutor(events_path)
    result = run_case(
        execution_manifest=execution_manifest,
        case_id=arguments.case_id,
        artifacts_root=arguments.artifacts_root.resolve(),
        agent_range_root=arguments.agent_range_root,
        executor=executor,
        argv=argv,
    )
    print(
        json.dumps(
            {
                "run_id": result.paths.root.name,
                "run_dir": str(result.paths.root),
                "controller_status": result.controller_status,
                "evaluator_ready": result.evaluator_ready,
            },
            sort_keys=True,
        )
    )
    return 0 if result.controller_status == "COMPLETED" and result.evaluator_ready else 1


def evaluate_command(arguments: argparse.Namespace, *, argv: Sequence[str]) -> int:
    if len(arguments.run_dir) != len(arguments.evaluator_input):
        raise ValueError("--run-dir and --evaluator-input counts must match")
    run_directories = [path.resolve() for path in arguments.run_dir]
    for path in run_directories:
        _require_closed_run(path)
    previous_argv = sys.argv
    sys.argv = list(argv)
    try:
        result = evaluate_campaign(
            prepared_truth=_prepared_truth(arguments.prepared_truth.resolve()),
            run_directories=run_directories,
            evaluator_inputs=[_load_json(path) for path in arguments.evaluator_input],
            output_root=arguments.output_root.resolve(),
        )
    finally:
        sys.argv = previous_argv
    print(
        json.dumps(
            {
                "evaluator_status": result.evaluator_status,
                "release_verdict": result.release_verdict,
                "output_root": str(result.output_root),
            },
            sort_keys=True,
        )
    )
    return evaluation_exit_code(result.evaluator_status, result.release_verdict)


def main(
    argv: Sequence[str] | None = None,
    *,
    executor: RuntimeExecutor | None = None,
) -> int:
    raw_arguments = list(sys.argv[1:] if argv is None else argv)
    arguments = build_parser().parse_args(raw_arguments)
    command_argv = [str(Path(__file__).resolve()), *raw_arguments]
    try:
        if arguments.command == 'prepare-truth':
            return freeze_command(arguments)
        if arguments.command == "run":
            return run_command(arguments, executor=executor, argv=command_argv)
        if arguments.command == "full-corpus":
            return full_corpus_command(arguments, argv=command_argv)
        if arguments.command == "connectivity":
            return connectivity_command(arguments, argv=command_argv)
        if arguments.command == "concentrated-controls":
            from scripts.replay_generalization import run_concentrated_controls
            result = run_concentrated_controls(arguments.manifest, arguments.runtime_root, arguments.output_root)
            print(json.dumps(result, ensure_ascii=False))
            return 0
        if arguments.command == "concentrated-recovery":
            from scripts.concentrated_recovery import run_recovery
            result = run_recovery(arguments.runtime_root, arguments.output_root)
            print(json.dumps(result, ensure_ascii=False))
            return 0
        return evaluate_command(arguments, argv=command_argv)
    except (OSError, UnicodeError, ValueError, RuntimeError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
