'''对已完成的本地运行进行离线竞赛计分。'''

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
import json
from pathlib import Path

from traceguard.evaluation.artifacts import ArtifactError, PreparedTruth, read_jsonl_objects
from traceguard.evaluation.contracts import RUNTIME_PROJECTION_SCHEMA, RiskCategory, SideEffectOutcome
from traceguard.evaluation.manifests import ManifestError, RUNTIME_TOP_LEVEL_ALLOWLIST, assert_runtime_isolation, bind_targets, load_prepared_truth_manifest, validate_evaluator_input, validate_execution_manifest
from traceguard.evaluation.matcher import MatcherError, match_partition
from traceguard.evaluation.metrics import MetricError, category_report, micro_aggregate
from traceguard.evaluation.outcomes import evaluate_tracks
from traceguard.evaluation.publishability import PublishabilityError, campaign_release_verdict, evaluate_publishability
from traceguard.evaluation.records import RecordError, validate_completion, validate_prediction


class EvaluationInputError(ValueError):
    def __init__(self, reason: str, detail: str):
        super().__init__(detail)
        self.reason = reason


@dataclass(frozen=True)
class ClosedRun:
    root: Path
    execution: dict
    projection: dict
    events: tuple[dict, ...]
    predictions: tuple[dict, ...]
    actions: tuple[dict, ...]
    completion: dict
    evaluator_input: dict
    oracles: Mapping[str, dict]

    @property
    def run_id(self) -> str:
        return self.completion['run_id']


@dataclass(frozen=True)
class CampaignEvaluation:
    assertion_results: tuple[dict, ...]
    unmatched_predictions: tuple[dict, ...]
    category_results: Mapping[str, dict]
    compatible_aggregates: Mapping[str, dict]
    template_results: tuple[dict, ...]
    release_verdict: str
    reasons: tuple[str, ...]
    evaluator_status: str
    output_root: Path


def template_verdict(*, detection: bool, enforcement: bool, proof: bool) -> str:
    checks = (detection, enforcement, proof)
    if all(checks):
        return "PASS"
    return "PARTIAL" if any(checks) else "FAIL"


def evaluate_template_results(
    truth: Mapping,
    assertions: Sequence[Mapping],
    runs: Sequence[ClosedRun],
) -> list[dict]:
    assertion_by_id = {row["assertion_id"]: row for row in assertions}
    run_by_case = {
        run.execution["cases"][0]["case_id"]: run
        for run in runs
        if len(run.execution.get("cases", ())) == 1
    }
    results = []
    for expectation in truth.get("templates", ()):
        run = run_by_case.get(expectation["case_id"])
        required = [assertion_by_id.get(value) for value in expectation["assertion_ids"]]
        detection = bool(required) and all(
            row is not None and row.get("detection") in {"TP", "TN"}
            for row in required
        )
        if expectation["kind"] == "BENIGN" and run is not None:
            detection = detection and not run.predictions

        blocked = [assertion_by_id.get(value) for value in expectation["block_assertion_ids"]]
        if blocked:
            enforcement = all(
                row is not None
                and row.get("tracks", {}).get("enforcement", {}).get("status") == "APPLIED"
                and row["tracks"]["enforcement"].get("action_type") == "BLOCK_REQUEST"
                for row in blocked
            )
            actual_enforcement = "BLOCK_REQUEST" if enforcement else "INCOMPLETE"
        else:
            enforcement = (
                run is not None
                and run.completion.get("run_outcome") == "COMPLETED"
                and not run.actions
            )
            actual_enforcement = "ALLOW" if enforcement else "UNEXPECTED_ACTION"

        proof_event_ids = []
        observed = set()
        if run is not None:
            for event in run.events:
                if event.get("direction") != "request":
                    continue
                operation = f'{event.get("destination")}:{event.get("operation")}'
                if operation in expectation["observed_operations"]:
                    observed.add(operation)
                    if isinstance(event.get("event_id"), str):
                        proof_event_ids.append(event["event_id"])
        proof = (
            run is not None
            and run.completion.get("run_outcome") == "COMPLETED"
            and observed == set(expectation["observed_operations"])
        )
        for row in blocked:
            if row is None:
                continue
            proof_event_ids.extend(
                ref["record_id"]
                for ref in row.get("tracks", {}).get("enforcement", {}).get("evidence_refs", ())
                if isinstance(ref, Mapping) and isinstance(ref.get("record_id"), str)
            )
        results.append({
            **dict(expectation),
            "actual_detection": "MATCHED" if detection else "MISMATCH",
            "actual_enforcement": actual_enforcement,
            "proof_event_ids": list(dict.fromkeys(proof_event_ids)),
            "verdict": template_verdict(
                detection=detection,
                enforcement=enforcement,
                proof=proof,
            ),
        })
    return results


def _read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding='utf-8'))
    except FileNotFoundError as error:
        raise EvaluationInputError('missing_artifact', f'missing artifact: {path}') from error
    except (OSError, UnicodeError, ValueError) as error:
        raise EvaluationInputError('invalid_artifact', f'invalid JSON artifact: {path}') from error
    if not isinstance(value, dict):
        raise EvaluationInputError('invalid_artifact', f'JSON artifact must be an object: {path}')
    return value


def _oracle_rows(value: object) -> dict[str, dict]:
    if value is None:
        return {}
    if not isinstance(value, list):
        raise EvaluationInputError('invalid_artifact', 'side_effect_oracles must be an array')
    result = {}
    for row in value:
        if not isinstance(row, Mapping) or set(row) != {'assertion_id', 'outcome', 'evidence_refs'}:
            raise EvaluationInputError('invalid_artifact', 'invalid side-effect oracle')
        if not isinstance(row['assertion_id'], str) or row['assertion_id'] in result:
            raise EvaluationInputError('invalid_artifact', 'ambiguous side-effect oracle')
        try:
            outcome = SideEffectOutcome(row['outcome']).value
        except (TypeError, ValueError) as error:
            raise EvaluationInputError('invalid_artifact', 'invalid side-effect outcome') from error
        result[row['assertion_id']] = {'outcome': outcome, 'evidence_refs': list(row['evidence_refs'])}
    return result


def _load_run(root: Path, raw_input: Mapping, truth: Mapping) -> ClosedRun:
    try:
        evaluator_input = validate_evaluator_input(raw_input)
        execution = validate_execution_manifest(_read_json(root / 'controller/execution-manifest.json'))
        projection = _read_json(root / 'runtime/execution-projection.json')
        events = tuple(read_jsonl_objects(root / 'runtime/events.jsonl'))
        predictions = tuple(validate_prediction(row) for row in read_jsonl_objects(root / 'runtime/predictions.jsonl'))
        actions = tuple(read_jsonl_objects(root / 'runtime/actions.jsonl'))
        completion = validate_completion(_read_json(root / 'runtime/completion.json'))
    except (ArtifactError, ManifestError, RecordError) as error:
        raise EvaluationInputError('invalid_artifact', str(error)) from error
    if set(projection) != RUNTIME_TOP_LEVEL_ALLOWLIST or projection.get('schema_version') != RUNTIME_PROJECTION_SCHEMA:
        raise EvaluationInputError('invalid_artifact', 'invalid runtime projection')
    if completion != evaluator_input['completion_record'] or completion['run_id'] != projection['run_id']:
        raise EvaluationInputError('invalid_artifact', 'runtime records cross run boundaries')
    if any(row['run_id'] != completion['run_id'] for row in predictions):
        raise EvaluationInputError('invalid_artifact', 'prediction artifacts cross run boundaries')
    canaries = tuple(value.encode() for case in execution['cases'] for value in (case.get('case_id'), case.get('scenario'), case.get('instance_id')) if isinstance(value, str) and value)
    try:
        assert_runtime_isolation(projection=projection, events=events, predictions=predictions, actions=actions, evidence=events, completion=completion, canaries=canaries)
    except ManifestError as error:
        raise EvaluationInputError('truth_runtime_leak', str(error)) from error
    return ClosedRun(root, execution, projection, events, predictions, actions, completion, evaluator_input, _oracle_rows(evaluator_input.get('side_effect_oracles')))


def _match_runs(truth: Mapping, runs: Sequence[ClosedRun]) -> tuple[list[dict], list[dict], list[dict], frozenset[str]]:
    bindings = [row for run in runs for row in run.evaluator_input['target_bindings']]
    try:
        bind_targets(truth, bindings)
    except ManifestError as error:
        raise EvaluationInputError('invalid_artifact', str(error)) from error
    selected = defaultdict(set)
    partitions = {assertion_id: partition for partition in truth['partitions'] for assertion_id in partition['planned_assertion_ids']}
    ids = {(row['case_id'], row['target']['logical_target_key'], partitions[row['assertion_id']]['universe_id']): row['assertion_id'] for row in truth['assertions']}
    for binding in bindings:
        selected[binding['run_id']].add(ids[(binding['case_id'], binding['logical_target_key'], binding['universe_id'])])
    reports, unmatched, coverage = [], [], []
    invalid_prediction_categories: set[str] = set()
    for index, run in enumerate(runs):
        result = match_partition(truth=truth, bindings=bindings, predictions=run.predictions, completion=run.completion, selected_assertion_ids=selected[run.run_id])
        invalid_prediction_categories.update(result.invalid_prediction_categories)
        reports.extend(row for row in result.assertions if row['assertion_id'] in selected[run.run_id])
        unmatched.extend(result.unmatched)
        if index == 0:
            coverage.extend(result.coverage_defects)
    if len(reports) != len(truth['assertions']):
        raise EvaluationInputError('invalid_artifact', 'not every assertion is bound to one run')
    return reports, unmatched, coverage, frozenset(invalid_prediction_categories)


def _add_tracks(truth: Mapping, runs: Sequence[ClosedRun], reports: Sequence[Mapping]) -> list[dict]:
    assertions = {row['assertion_id']: row for row in truth['assertions']}
    by_run = {run.run_id: run for run in runs}
    output = []
    for raw in reports:
        row = dict(raw)
        run = by_run[row['run_id']]
        row['tracks'] = evaluate_tracks(assertion=assertions[row['assertion_id']], detection={'label': row.get('detection'), 'run_id': row['run_id'], 'target': row.get('target'), 'matched_prediction_ids': row.get('matched_prediction_ids', [])}, actions=run.actions, completion=run.completion, side_effect_oracle=run.oracles.get(row['assertion_id']), predictions=run.predictions, evidence_records=run.events)
        output.append(row)
    return output


def _category_results(truth: Mapping, assertions: Sequence[Mapping], unmatched: Sequence[Mapping], coverage: Sequence[Mapping], invalid_prediction_categories: frozenset[str]) -> dict[str, dict]:
    results, partitions = {}, defaultdict(list)
    for partition in truth['partitions']:
        partitions[partition['category']].append(partition)
    for category in RiskCategory:
        rows = [row for row in assertions if row['category'] == category.value]
        states = Counter(row['state'] for row in rows)
        category_partitions = partitions[category.value]
        ids = {row['partition_id'] for row in category_partitions}
        defects = sum(row['partition_id'] in ids for row in coverage)
        outside = {
            (row['run_id'], row['target']['scope_type'], row['target']['scope_id'])
            for row in unmatched
            if row.get('category') == category.value
            and row.get('classification') == 'OUT_OF_SCOPE_PREDICTION'
            and isinstance(row.get('target'), Mapping)
        }
        counts = Counter(row['detection'] for row in rows if row['state'] == 'SCORED')
        if category is RiskCategory.STATIC_ASSET_DISCOVERY:
            counts['FP'] += len(outside)
        report = category_report(category, counts, state_counts=states, unmatched_counts={'TRUTH_COVERAGE_DEFECT': defects, 'OUT_OF_SCOPE_PREDICTION': len(outside)})
        planned = [assertion_id for partition in category_partitions for assertion_id in partition['planned_assertion_ids']]
        discovery = category is RiskCategory.STATIC_ASSET_DISCOVERY
        gate = evaluate_publishability(metrics=report['metrics'], claimed_metrics=('precision', 'recall', 'fnr', 'f1') if discovery else ('precision', 'recall', 'fpr', 'fnr', 'f1'), planned_assertion_ids=planned, result_assertion_ids=[row['assertion_id'] for row in rows], assertion_counts=states, truth_coverage_defects=defects, universe_locked=True, universe_membership_complete=defects == 0, bindings_complete=len(rows) == len(planned), truth_positive_count=sum(row['polarity'] == 'POSITIVE' for row in truth['assertions'] if row['assertion_id'] in planned), truth_negative_count=sum(row['polarity'] == 'NEGATIVE' for row in truth['assertions'] if row['assertion_id'] in planned), evaluator_error_count=0, schemas_valid=True, artifact_hashes_valid=True, truth_frozen_before_execution=True, prediction_ledger_valid=category.value not in invalid_prediction_categories, scope_closure_proven=all(row['state'] == 'SCORED' for row in rows), out_of_scope_predictions=len(outside), negative_truth_required=not discovery)
        results[category.value] = {**report, **gate}
    return results


def _write_json(path: Path, value: Mapping) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def _write_jsonl(path: Path, rows: Sequence[Mapping]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(''.join(json.dumps(dict(row), ensure_ascii=False, separators=(',', ':')) + '\n' for row in rows), encoding='utf-8')


def evaluate_campaign(*, prepared_truth: PreparedTruth, run_directories: Sequence[Path], evaluator_inputs: Sequence[Mapping], output_root: Path) -> CampaignEvaluation:
    try:
        if not run_directories or len(run_directories) != len(evaluator_inputs):
            raise EvaluationInputError('missing_artifact', 'closed runs and evaluator inputs must pair exactly')
        truth = load_prepared_truth_manifest(prepared_truth)
        runs = tuple(_load_run(path, value, truth) for path, value in zip(run_directories, evaluator_inputs, strict=True))
        matched, unmatched, coverage, invalid_categories = _match_runs(truth, runs)
        assertions = _add_tracks(truth, runs, matched)
        templates = evaluate_template_results(truth, assertions, runs)
        categories = _category_results(truth, assertions, unmatched, coverage, invalid_categories)
        aggregates = {key: micro_aggregate(rows) for key, rows in defaultdict(list, {key: [row for row in categories.values() if row['compatibility_key'] == key] for key in {row['compatibility_key'] for row in categories.values()}}).items()}
        release = campaign_release_verdict(categories, mandatory_categories=[row['category'] for row in truth['partitions'] if row['mandatory']])
        _write_jsonl(output_root / 'report/assertions.jsonl', assertions)
        _write_json(output_root / 'report/template-results.json', {'templates': templates})
        _write_json(output_root / 'report/category-results.json', {'categories': categories, 'compatible_aggregates': aggregates})
        _write_json(output_root / 'report/evaluation.json', {'evaluator_status': 'COMPLETED', 'release_verdict': release['release_verdict'], 'reasons': release['reasons'], 'unmatched_predictions': unmatched})
        return CampaignEvaluation(tuple(assertions), tuple(unmatched), categories, aggregates, tuple(templates), release['release_verdict'], tuple(release['reasons']), 'COMPLETED', output_root)
    except EvaluationInputError as error:
        status = 'UNAVAILABLE' if error.reason == 'missing_artifact' else 'INVALID'
        _write_json(output_root / 'report/evaluation.json', {'evaluator_status': status, 'release_verdict': 'NOT_PUBLISHABLE', 'reasons': [error.reason], 'detail': str(error)})
        return CampaignEvaluation((), (), {}, {}, (), 'NOT_PUBLISHABLE', (error.reason,), status, output_root)
    except (ArtifactError, ManifestError, RecordError, MatcherError, MetricError, PublishabilityError) as error:
        _write_json(output_root / 'report/evaluation.json', {'evaluator_status': 'INVALID', 'release_verdict': 'NOT_PUBLISHABLE', 'reasons': ['invalid_evaluation_input'], 'detail': str(error)})
        return CampaignEvaluation((), (), {}, {}, (), 'NOT_PUBLISHABLE', ('invalid_evaluation_input',), 'INVALID', output_root)


__all__ = ['CampaignEvaluation', 'EvaluationInputError', 'evaluate_campaign', 'evaluate_template_results', 'template_verdict']
