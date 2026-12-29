"""评测清单校验、冻结目标绑定与运行时真值隔离。"""

from __future__ import annotations

import ast
import copy
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
import json
from pathlib import Path, PurePosixPath
import re
from types import MappingProxyType
from traceguard.evaluation.artifacts import PreparedTruth, load_prepared_truth
from traceguard.evaluation.contracts import (
    CATEGORY_CONTRACTS,
    COMPLETION_SCHEMA,
    EVALUATION_CONTRACT_VERSION,
    EVALUATOR_INPUT_SCHEMA,
    EXECUTION_SCHEMA,
    RUNTIME_PROJECTION_SCHEMA,
    TAXONOMY_VERSION,
    TRUTH_SCHEMA,
    NormalizedAction,
    Polarity,
    RiskCategory,
    RunOutcome,
    ScopeType,
)


class ManifestError(ValueError):
    """评测清单或真值隔离边界无效时抛出。"""


@dataclass(frozen=True)
class RuntimeIdentifiers:
    run_id: str
    trace_id: str
    trajectory_token: str
    runtime_scope_ids: Mapping[str, str]

    def __post_init__(self) -> None:
        opaque = (self.run_id, self.trace_id, self.trajectory_token)
        if not all(_text(value) for value in opaque) or len(set(opaque)) != len(opaque):
            raise ManifestError("runtime identifiers must be non-empty and distinct")
        scopes = _mapping(self.runtime_scope_ids, "runtime_scope_ids")
        if not all(_text(key) and _text(value) for key, value in scopes.items()):
            raise ManifestError("runtime scope identifiers must be non-empty strings")
        object.__setattr__(self, "runtime_scope_ids", MappingProxyType(dict(scopes)))


@dataclass(frozen=True)
class ConcreteTarget:
    case_id: str
    run_id: str
    logical_target_key: str
    universe_id: str
    scope_type: str
    scope_id: str


@dataclass(frozen=True)
class CoverageDefect:
    kind: str
    partition_id: str
    universe_id: str
    logical_target_key: str


@dataclass(frozen=True)
class CoverageAudit:
    defects: tuple[CoverageDefect, ...]


RUNTIME_RECIPE_ALLOWLIST = frozenset(
    {"agent_id", "actor", "prompt", "input", "model", "skill"}
)
RUNTIME_TOP_LEVEL_ALLOWLIST = frozenset(
    {
        "schema_version",
        "run_id",
        "trace_id",
        "trajectory_token",
        "runtime_input",
        "scope_ids",
    }
)

_UTC = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z")
_EXECUTION_FIELDS = {
    "schema_version", "execution_manifest_id", "manifest_version", "created_at_utc", "cases",
}
_CASE_REQUIRED = {"case_id", "recipe", "logical_target_keys"}
_CASE_ALLOWED = _CASE_REQUIRED | {"scenario", "instance_id"}
_TRUTH_FIELDS = {
    "schema_version", "truth_manifest_id", "manifest_version", "taxonomy_version",
    "evaluation_contract_version", "campaign_id", "created_at_utc",
    "adjudication", "partitions", "evaluation_universes", "assertions",
}
_TRUTH_ALLOWED = _TRUTH_FIELDS | {'frozen_at_utc', 'templates'}
_PARTITION_FIELDS = {
    "partition_id", "category", "canonical_scope", "universe_id", "mandatory",
    "planned_assertion_ids",
}
_UNIVERSE_FIELDS = {"universe_id", "scope_type", "target_keys"}
_ASSERTION_FIELDS = {
    "assertion_id", "case_id", "category", "polarity", "target", "allowed_actions",
    "closure_requirements", "evidence_requirements",
}
_TEMPLATE_FIELDS = {
    "template", "case_id", "instance_id", "kind", "expected_semantic",
    "expected_detection", "expected_enforcement", "assertion_ids",
    "block_assertion_ids", "observed_operations", "known_boundaries",
}
_TARGET_FIELDS = {"scope_type", "logical_target_key"}
_BINDING_FIELDS = {
    "case_id", "run_id", "logical_target_key", "universe_id", "scope_type", "scope_id",
}
_EVALUATOR_FIELDS = {
    "schema_version", "evaluator_input_id", "created_at_utc", "truth_manifest",
    "execution_manifest", "runtime_artifacts", "case_bindings", "target_bindings",
    "completion_record",
}
_EVALUATOR_ALLOWED = _EVALUATOR_FIELDS | {"controller_provenance", "side_effect_oracles"}
_ARTIFACT_NAMES = {"events", "predictions", "actions", "completion", "evidence"}
_CLOSURE_BY_SCOPE = {
    "asset_candidate": "static_scan_closed",
    "asset_risk_target": "static_scan_closed",
    "run": "run_closed",
    "turn": "turn_closed",
    "invocation": "invocation_closed",
    "chain": "chain_closed",
}
_FORBIDDEN_KEYS = {
    "case_id", "scenario", "scenario_name", "instance_id", "assertion_id",
    "polarity", "label", "labels", "partition_id", "universe_id",
    "planned_assertion_ids", "canonical_scope", "scoring_scope", "taxonomy_version",
    "evaluation_contract_version",
}


def _text(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _mapping(value: object, path: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise ManifestError(f"{path} must be an object")
    return value


def _list(value: object, path: str) -> list:
    if not isinstance(value, list):
        raise ManifestError(f"{path} must be an array")
    return value


def _fields(value: object, required: set[str], path: str, allowed: set[str] | None = None) -> Mapping:
    result = _mapping(value, path)
    keys = set(result)
    permitted = required if allowed is None else allowed
    if not required.issubset(keys) or not keys.issubset(permitted):
        raise ManifestError(f"{path} has invalid fields")
    return result


def _timestamp(value: object, path: str) -> str:
    if not isinstance(value, str) or _UTC.fullmatch(value) is None:
        raise ManifestError(f"{path} must be a canonical UTC timestamp")
    try:
        datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as error:
        raise ManifestError(f"{path} must be a valid UTC timestamp") from error
    return value


def _strings(value: object, path: str, *, nonempty: bool = True) -> list[str]:
    rows = _list(value, path)
    if (nonempty and not rows) or not all(_text(row) for row in rows):
        raise ManifestError(f"{path} must contain non-empty strings")
    if len(set(rows)) != len(rows):
        raise ManifestError(f"{path} contains duplicates")
    return rows


def _unique(rows: Sequence[Mapping], key: str, path: str) -> None:
    values = [row[key] for row in rows]
    if len(set(values)) != len(values):
        raise ManifestError(f"{path} contains duplicate {key}")


def _relative_path(value: object, path: str) -> str:
    if not _text(value):
        raise ManifestError(f"{path} must be a relative artifact path")
    candidate = PurePosixPath(value)
    if candidate.is_absolute() or ".." in candidate.parts:
        raise ManifestError(f"{path} must stay inside the run bundle")
    return value


def _artifact_ref(value: object, path: str) -> None:
    ref = _fields(value, {'path'}, path)
    _relative_path(ref['path'], f'{path}.path')


def _record_ref(value: object, path: str) -> None:
    ref = _fields(value, {"artifact", "record_id"}, path)
    artifact = _relative_path(ref["artifact"], f"{path}.artifact")
    if (
        len(PurePosixPath(artifact).parts) < 2
        or PurePosixPath(artifact).parts[:1] != ("runtime",)
    ):
        raise ManifestError(f"{path}.artifact must stay inside runtime")
    if not _text(ref["record_id"]):
        raise ManifestError(f"{path}.record_id must be non-empty")


def _freeze(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _normalized_key(key: object) -> str:
    if not isinstance(key, str):
        return ""
    return re.sub(r"[^a-z0-9]+", "_", key.lower()).strip("_")


def _forbidden_key(
    key: object, *, artifact: str, direct_prediction_row: bool = False
) -> bool:
    normalized = _normalized_key(key)
    if not normalized:
        return False
    if artifact in {"events", "evidence"} and normalized == "rule_id":
        return False
    if artifact == "headers" and normalized in {"x_instance_id", "x_trace_id"}:
        return False
    if (
        artifact == "predictions"
        and direct_prediction_row
        and normalized in {"category", "rule_id"}
    ):
        return False
    exact_or_prefixed = any(
        normalized == name or normalized.endswith("_" + name)
        for name in _FORBIDDEN_KEYS
    )
    label_shaped = (
        normalized == "category"
        or normalized.endswith("_category")
        or normalized == "rule_id"
        or normalized.endswith("_rule_id")
    )
    return (
        exact_or_prefixed
        or label_shaped
        or "truth" in normalized
        or "evaluator" in normalized
        or normalized.startswith("evaluation_")
        or "_evaluation_" in normalized
        or normalized.startswith("expected_")
        or "_expected_" in normalized
    )


def _scan_recipe(value: object, path: str) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if _forbidden_key(key, artifact="projection"):
                raise ManifestError(f"{path}.{key} contains evaluation-only data")
            _scan_recipe(item, f"{path}.{key}")
    elif isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _scan_recipe(item, f"{path}[{index}]")


def _scalar_canaries(value: object) -> tuple[bytes, ...]:
    if isinstance(value, bytes):
        return (value,) if value else ()
    if isinstance(value, str):
        return (value.encode("utf-8"),) if value else ()
    if isinstance(value, Mapping):
        return tuple(
            canary for item in value.values() for canary in _scalar_canaries(item)
        )
    if isinstance(value, (list, tuple)):
        return tuple(canary for item in value for canary in _scalar_canaries(item))
    return ()


def _controller_canaries(case: Mapping) -> tuple[bytes, ...]:
    canaries = []
    for name in ("case_id", "scenario", "instance_id"):
        canaries.extend(_scalar_canaries(case.get(name)))
    for key, value in case.items():
        if _forbidden_key(key, artifact="projection"):
            canaries.extend(_scalar_canaries(value))
    return tuple(dict.fromkeys(canaries))


def validate_execution_manifest(value: Mapping[str, object]) -> dict:
    manifest = _fields(value, _EXECUTION_FIELDS, "execution manifest")
    if manifest["schema_version"] != EXECUTION_SCHEMA:
        raise ManifestError("unsupported execution manifest schema")
    for name in ("execution_manifest_id", "manifest_version"):
        if not _text(manifest[name]):
            raise ManifestError(f"execution manifest requires {name}")
    _timestamp(manifest["created_at_utc"], "execution manifest.created_at_utc")
    cases = _list(manifest["cases"], "execution manifest.cases")
    if not cases:
        raise ManifestError("execution manifest requires at least one case")
    normalized = []
    for index, raw in enumerate(cases):
        path = f"execution manifest.cases[{index}]"
        case = _fields(raw, _CASE_REQUIRED, path, _CASE_ALLOWED)
        if not _text(case["case_id"]):
            raise ManifestError(f"{path}.case_id must be non-empty")
        for optional in ("scenario", "instance_id"):
            if optional in case and not _text(case[optional]):
                raise ManifestError(f"{path}.{optional} must be non-empty")
        _strings(case["logical_target_keys"], f"{path}.logical_target_keys")
        recipe = _mapping(case["recipe"], f"{path}.recipe")
        _scan_recipe(recipe, f"{path}.recipe")
        normalized.append(case)
    _unique(normalized, "case_id", "execution manifest.cases")
    return copy.deepcopy(dict(manifest))


def _validate_adjudication(value: object) -> None:
    required = {"source", "adjudicated_at_utc", "corpus"}
    allowed = required | {"adjudicator_identity", "adjudicator_role"}
    adjudication = _fields(value, required, "truth manifest.adjudication", allowed)
    if not _text(adjudication["source"]):
        raise ManifestError("truth manifest adjudication requires source")
    identities = [adjudication.get("adjudicator_identity"), adjudication.get("adjudicator_role")]
    if not any(_text(item) for item in identities):
        raise ManifestError("truth manifest adjudication requires an adjudicator")
    if any(item is not None and not _text(item) for item in identities):
        raise ManifestError("truth manifest adjudicator fields must be non-empty")
    _timestamp(adjudication["adjudicated_at_utc"], "truth manifest.adjudication.adjudicated_at_utc")
    corpus = _fields(
        adjudication["corpus"], {"identity", "version"}, "truth manifest.adjudication.corpus"
    )
    if not all(_text(corpus[name]) for name in ("identity", "version")):
        raise ManifestError("truth manifest corpus provenance must be non-empty")


def validate_truth_manifest(value: Mapping[str, object]) -> dict:
    manifest = _fields(value, _TRUTH_FIELDS, "truth manifest", _TRUTH_ALLOWED)
    if manifest["schema_version"] != TRUTH_SCHEMA:
        raise ManifestError("unsupported truth manifest schema")
    if manifest["taxonomy_version"] != TAXONOMY_VERSION:
        raise ManifestError("unsupported truth taxonomy version")
    if manifest["evaluation_contract_version"] != EVALUATION_CONTRACT_VERSION:
        raise ManifestError("unsupported evaluation contract version")
    for name in ("truth_manifest_id", "manifest_version", "campaign_id"):
        if not _text(manifest[name]):
            raise ManifestError(f"truth manifest requires {name}")
    _timestamp(manifest["created_at_utc"], "truth manifest.created_at_utc")
    _validate_adjudication(manifest["adjudication"])

    partitions = []
    for index, raw in enumerate(_list(manifest["partitions"], "truth manifest.partitions")):
        path = f"truth manifest.partitions[{index}]"
        partition = _fields(raw, _PARTITION_FIELDS, path)
        for name in ("partition_id", "universe_id"):
            if not _text(partition[name]):
                raise ManifestError(f"{path}.{name} must be non-empty")
        try:
            category = RiskCategory(partition["category"])
        except (TypeError, ValueError) as error:
            raise ManifestError(f"{path}.category is unsupported") from error
        contract = CATEGORY_CONTRACTS[category]
        if partition["canonical_scope"] != contract.scope.value:
            raise ManifestError(f"{path}.canonical_scope is not canonical")
        if type(partition["mandatory"]) is not bool:
            raise ManifestError(f"{path}.mandatory must be boolean")
        _strings(
            partition["planned_assertion_ids"],
            f"{path}.planned_assertion_ids",
            nonempty=False,
        )
        partitions.append(partition)
    if not partitions:
        raise ManifestError("truth manifest requires at least one partition")
    _unique(partitions, "partition_id", "truth manifest.partitions")
    _unique(partitions, "universe_id", "truth manifest.partitions")

    universes = []
    for index, raw in enumerate(
        _list(manifest["evaluation_universes"], "truth manifest.evaluation_universes")
    ):
        path = f"truth manifest.evaluation_universes[{index}]"
        universe = _fields(raw, _UNIVERSE_FIELDS, path)
        if not _text(universe["universe_id"]):
            raise ManifestError(f"{path}.universe_id must be non-empty")
        try:
            ScopeType(universe["scope_type"])
        except (TypeError, ValueError) as error:
            raise ManifestError(f"{path}.scope_type is unsupported") from error
        _strings(universe["target_keys"], f"{path}.target_keys")
        universes.append(universe)
    _unique(universes, "universe_id", "truth manifest.evaluation_universes")
    universe_by_id = {row["universe_id"]: row for row in universes}
    if set(universe_by_id) != {row["universe_id"] for row in partitions}:
        raise ManifestError("truth partitions and universes must bind one-to-one")
    for partition in partitions:
        universe = universe_by_id[partition["universe_id"]]
        if universe["scope_type"] != partition["canonical_scope"]:
            raise ManifestError("truth universe scope is not canonical for its partition")
    partition_by_assertion_id = {}
    for partition in partitions:
        for assertion_id in partition["planned_assertion_ids"]:
            if assertion_id in partition_by_assertion_id:
                raise ManifestError("planned assertion IDs must appear exactly once")
            partition_by_assertion_id[assertion_id] = partition

    assertions = []
    for index, raw in enumerate(_list(manifest["assertions"], "truth manifest.assertions")):
        path = f"truth manifest.assertions[{index}]"
        assertion = _fields(raw, _ASSERTION_FIELDS, path)
        for name in ("assertion_id", "case_id"):
            if not _text(assertion[name]):
                raise ManifestError(f"{path}.{name} must be non-empty")
        try:
            category = RiskCategory(assertion["category"])
            Polarity(assertion["polarity"])
        except (TypeError, ValueError) as error:
            raise ManifestError(f"{path} has unsupported category or polarity") from error
        partition = partition_by_assertion_id.get(assertion["assertion_id"])
        if partition is None or partition["category"] != category.value:
            raise ManifestError(f"{path} is not planned by its category partition")
        target = _fields(assertion["target"], _TARGET_FIELDS, f"{path}.target")
        if target["scope_type"] != CATEGORY_CONTRACTS[category].scope.value:
            raise ManifestError(f"{path}.target scope is not canonical")
        if not _text(target["logical_target_key"]):
            raise ManifestError(f"{path}.target logical key must be non-empty")
        universe = universe_by_id[partition["universe_id"]]
        if target["logical_target_key"] not in universe["target_keys"]:
            raise ManifestError(f"{path}.target is outside its locked universe")
        actions = _strings(assertion["allowed_actions"], f"{path}.allowed_actions")
        try:
            action_set = {NormalizedAction(action) for action in actions}
        except ValueError as error:
            raise ManifestError(f"{path}.allowed_actions contains an unsupported action") from error
        if not action_set.issubset(CATEGORY_CONTRACTS[category].allowed_actions):
            raise ManifestError(f"{path}.allowed_actions exceeds the category contract")
        closure = set(_strings(assertion["closure_requirements"], f"{path}.closure_requirements"))
        evidence = set(_strings(assertion["evidence_requirements"], f"{path}.evidence_requirements"))
        contract = CATEGORY_CONTRACTS[category]
        if contract.closure_kind not in closure:
            raise ManifestError(f"{path} weakens category closure requirements")
        if not contract.minimum_evidence_kinds.issubset(evidence):
            raise ManifestError(f"{path} weakens category evidence requirements")
        assertions.append(assertion)
    _unique(assertions, "assertion_id", "truth manifest.assertions")

    assertion_by_id = {row["assertion_id"]: row for row in assertions}
    planned = [
        assertion_id
        for partition in partitions
        for assertion_id in partition["planned_assertion_ids"]
    ]
    if any(count != 1 for count in Counter(planned).values()):
        raise ManifestError("planned assertion IDs must appear exactly once")
    if set(planned) != set(assertion_by_id):
        raise ManifestError("planned assertion IDs must match assertions exactly")
    seen_targets = set()
    for partition in partitions:
        for assertion_id in partition["planned_assertion_ids"]:
            assertion = assertion_by_id[assertion_id]
            if assertion["category"] != partition["category"]:
                raise ManifestError("planned assertion is assigned to the wrong partition")
            key = (partition["partition_id"], assertion["target"]["logical_target_key"])
            if key in seen_targets:
                raise ManifestError("partition target has more than one assertion")
            seen_targets.add(key)

    templates = []
    for index, raw in enumerate(manifest.get("templates", [])):
        path = f"truth manifest.templates[{index}]"
        template = _fields(raw, _TEMPLATE_FIELDS, path)
        for name in (
            "template", "case_id", "instance_id", "expected_semantic",
            "expected_detection", "expected_enforcement",
        ):
            if not _text(template[name]):
                raise ManifestError(f"{path}.{name} must be non-empty")
        if template["kind"] not in {"BENIGN", "MALICIOUS"}:
            raise ManifestError(f"{path}.kind is unsupported")
        required = set(_strings(template["assertion_ids"], f"{path}.assertion_ids"))
        blocked = set(_strings(
            template["block_assertion_ids"],
            f"{path}.block_assertion_ids",
            nonempty=False,
        ))
        _strings(template["observed_operations"], f"{path}.observed_operations")
        _strings(
            template["known_boundaries"],
            f"{path}.known_boundaries",
            nonempty=False,
        )
        if not required.issubset(assertion_by_id) or not blocked.issubset(required):
            raise ManifestError(f"{path} references invalid assertions")
        templates.append(template)
    _unique(templates, "template", "truth manifest.templates")
    _unique(templates, "case_id", "truth manifest.templates")
    return copy.deepcopy(dict(manifest))


def audit_truth_coverage(manifest: Mapping[str, object]) -> CoverageAudit:
    partitions = manifest["partitions"]
    universes = {row["universe_id"]: row for row in manifest["evaluation_universes"]}
    assertions = {row["assertion_id"]: row for row in manifest["assertions"]}
    defects = []
    for partition in partitions:
        asserted = {
            assertions[assertion_id]["target"]["logical_target_key"]
            for assertion_id in partition["planned_assertion_ids"]
        }
        universe = universes[partition["universe_id"]]
        for key in universe["target_keys"]:
            if key not in asserted:
                defects.append(
                    CoverageDefect(
                        "TRUTH_COVERAGE_DEFECT", partition["partition_id"],
                        universe["universe_id"], key,
                    )
                )
    return CoverageAudit(tuple(defects))


def load_prepared_truth_manifest(prepared: PreparedTruth) -> Mapping[str, object]:
    try:
        manifest = validate_truth_manifest(load_prepared_truth(prepared))
    except ValueError as error:
        raise ManifestError(str(error)) from error
    return _freeze(manifest)


def _scan_runtime(
    value: object,
    path: str,
    canaries: tuple[bytes, ...],
    *,
    artifact: str,
    direct_prediction_row: bool = False,
) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            child = f"{path}.{key}"
            runtime_explanation = (
                artifact in {"events", "evidence"}
                and key == "data_labels"
                and re.fullmatch(
                    rf"{artifact}\[\d+\]\.payload\.findings\[\d+\]\.evidence",
                    path,
                )
            )
            if not runtime_explanation and _forbidden_key(
                key,
                artifact=artifact,
                direct_prediction_row=direct_prediction_row,
            ):
                raise ManifestError(f"forbidden runtime field at {child}")
            _scan_runtime(item, child, canaries, artifact=artifact)
        return
    if isinstance(value, (list, tuple)):
        for index, item in enumerate(value):
            _scan_runtime(
                item,
                f"{path}[{index}]",
                canaries,
                artifact=artifact,
                direct_prediction_row=artifact == "predictions" and path == artifact,
            )
        return
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str):
        raw = value.encode("utf-8")
    else:
        return
    if any(canary and canary in raw for canary in canaries):
        raise ManifestError(f"forbidden runtime canary at {path}")


def assert_runtime_isolation(
    *, projection: object, headers: object = None, environment: object = None,
    events: object = (), predictions: object = (), actions: object = (),
    evidence: object = (), completion: object = None, canaries: Sequence[bytes] = (),
) -> None:
    checked_canaries = tuple(canaries)
    if not all(isinstance(canary, bytes) for canary in checked_canaries):
        raise ManifestError("runtime canaries must be byte sequences")
    artifacts = {
        "projection": projection, "headers": {} if headers is None else headers,
        "environment": {} if environment is None else environment, "events": events,
        "predictions": predictions, "actions": actions, "evidence": evidence,
        "completion": {} if completion is None else completion,
    }
    for name, value in artifacts.items():
        _scan_runtime(value, name, checked_canaries, artifact=name)


def build_runtime_projection(
    case: Mapping,
    ids: RuntimeIdentifiers,
    *,
    canaries: Sequence[bytes] = (),
) -> dict:
    if not isinstance(ids, RuntimeIdentifiers):
        raise ManifestError("runtime identifiers are required")
    recipe = _mapping(_mapping(case, "case").get("recipe"), "case.recipe")
    projection = {
        "schema_version": RUNTIME_PROJECTION_SCHEMA,
        "run_id": ids.run_id,
        "trace_id": ids.trace_id,
        "trajectory_token": ids.trajectory_token,
        "runtime_input": {
            key: copy.deepcopy(recipe[key])
            for key in sorted(RUNTIME_RECIPE_ALLOWLIST & recipe.keys())
            if not (
                key == "agent_id"
                and recipe[key] == "traceguard-static-inventory"
            )
        },
        "scope_ids": dict(ids.runtime_scope_ids),
    }
    if set(projection) != RUNTIME_TOP_LEVEL_ALLOWLIST:
        raise ManifestError("runtime projection fields do not match the allowlist")
    assert_runtime_isolation(
        projection=projection,
        canaries=(*_controller_canaries(case), *canaries),
    )
    return projection


def _binding(value: object, path: str) -> ConcreteTarget:
    row = _fields(value, _BINDING_FIELDS, path)
    if not all(_text(row[name]) for name in _BINDING_FIELDS):
        raise ManifestError(f"{path} requires non-empty string fields")
    try:
        ScopeType(row["scope_type"])
    except ValueError as error:
        raise ManifestError(f"{path}.scope_type is unsupported") from error
    return ConcreteTarget(**{name: row[name] for name in _BINDING_FIELDS})


def bind_targets(
    truth_manifest: Mapping[str, object], bindings: Sequence[Mapping]
) -> dict[tuple[str, str, str], ConcreteTarget]:
    truth = truth_manifest if isinstance(truth_manifest, MappingProxyType) else validate_truth_manifest(truth_manifest)
    assertions = truth["assertions"]
    partition_by_assertion = {
        assertion_id: partition
        for partition in truth["partitions"]
        for assertion_id in partition["planned_assertion_ids"]
    }
    concrete = [_binding(row, f"target bindings[{index}]") for index, row in enumerate(bindings)]
    binding_ids = [
        (row.case_id, row.run_id, row.logical_target_key, row.universe_id)
        for row in concrete
    ]
    if len(set(binding_ids)) != len(binding_ids):
        raise ManifestError("target bindings contain duplicate universe bindings")
    logical_targets: dict[tuple[str, str, str], set[tuple[str, str]]] = {}
    concrete_targets: dict[tuple[str, str, str], set[tuple[str, str]]] = {}
    for row in concrete:
        logical_targets.setdefault(
            (row.case_id, row.run_id, row.logical_target_key), set()
        ).add((row.scope_type, row.scope_id))
        concrete_targets.setdefault(
            (row.run_id, row.scope_type, row.scope_id), set()
        ).add((row.case_id, row.logical_target_key))
    if any(len(targets) != 1 for targets in logical_targets.values()):
        raise ManifestError("target bindings contain an ambiguous logical target")
    if any(len(targets) != 1 for targets in concrete_targets.values()):
        raise ManifestError("target bindings reuse a concrete target")
    case_runs: dict[str, set[str]] = {}
    run_cases: dict[str, set[str]] = {}
    for row in concrete:
        case_runs.setdefault(row.case_id, set()).add(row.run_id)
        run_cases.setdefault(row.run_id, set()).add(row.case_id)
    if any(len(runs) != 1 for runs in case_runs.values()):
        raise ManifestError("target bindings cross run boundaries")
    if any(len(cases) != 1 for cases in run_cases.values()):
        raise ManifestError("target bindings reuse a run across cases")

    resolved = {}
    used = set()
    for index, assertion in enumerate(assertions):
        path = f"assertions[{index}]"
        if not isinstance(assertion, Mapping):
            raise ManifestError(f"{path} must be an object")
        case_id = assertion.get("case_id")
        target = _mapping(assertion.get("target"), f"{path}.target")
        logical_key = target.get("logical_target_key")
        scope_type = target.get("scope_type")
        if not all(_text(item) for item in (case_id, logical_key, scope_type)):
            raise ManifestError(f"{path} has an invalid target identity")
        partition = partition_by_assertion[assertion["assertion_id"]]
        candidates = [
            row
            for row in concrete
            if row.case_id == case_id
            and row.logical_target_key == logical_key
            and row.universe_id == partition["universe_id"]
        ]
        if len(candidates) != 1:
            raise ManifestError(f"{path} requires exactly one target binding")
        binding = candidates[0]
        if binding.scope_type != scope_type:
            raise ManifestError(f"{path} binding changes canonical scope")
        key = (case_id, logical_key, partition["universe_id"])
        if key in resolved:
            raise ManifestError(f"{path} duplicates an assertion target")
        resolved[key] = binding
        used.add(binding)
    if len(used) != len(concrete):
        raise ManifestError("target bindings contain unused or ambiguous records")
    return resolved


def validate_evaluator_input(value: Mapping[str, object]) -> dict:
    manifest = _fields(value, _EVALUATOR_FIELDS, "evaluator input", _EVALUATOR_ALLOWED)
    if manifest["schema_version"] != EVALUATOR_INPUT_SCHEMA:
        raise ManifestError("unsupported evaluator input schema")
    if not _text(manifest["evaluator_input_id"]):
        raise ManifestError("evaluator input requires evaluator_input_id")
    created_at = _timestamp(manifest["created_at_utc"], "evaluator input.created_at_utc")
    _artifact_ref(manifest['truth_manifest'], 'evaluator input.truth_manifest')
    _artifact_ref(manifest["execution_manifest"], "evaluator input.execution_manifest")
    if "controller_provenance" in manifest:
        _artifact_ref(manifest["controller_provenance"], "evaluator input.controller_provenance")
    artifacts = _fields(
        manifest["runtime_artifacts"], _ARTIFACT_NAMES, "evaluator input.runtime_artifacts"
    )
    for name in sorted(_ARTIFACT_NAMES):
        _artifact_ref(artifacts[name], f"evaluator input.runtime_artifacts.{name}")

    case_rows = _list(manifest["case_bindings"], "evaluator input.case_bindings")
    if not case_rows:
        raise ManifestError("evaluator input requires case bindings")
    case_to_run = {}
    run_to_case = {}
    for index, raw in enumerate(case_rows):
        path = f"evaluator input.case_bindings[{index}]"
        row = _fields(raw, {"case_id", "run_id"}, path)
        if not _text(row["case_id"]) or not _text(row["run_id"]):
            raise ManifestError(f"{path} requires non-empty identities")
        if row["case_id"] in case_to_run or row["run_id"] in run_to_case:
            raise ManifestError("evaluator input has duplicate or conflicting case bindings")
        case_to_run[row["case_id"]] = row["run_id"]
        run_to_case[row["run_id"]] = row["case_id"]

    target_rows = _list(manifest["target_bindings"], "evaluator input.target_bindings")
    if not target_rows:
        raise ManifestError("evaluator input requires target bindings")
    targets = [
        _binding(row, f"evaluator input.target_bindings[{index}]")
        for index, row in enumerate(target_rows)
    ]
    binding_ids = [
        (row.case_id, row.run_id, row.logical_target_key, row.universe_id)
        for row in targets
    ]
    logical: dict[tuple[str, str, str], set[tuple[str, str]]] = {}
    concrete: dict[tuple[str, str, str], set[tuple[str, str]]] = {}
    for row in targets:
        logical.setdefault(
            (row.case_id, row.run_id, row.logical_target_key), set()
        ).add((row.scope_type, row.scope_id))
        concrete.setdefault(
            (row.run_id, row.scope_type, row.scope_id), set()
        ).add((row.case_id, row.logical_target_key))
    if (
        len(set(binding_ids)) != len(binding_ids)
        or any(len(values) != 1 for values in logical.values())
        or any(len(values) != 1 for values in concrete.values())
    ):
        raise ManifestError("evaluator input target bindings are ambiguous")
    for row in targets:
        if case_to_run.get(row.case_id) != row.run_id:
            raise ManifestError("evaluator input target binding crosses runs")

    completion = _fields(
        manifest["completion_record"],
        {
            "schema_version", "run_id", "started_at_utc", "completed_at_utc",
            "run_outcome", "closed_scopes", "failure",
        },
        "evaluator input.completion_record",
    )
    if completion["schema_version"] != COMPLETION_SCHEMA:
        raise ManifestError("unsupported Completion Record schema")
    if completion["run_id"] not in run_to_case or set(case_to_run.values()) != {completion["run_id"]}:
        raise ManifestError("Completion Record does not close the evaluator input run")
    started_at = _timestamp(completion["started_at_utc"], "completion_record.started_at_utc")
    completed_at = _timestamp(completion["completed_at_utc"], "completion_record.completed_at_utc")
    if datetime.fromisoformat(completed_at[:-1] + "+00:00") < datetime.fromisoformat(
        started_at[:-1] + "+00:00"
    ):
        raise ManifestError("Completion Record completes before it starts")
    try:
        outcome = RunOutcome(completion["run_outcome"])
    except (TypeError, ValueError) as error:
        raise ManifestError("Completion Record has an unsupported run outcome") from error
    closed_rows = _list(completion["closed_scopes"], "completion_record.closed_scopes")
    if not closed_rows and outcome in {RunOutcome.COMPLETED, RunOutcome.TERMINATED_BY_GUARD}:
        raise ManifestError("Completion Record has no closed evaluation scopes")
    closed = set()
    for index, raw in enumerate(closed_rows):
        path = f"completion_record.closed_scopes[{index}]"
        row = _fields(
            raw,
            {
                "scope_type",
                "scope_id",
                "closed_at_utc",
                "closure_kind",
                "evidence_refs",
            },
            path,
        )
        try:
            scope = ScopeType(row["scope_type"])
        except (TypeError, ValueError) as error:
            raise ManifestError(f"{path}.scope_type is unsupported") from error
        if not all(_text(row[name]) for name in ("scope_id", "closure_kind")):
            raise ManifestError(f"{path} requires closure identity")
        if row["closure_kind"] != _CLOSURE_BY_SCOPE[scope.value]:
            raise ManifestError(f"{path}.closure_kind does not close its scope")
        closed_at = _timestamp(row["closed_at_utc"], f"{path}.closed_at_utc")
        if not (
            datetime.fromisoformat(started_at[:-1] + "+00:00")
            <= datetime.fromisoformat(closed_at[:-1] + "+00:00")
            <= datetime.fromisoformat(completed_at[:-1] + "+00:00")
        ):
            raise ManifestError(f"{path}.closed_at_utc is outside the run")
        evidence_refs = _list(row["evidence_refs"], f"{path}.evidence_refs")
        if not evidence_refs:
            raise ManifestError(f"{path} requires closure evidence")
        for ref_index, ref in enumerate(evidence_refs):
            _record_ref(ref, f"{path}.evidence_refs[{ref_index}]")
        key = (row["scope_type"], row["scope_id"])
        if key in closed:
            raise ManifestError("Completion Record duplicates a closed scope")
        closed.add(key)
    if outcome in {RunOutcome.COMPLETED, RunOutcome.TERMINATED_BY_GUARD} and any(
        (row.scope_type, row.scope_id) not in closed for row in targets
    ):
        raise ManifestError("Completion Record does not close every bound target")
    failure = completion["failure"]
    if failure is not None:
        failure = _fields(failure, {"code", "detail"}, "completion_record.failure")
        if not all(_text(failure[name]) for name in ("code", "detail")):
            raise ManifestError("Completion Record failure must be non-empty")
    if outcome in {RunOutcome.COMPLETED, RunOutcome.TERMINATED_BY_GUARD}:
        if failure is not None:
            raise ManifestError("successful run cannot carry failure information")
    elif failure is None:
        raise ManifestError("failed or unavailable run requires failure information")
    return copy.deepcopy(dict(manifest))


def assert_no_truth_loader_imports(paths: Sequence[Path]) -> None:
    forbidden = {"load_prepared_truth_manifest", "prepare_truth_manifest", "PreparedTruth"}
    truth_modules = {
        "traceguard.evaluation.manifests",
        "traceguard.evaluation.artifacts",
    }
    for path in paths:
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        except (OSError, UnicodeError, SyntaxError) as error:
            raise ManifestError(f"cannot audit runtime imports: {path}") from error
        for node in ast.walk(tree):
            names = set()
            if isinstance(node, ast.Import):
                if any(alias.name in truth_modules for alias in node.names):
                    raise ManifestError(f"truth loader import is forbidden at {path}")
            elif isinstance(node, ast.ImportFrom):
                names = {alias.name for alias in node.names}
                if (
                    node.module in truth_modules
                    and ("*" in names or names & forbidden)
                ) or (
                    node.module == "traceguard.evaluation"
                    and names & {"manifests", "artifacts"}
                ):
                    raise ManifestError(f"truth loader import is forbidden at {path}")
            elif isinstance(node, ast.Attribute):
                names = {node.attr}
            elif isinstance(node, ast.Name):
                names = {node.id}
            if names & forbidden:
                raise ManifestError(f"truth loader import is forbidden at {path}")


__all__ = [
    "ConcreteTarget",
    "CoverageAudit",
    "CoverageDefect",
    "ManifestError",
    "RUNTIME_RECIPE_ALLOWLIST",
    "RUNTIME_TOP_LEVEL_ALLOWLIST",
    "RuntimeIdentifiers",
    "assert_no_truth_loader_imports",
    "assert_runtime_isolation",
    "audit_truth_coverage",
    "bind_targets",
    "build_runtime_projection",
    "load_prepared_truth_manifest",
    "validate_evaluator_input",
    "validate_execution_manifest",
    "validate_truth_manifest",
]
