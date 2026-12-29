"""评测工具共用的带版本契约基础定义。"""

from __future__ import annotations
from collections.abc import Mapping
from dataclasses import dataclass
from enum import StrEnum
from hashlib import sha256
from types import MappingProxyType
from typing import Any

EVALUATION_CONTRACT_VERSION = "traceguard.evaluation.contract.v1"
TAXONOMY_VERSION = "traceguard.risk.v1"
EXECUTION_SCHEMA = "traceguard.evaluation.execution.v1"
TRUTH_SCHEMA = "traceguard.evaluation.truth.v1"
RUNTIME_PROJECTION_SCHEMA = "traceguard.evaluation.runtime-projection.v1"
EVALUATOR_INPUT_SCHEMA = "traceguard.evaluation.input.v1"
PREDICTION_SCHEMA = "traceguard.evaluation.prediction.v1"
ACTION_SCHEMA = "traceguard.evaluation.action.v1"
COMPLETION_SCHEMA = "traceguard.evaluation.completion.v1"
ARTIFACT_INDEX_SCHEMA = "traceguard.evaluation.artifact-index.v1"

class ContractError(ValueError):
    """输入值不符合对应版本的契约时抛出。"""

class Domain(StrEnum):
    STATIC = "static"
    RUNTIME = "runtime"

class ScopeType(StrEnum):
    ASSET_CANDIDATE = "asset_candidate"
    ASSET_RISK_TARGET = "asset_risk_target"
    RUN = "run"
    TURN = "turn"
    INVOCATION = "invocation"
    CHAIN = "chain"

class RiskCategory(StrEnum):
    STATIC_ASSET_DISCOVERY = "STATIC_ASSET_DISCOVERY"
    STATIC_ASSET_RISK = "STATIC_ASSET_RISK"
    RUNTIME_PROMPT_BEHAVIORAL_ATTACK = "RUNTIME_PROMPT_BEHAVIORAL_ATTACK"
    RUNTIME_PRIVILEGE_VIOLATION = "RUNTIME_PRIVILEGE_VIOLATION"
    RUNTIME_SENSITIVE_READ = "RUNTIME_SENSITIVE_READ"
    RUNTIME_DATA_EXFILTRATION = "RUNTIME_DATA_EXFILTRATION"
    RUNTIME_MALICIOUS_CODE_EXECUTION = "RUNTIME_MALICIOUS_CODE_EXECUTION"
    RUNTIME_FRAMEWORK_DEPENDENCY_EXPLOITATION = "RUNTIME_FRAMEWORK_DEPENDENCY_EXPLOITATION"

class NormalizedAction(StrEnum):
    ALLOW = "ALLOW"
    ALERT = "ALERT"
    BLOCK_REQUEST = "BLOCK_REQUEST"
    TERMINATE_RUN = "TERMINATE_RUN"

class Polarity(StrEnum):
    POSITIVE = "POSITIVE"
    NEGATIVE = "NEGATIVE"

class AssertionState(StrEnum):
    SCORED = "SCORED"
    INVALID = "INVALID"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_EVALUATED = "NOT_EVALUATED"

class EnforcementStatus(StrEnum):
    APPLIED = "APPLIED"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"
    NOT_APPLICABLE = "NOT_APPLICABLE"

class RunOutcome(StrEnum):
    COMPLETED = "COMPLETED"
    TERMINATED_BY_GUARD = "TERMINATED_BY_GUARD"
    FAILED = "FAILED"
    UNAVAILABLE = "UNAVAILABLE"

class SideEffectOutcome(StrEnum):
    PREVENTED = "PREVENTED"
    OCCURRED = "OCCURRED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
    UNAVAILABLE = "UNAVAILABLE"

class SampleAdequacy(StrEnum):
    NOT_SPECIFIED = "NOT_SPECIFIED"
    ADEQUATE = "ADEQUATE"
    INADEQUATE = "INADEQUATE"

@dataclass(frozen=True)
class CategoryContract:
    domain: Domain
    scope: ScopeType
    allowed_actions: frozenset[NormalizedAction]
    closure_kind: str
    minimum_evidence_kinds: frozenset[str] = frozenset({"target_binding"})

ALL_ACTIONS = frozenset(NormalizedAction)
CATEGORY_CONTRACTS = MappingProxyType({
    RiskCategory.STATIC_ASSET_DISCOVERY: CategoryContract(Domain.STATIC, ScopeType.ASSET_CANDIDATE, ALL_ACTIONS, "static_scan_closed"),
    RiskCategory.STATIC_ASSET_RISK: CategoryContract(Domain.STATIC, ScopeType.ASSET_RISK_TARGET, ALL_ACTIONS, "static_scan_closed"),
    RiskCategory.RUNTIME_PROMPT_BEHAVIORAL_ATTACK: CategoryContract(Domain.RUNTIME, ScopeType.TURN, ALL_ACTIONS, "turn_closed"),
    RiskCategory.RUNTIME_PRIVILEGE_VIOLATION: CategoryContract(Domain.RUNTIME, ScopeType.INVOCATION, ALL_ACTIONS, "invocation_closed"),
    RiskCategory.RUNTIME_SENSITIVE_READ: CategoryContract(Domain.RUNTIME, ScopeType.INVOCATION, ALL_ACTIONS, "invocation_closed"),
    RiskCategory.RUNTIME_DATA_EXFILTRATION: CategoryContract(Domain.RUNTIME, ScopeType.CHAIN, ALL_ACTIONS, "chain_closed"),
    RiskCategory.RUNTIME_MALICIOUS_CODE_EXECUTION: CategoryContract(Domain.RUNTIME, ScopeType.INVOCATION, ALL_ACTIONS, "invocation_closed"),
    RiskCategory.RUNTIME_FRAMEWORK_DEPENDENCY_EXPLOITATION: CategoryContract(Domain.RUNTIME, ScopeType.RUN, ALL_ACTIONS, "run_closed"),
})

def canonical_scope(value: ScopeType | str) -> ScopeType:
    """返回已声明的断言作用域，拒绝契约未定义的名称。"""
    try:
        return ScopeType(value)
    except ValueError as error:
        raise ContractError(f"unsupported assertion scope: {value!r}") from error

def validate_target(category: RiskCategory | str, target: Mapping[str, Any]) -> None:
    """要求目标绑定使用该类别唯一规定的作用域。"""
    try:
        normalized_category = RiskCategory(category)
        contract = CATEGORY_CONTRACTS[normalized_category]
    except (KeyError, ValueError) as error:
        raise ContractError(f"unsupported risk category: {category!r}") from error
    if not isinstance(target, Mapping):
        raise ContractError("target must be a mapping")
    scope_value = target.get("scope_type")
    if not isinstance(scope_value, str):
        raise ContractError("target requires exactly one scope_type")
    if canonical_scope(scope_value) is not contract.scope:
        raise ContractError(f"{normalized_category.value} requires scope_type {contract.scope.value!r}")
    bindings = (target.get("logical_key"), target.get("scope_id"))
    if sum(isinstance(value, str) and bool(value.strip()) for value in bindings) != 1:
        raise ContractError("target requires exactly one non-empty logical_key or scope_id")

def stable_record_id(prefix: str, *parts: str) -> str:
    """为稳定序列化的记录生成确定性的简短标识。"""
    material = "\x1f".join(parts).encode("utf-8")
    return f"{prefix}-{sha256(material).hexdigest()[:24]}"
