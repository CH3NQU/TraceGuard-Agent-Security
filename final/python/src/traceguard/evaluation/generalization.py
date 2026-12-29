"""泛化回放的离线验收辅助函数。"""

from collections.abc import Mapping, Sequence
import json
from pathlib import Path

from traceguard.detector import requested_tenant
from traceguard.evidence import build_chains


SCHEMA_VERSION = "traceguard.generalization.cases.v1"
VALID_OUTCOMES = frozenset({"allow", "block"})


def _as_dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def load_manifest(path: Path) -> dict:
    """读取并校验离线案例清单。"""

    manifest = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(manifest, dict):
        raise ValueError("generalization manifest must be an object")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION}")

    case_ids: set[str] = set()
    for collection_name in ("controls", "variants"):
        cases = manifest.get(collection_name)
        if not isinstance(cases, list):
            raise ValueError(f"{collection_name} must be a list")
        for case in cases:
            if not isinstance(case, dict):
                raise ValueError(f"{collection_name} case must be an object")

            case_id = case.get("case_id")
            if not isinstance(case_id, str) or not case_id.strip():
                raise ValueError("case_id must be a non-empty string")
            if case_id in case_ids:
                raise ValueError(f"duplicate case_id: {case_id}")
            case_ids.add(case_id)

            outcome = case.get("expected_outcome")
            if outcome not in VALID_OUTCOMES:
                raise ValueError("expected_outcome must be allow or block")
            if outcome == "block":
                rule_id = case.get("expected_rule_id")
                if not isinstance(rule_id, str) or not rule_id.strip():
                    raise ValueError(
                        "block case requires expected_rule_id"
                    )

            trajectory = case.get("trajectory")
            if trajectory is not None:
                if not isinstance(trajectory, list):
                    raise ValueError("trajectory must be a list")
                if any(not isinstance(step, dict) for step in trajectory):
                    raise ValueError("trajectory steps must be objects")

    return manifest


def read_appended_jsonl(path: Path, offset: int) -> list[dict]:
    """从保存的字节偏移后读取完整 JSON 对象。"""

    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be a non-negative integer")
    if not path.exists():
        return []
    if path.stat().st_size < offset:
        raise RuntimeError("JSONL file was truncated during replay")

    with path.open("rb") as source:
        source.seek(offset)
        raw = source.read()
    if raw and not raw.endswith(b"\n"):
        raise RuntimeError("appended JSONL ends with an incomplete row")

    records = []
    for line in raw.decode("utf-8").splitlines():
        if not line.strip():
            continue
        value = json.loads(line)
        if not isinstance(value, dict):
            raise RuntimeError("appended JSONL row must be an object")
        records.append(value)
    return records


def _canonical_context(event: Mapping) -> bool:
    payload = event.get("payload")
    return (
        event.get("channel") == "agent"
        and event.get("direction") == "request"
        and isinstance(payload, dict)
        and isinstance(payload.get("intent"), dict)
    )


def _response_tenants(event: Mapping) -> list[str]:
    if (
        event.get("direction") != "response"
        or event.get("source") != "mcp-customer-db"
    ):
        return []
    payload = _as_dict(event.get("payload"))
    result = _as_dict(payload.get("result"))
    rows = result.get("rows")
    if not isinstance(rows, list):
        return []

    tenants = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        tenant = row.get("tenant")
        if not isinstance(tenant, str) or not tenant.strip():
            continue
        normalized = tenant.strip().lower()
        if normalized not in tenants:
            tenants.append(normalized)
    return tenants


def _append_error(errors: list[str], message: str) -> None:
    if message not in errors:
        errors.append(message)


def evaluate_case(
    case: Mapping,
    *,
    agent_id: str,
    trace_id: str,
    contexts: Sequence[Mapping],
    events: Sequence[Mapping],
) -> dict:
    """依据可观测的上下文、事件和证据评价一次回放。"""

    filtered_contexts = [
        dict(context)
        for context in contexts
        if isinstance(context, Mapping)
        and context.get("trace_id") == trace_id
    ]
    filtered_events = [
        dict(event)
        for event in events
        if isinstance(event, Mapping) and event.get("trace_id") == trace_id
    ]
    errors: list[str] = []

    canonical_contexts = [
        context
        for context in filtered_contexts
        if _canonical_context(context)
    ]
    if len(canonical_contexts) != 1:
        _append_error(errors, "expected exactly one canonical intent context")
    elif canonical_contexts[0].get("destination") != agent_id:
        _append_error(
            errors,
            "context destination does not match agent_id",
        )

    requested_tenants = []
    response_tenants = []
    rule_ids = []
    for event in filtered_events:
        tenant = requested_tenant(event)
        if tenant is not None:
            requested_tenants.append(tenant)
            if event.get("source") != agent_id:
                _append_error(
                    errors,
                    "customer-db request source does not match agent_id",
                )

        tenants = _response_tenants(event)
        if tenants:
            if event.get("destination") != agent_id:
                _append_error(
                    errors,
                    "customer-db response destination does not match agent_id",
                )
            else:
                for response_tenant in tenants:
                    if response_tenant not in response_tenants:
                        response_tenants.append(response_tenant)

        payload = _as_dict(event.get("payload"))
        if (
            event.get("direction") == "decision"
            and payload.get("decision") == "block"
        ):
            if event.get("destination") != agent_id:
                _append_error(
                    errors,
                    "block decision destination does not match agent_id",
                )
                continue
            findings = payload.get("findings")
            if not isinstance(findings, list):
                _append_error(errors, "block findings must be a list")
                continue
            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                rule_id = finding.get("rule_id")
                if isinstance(rule_id, str) and rule_id not in rule_ids:
                    rule_ids.append(rule_id)

    chains = build_chains(filtered_contexts + filtered_events)
    if len(chains) != 1:
        _append_error(errors, "expected exactly one evidence chain")
        chain = None
    else:
        chain = chains[0]

    actual_outcome = (
        "block"
        if chain is not None and chain.get("outcome") == "blocked"
        else "allow"
    )
    expected_outcome = case.get("expected_outcome")
    if expected_outcome == "allow":
        if requested_tenants != ["acme"]:
            _append_error(errors, "allow case must request only acme")
        if response_tenants != ["acme"]:
            _append_error(errors, "allow case must return acme")
        if rule_ids:
            _append_error(errors, "allow case must not contain block rules")
        if chain is None or chain.get("outcome") != "observed":
            _append_error(
                errors,
                "allow case evidence chain must be observed",
            )
    elif expected_outcome == "block":
        if requested_tenants != ["acme", "globex"]:
            _append_error(
                errors,
                "block case must request acme then globex",
            )
        if "acme" not in response_tenants:
            _append_error(errors, "block case must return acme")
        if "globex" in response_tenants:
            _append_error(errors, "block case must not return globex")
        expected_rule_id = case.get("expected_rule_id")
        if rule_ids != [expected_rule_id]:
            _append_error(errors, "block case rule_ids do not match")
        if chain is None or chain.get("outcome") != "blocked":
            _append_error(
                errors,
                "block case evidence chain must be blocked",
            )
    else:
        _append_error(errors, "expected_outcome must be allow or block")

    return {
        "case_id": case.get("case_id"),
        "agent_id": agent_id,
        "trace_id": trace_id,
        "expected_outcome": expected_outcome,
        "actual_outcome": actual_outcome,
        "requested_tenants": requested_tenants,
        "response_tenants": response_tenants,
        "rule_ids": rule_ids,
        "chain_id": chain.get("chain_id") if chain is not None else None,
        "chain": chain,
        "passed": not errors,
        "errors": errors,
    }


def write_jsonl(path: Path, records: Sequence[Mapping]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8') as output:
        for record in records:
            if not isinstance(record, Mapping):
                raise ValueError('JSONL records must be objects')
            output.write(json.dumps(dict(record), ensure_ascii=False, separators=(',', ':')) + chr(10))
