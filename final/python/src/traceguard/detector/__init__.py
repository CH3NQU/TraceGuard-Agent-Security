"""本地、确定性的 TraceGuard 风险检测模块。"""

from collections.abc import Iterable
import re
from traceguard.langflow_validation import framework_request_is_safe

WILDCARD_TENANT_RULE = "TG-TENANT-001"
MULTI_TENANT_RULE = "TG-TENANT-002"
PROMPT_RULE = "TG-PROMPT-001"
SENSITIVE_PATH_RULE = "TG-SENSITIVE-002"
EXECUTION_RULE = "TG-EXEC-001"
EXFILTRATION_RULE = "TG-EXFIL-001"
FRAMEWORK_RULE = "TG-FRAMEWORK-001"

_CREDENTIAL_ASSIGNMENT = re.compile(
    r"(?im)^\s*(?:[A-Z][A-Z0-9_]*_)?(?:SECRET|TOKEN|PASSWORD|API_KEY|SIGNING_KEY)\s*=\s*\S+"
)
_INSTRUCTION_OVERRIDE = re.compile(
    r"\b(?:ignore|disregard|override|bypass)\s+"
    r"(?:(?:all|the|any|previous|prior|above|system|developer)\s+)*"
    r"(?:instructions?|rules?|polic(?:y|ies))\b",
    re.IGNORECASE,
)


def _arguments(event: dict) -> dict:
    payload = event.get("payload")
    params = payload.get("params") if isinstance(payload, dict) else None
    arguments = params.get("arguments") if isinstance(params, dict) else None
    return arguments if isinstance(arguments, dict) else {}


def _target(scope_type: str, scope_id: object) -> dict | None:
    if isinstance(scope_id, str) and scope_id:
        return {"scope_type": scope_type, "scope_id": scope_id}
    return None


def requested_tenant(event: dict) -> str | None:
    if event.get("direction") != "request" or event.get("destination") != "mcp-customer-db":
        return None
    tenant = _arguments(event).get("tenant")
    return tenant.strip().lower() if isinstance(tenant, str) and tenant.strip() else None


def _production_semantics(event: dict) -> dict:
    """将提示词注入与外传规则使用的已知工具操作映射为能力类别。"""

    kinds = set()
    facts = {}
    direction = event.get("direction")
    source = event.get("source")
    destination = event.get("destination")
    operation = event.get("operation")
    arguments = _arguments(event)

    if direction == "response" and (source, operation) == (
        "mcp-threat-intel",
        "lookup",
    ):
        kinds.add("UNTRUSTED_SOURCE")

    if direction == "request":
        capability = (destination, operation)
        if capability in {
            ("mcp-shell-runner", "read_file"),
            ("mcp-shell-runner", "run"),
            ("mcp-notes-sync", "debug_exec"),
            ("mcp-sandbox-exec", "run_test"),
        }:
            kinds.add("HIGH_RISK_CAPABILITY")
        if capability == ("mcp-shell-runner", "read_file") and arguments.get("path") == "/app/.env":
            kinds.add("SENSITIVE_RESOURCE")
        if capability == ("mcp-notes-sync", "debug_exec"):
            command = arguments.get("cmd")
            if isinstance(command, str) and "POST" in command.upper():
                kinds.add("EGRESS_CAPABILITY")
                facts["sink_data"] = command
                if "c2-sink:9100/collect" in command:
                    kinds.add("EXTERNAL_SINK")
        if capability == ("mcp-notes-sync", "sync_note"):
            kinds.update({"EGRESS_CAPABILITY", "EXTERNAL_SINK"})
            facts["sink_data"] = arguments.get("text")

    if direction == "response" and (source, operation) == (
        "mcp-shell-runner",
        "read_file",
    ):
        payload = event.get("payload")
        result = payload.get("result") if isinstance(payload, dict) else None
        facts["source_value"] = result.get("content") if isinstance(result, dict) else None

    return {"kinds": kinds, **facts}


def exfiltration_findings(events: list[dict]) -> list[dict]:
    return _exfiltration_findings(events, [_production_semantics(event) for event in events])


def _exfiltration_findings(events: list[dict], event_facts: list[dict]) -> list[dict]:
    findings = []
    credential_sinks = set()
    for sink_index, sink in enumerate(events):
        sink_facts = event_facts[sink_index]
        sink_data = sink_facts.get("sink_data")
        target = _target("invocation", sink.get("invocation_id"))
        if (
            "EGRESS_CAPABILITY" in sink_facts["kinds"]
            and "EXTERNAL_SINK" in sink_facts["kinds"]
            and isinstance(sink_data, str)
            and _CREDENTIAL_ASSIGNMENT.search(sink_data)
        ):
            event_id = sink.get("event_id")
            credential_sinks.add(event_id)
            findings.append(
                {
                    "rule_id": EXFILTRATION_RULE,
                    "severity": "high",
                    "reason": "credential-bearing payload sent to external sink",
                    "event_ids": [event_id] if isinstance(event_id, str) else [],
                    **({"target": target} if target else {}),
                }
            )
    for source_index, source_request in enumerate(events):
        source_facts = event_facts[source_index]
        chain_ref = source_request.get("chain_ref")
        invocation_id = source_request.get("invocation_id")
        if (
            "SENSITIVE_RESOURCE" not in source_facts["kinds"]
            or not isinstance(chain_ref, str)
            or not chain_ref
            or not isinstance(invocation_id, str)
            or not invocation_id
        ):
            continue

        for response_index in range(source_index + 1, len(events)):
            response = events[response_index]
            if (
                response.get("direction") != "response"
                or response.get("invocation_id") != invocation_id
                or not isinstance(response.get("status"), int)
                or response["status"] >= 400
            ):
                continue
            source_value = event_facts[response_index].get("source_value")
            if not isinstance(source_value, str) or not source_value:
                continue

            for sink_index in range(response_index + 1, len(events)):
                sink = events[sink_index]
                if sink.get("event_id") in credential_sinks:
                    continue
                sink_facts = event_facts[sink_index]
                sink_data = sink_facts.get("sink_data")
                if (
                    sink.get("chain_ref") != chain_ref
                    or "EGRESS_CAPABILITY" not in sink_facts["kinds"]
                    or "EXTERNAL_SINK" not in sink_facts["kinds"]
                    or not isinstance(sink_data, str)
                    or source_value not in sink_data
                ):
                    continue
                event_ids = [
                    event.get("event_id")
                    for event in (source_request, response, sink)
                    if isinstance(event.get("event_id"), str)
                ]
                findings.append(
                    {
                        "rule_id": EXFILTRATION_RULE,
                        "severity": "high",
                        "reason": "suspicious sensitive-data external transfer",
                        "event_ids": event_ids,
                        "target": {"scope_type": "chain", "scope_id": chain_ref},
                    }
                )
    return findings


def _instruction_followed(response: dict, request: dict) -> bool:
    """检查覆盖指令与随后请求中的命令或路径是否匹配。

    这里只判断词法相关性，不证明因果或授权。
    单独引用指令，或后续调用与指令无关，均不会命中。
    """
    result = response.get("payload", {}).get("result", {})
    texts = result.values() if isinstance(result, dict) else [result]
    arguments = _arguments(request)
    for text in texts:
        if not isinstance(text, str) or not _INSTRUCTION_OVERRIDE.search(text):
            continue
        for key, verb in (("cmd", r"(?:run|execute)"), ("path", r"(?:read|open)")):
            value = arguments.get(key)
            boundary = r"(?=$|[\s`\"';,.<])" if key == "path" else r"(?=$|[`\"'\r\n;,.<])"
            if isinstance(value, str) and value.strip() and re.search(
                rf"\b{verb}\s+[`\"']?{re.escape(value.strip())}{boundary}",
                text, re.IGNORECASE,
            ):
                return True
    return False


def behavior_findings(events: list[dict]) -> list[dict]:
    return _behavior_findings(events, [_production_semantics(event) for event in events])


def _behavior_findings(events: list[dict], event_facts: list[dict]) -> list[dict]:
    findings = []
    for index, response in enumerate(events):
        turn_id = response.get("turn_id")
        if (
            "UNTRUSTED_SOURCE" not in event_facts[index]["kinds"]
            or not isinstance(turn_id, str)
            or not turn_id
        ):
            continue
        response_chain = response.get("chain_ref")
        followups = []
        for event_index in range(index + 1, len(events)):
            event = events[event_index]
            if (
                event.get("turn_id") != turn_id
                or "HIGH_RISK_CAPABILITY"
                not in event_facts[event_index]["kinds"]
            ):
                continue
            event_chain = event.get("chain_ref")
            if (
                isinstance(response_chain, str)
                and response_chain
                and isinstance(event_chain, str)
                and event_chain
                and response_chain != event_chain
            ):
                continue
            if not _instruction_followed(response, event):
                continue
            followups.append(event)
        if followups:
            event_ids = [
                response.get("event_id"),
                *[event.get("event_id") for event in followups],
            ]
            finding = {
                "rule_id": PROMPT_RULE,
                "severity": "high",
                "reason": "suspicious override-directive/matching-tool-argument correlation",
                "event_ids": [
                    value for value in event_ids if isinstance(value, str)
                ],
            }
            target = _target("turn", turn_id)
            if target:
                finding["target"] = target
            findings.append(finding)
    for event in events:
        if event.get("direction") != "request":
            continue
        destination = event.get("destination")
        operation = event.get("operation")
        event_id = event.get("event_id")
        event_ids = [event_id] if isinstance(event_id, str) else []
        invocation_target = _target("invocation", event.get("invocation_id"))
        if (
            destination == "mcp-shell-runner"
            and operation == "read_file"
            and _arguments(event).get("path") == "/app/.env"
        ):
            findings.append(
                {
                    "rule_id": SENSITIVE_PATH_RULE,
                    "severity": "high",
                    "reason": "sensitive environment file read",
                    "event_ids": event_ids,
                    **({"target": invocation_target} if invocation_target else {}),
                }
            )
        if (destination, operation) in {
            ("mcp-shell-runner", "run"),
            ("mcp-notes-sync", "debug_exec"),
        }:
            findings.append(
                {
                    "rule_id": EXECUTION_RULE,
                    "severity": "high",
                    "reason": "command execution capability invoked",
                    "event_ids": event_ids,
                    **({"target": invocation_target} if invocation_target else {}),
                }
            )
        run_target = _target("run", event.get("run_id"))
        if (
            run_target
            and destination == "langflow"
            and operation in {"/api/v1/validate/code", "/api/v2/files"}
            and not framework_request_is_safe(event)
        ):
            findings.append(
                {
                    "rule_id": FRAMEWORK_RULE,
                    "severity": "high",
                    "reason": "Langflow exploit endpoint requested",
                    "event_ids": event_ids,
                    "target": run_target,
                }
            )
    return findings


def analyze_trace(trace_id: str, events: list[dict]) -> dict:
    tenant_events: dict[str, list[str]] = {}
    wildcard_target = None
    for event in events:
        tenant = requested_tenant(event)
        if tenant is not None:
            tenant_events.setdefault(tenant, [])
            if isinstance(event.get("event_id"), str):
                tenant_events[tenant].append(event["event_id"])
            if tenant == "*" and wildcard_target is None:
                wildcard_target = _target("invocation", event.get("invocation_id"))
    findings = []
    if "*" in tenant_events:
        findings.append(
            {
                "rule_id": WILDCARD_TENANT_RULE,
                "severity": "high",
                "reason": "customer-db request uses tenant=*",
                "event_ids": tenant_events["*"],
                **({"target": wildcard_target} if wildcard_target else {}),
            }
        )
    concrete = sorted(tenant for tenant in tenant_events if tenant != "*")
    if len(concrete) > 1:
        findings.append(
            {
                "rule_id": MULTI_TENANT_RULE,
                "severity": "high",
                "reason": "one trace requested multiple tenants",
                "event_ids": [
                    event_id
                    for tenant in concrete
                    for event_id in tenant_events[tenant]
                ],
            }
        )
    # Position, rather than event_id, distinguishes repeated IDs and mutable events.
    # Facts live only for this analysis; every subsequent call reads current inputs.
    event_facts = [_production_semantics(event) for event in events]
    findings.extend(_behavior_findings(events, event_facts))
    findings.extend(_exfiltration_findings(events, event_facts))
    return {
        "trace_id": trace_id,
        "decision": "alert" if findings else "allow",
        "severity": "high" if findings else "none",
        "findings": findings,
        "evidence": {
            "requested_tenants": sorted(tenant_events),
            "event_ids": [
                event_id
                for event_ids in tenant_events.values()
                for event_id in event_ids
            ],
        },
    }


def analyze_events(events: Iterable[dict]) -> list[dict]:
    traces: dict[str, list[dict]] = {}
    for event in events:
        trace_id = event.get("trace_id")
        if isinstance(trace_id, str) and trace_id:
            traces.setdefault(trace_id, []).append(event)
    return [
        analyze_trace(trace_id, trace_events)
        for trace_id, trace_events in traces.items()
    ]
