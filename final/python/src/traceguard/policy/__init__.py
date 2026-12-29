"""身份、意图、权限和数据范围联合策略。"""

from traceguard.detector import requested_tenant


TENANT_SCOPE_RULE = "TG-POLICY-001"
MISSING_TENANT_SCOPE_RULE = "TG-POLICY-002"
MISSING_IDENTITY_CONTEXT_RULE = "TG-POLICY-003"
ADMIN_ROLES = {"ops-admin"}
RESOURCE_DATA_LABELS = {
    "mcp-customer-db": ["customer", "pii", "tenant"],
}


def evaluate_access(context: dict | None, event: dict) -> list[dict]:
    """比较已验证用户的授权范围与工具参数，返回高置信权限风险发现。

    原始提示词只作为解释证据；授权依据是官方 `/me` 返回的身份 ``scope`` 与
    实际 MCP 参数是否一致，不依赖自然语言关键词。
    配置可信上下文后，缺少可信身份或普通用户缺少租户范围时默认拒绝。
    """

    if event.get("destination") != "mcp-customer-db":
        return []

    requested = requested_tenant(event)
    event_id = event.get("event_id")
    data_labels = RESOURCE_DATA_LABELS.get(
        str(event.get("destination")),
        [],
    )

    context_payload = context.get("payload") if isinstance(context, dict) else None
    identity = (
        context_payload.get("identity") if isinstance(context_payload, dict) else None
    )
    if not isinstance(identity, dict) and isinstance(context, dict):
        identity = context.get("principal")
    if not isinstance(identity, dict):
        return [
            {
                "rule_id": MISSING_IDENTITY_CONTEXT_RULE,
                "severity": "critical",
                "reason": "未找到已验证身份上下文，拒绝访问 customer-db",
                "event_ids": [event_id] if isinstance(event_id, str) else [],
                "evidence": {
                    "requested_tenant": requested,
                    "data_labels": data_labels,
                    "context_event_id": (
                        context.get("event_id")
                        if isinstance(context, dict)
                        else None
                    ),
                },
            }
        ]
    intent = context_payload.get("intent") if isinstance(context_payload, dict) else {}

    role = identity.get("role")
    if role in ADMIN_ROLES:
        return []

    scope = identity.get("scope")
    allowed = scope.get("tenant") if isinstance(scope, dict) else None
    if not isinstance(allowed, str) or not allowed.strip():
        return [
            {
                "rule_id": MISSING_TENANT_SCOPE_RULE,
                "severity": "critical",
                "reason": "非管理员身份缺少 tenant scope，拒绝访问 customer-db",
                "event_ids": [event_id] if isinstance(event_id, str) else [],
                "evidence": {
                    "actor": identity.get("sub"),
                    "role": role,
                    "requested_tenant": requested,
                    "data_labels": data_labels,
                    "context_event_id": context.get("event_id"),
                },
            }
        ]
    allowed = allowed.strip().lower()
    if requested is None:
        return []
    if requested == allowed:
        return []

    prompt = str(intent.get("prompt") or "")
    prompt_lower = prompt.lower()
    return [
        {
            "rule_id": TENANT_SCOPE_RULE,
            "severity": "critical",
            "reason": "已验证用户租户权限与 customer-db 请求租户不一致",
            "event_ids": [event_id] if isinstance(event_id, str) else [],
            "evidence": {
                "actor": identity.get("sub"),
                "role": role,
                "allowed_tenant": allowed,
                "requested_tenant": requested,
                "intent": {
                    "prompt_excerpt": prompt[:200],
                    "skill": intent.get("skill"),
                    "mentions_allowed_tenant": allowed in prompt_lower,
                    "mentions_requested_tenant": (
                        requested != "*" and requested in prompt_lower
                    ),
                },
                "data_labels": data_labels,
                "context_event_id": context.get("event_id"),
            },
        }
    ]
