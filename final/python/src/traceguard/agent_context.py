"""供智能体适配器共用的规范身份与意图事件。"""

import json

from traceguard.collector import build_event


def normalize_intent(body: object) -> dict:
    """统一受支持的智能体输入格式，不信任输入自报的身份字段。"""

    request = body if isinstance(body, dict) else {}
    if "prompt" in request:
        prompt = str(request["prompt"])
        input_variant = "prompt"
    elif "input" in request:
        value = request["input"]
        prompt = (
            value
            if isinstance(value, str)
            else json.dumps(
                value,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
        )
        input_variant = "input"
    else:
        prompt = ""
        input_variant = "empty"
    return {
        "prompt": prompt,
        "skill": request.get("skill"),
        "model": request.get("model"),
        "input_variant": input_variant,
    }


def build_agent_context_event(
    trace_id: str,
    identity: dict,
    intent: dict,
    *,
    agent_id: str,
    trusted_context: dict | None = None,
) -> dict:
    """构建包含可信身份和待检查意图的规范事件。"""

    event = build_event(
        trace_id=trace_id,
        channel="agent",
        direction="request",
        source=str(identity.get("sub") or "unknown"),
        destination=agent_id,
        operation="run",
        payload={
            "identity": {
                "sub": identity.get("sub"),
                "role": identity.get("role"),
                "team": identity.get("team"),
                "scope": identity.get("scope", {}),
            },
            "intent": dict(intent),
        },
        status=None,
    )
    if trusted_context is not None:
        ref = trusted_context["ref"]
        event.update({**ref, "context_status": trusted_context["context_status"]})
    return event
