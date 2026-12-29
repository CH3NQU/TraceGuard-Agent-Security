"""把同一 trace_id 的运行时事件还原为可解释证据链。

这里处理的仍是普通 Python 字典：输入来自受保护运行环境 JSONL，输出交给
脚本写回 JSONL。模块不会修改原始事件，也不会把完整客户数据复制到证据链。
"""

from collections.abc import Iterable


def _as_dict(value: object) -> dict:
    """只接受字典；缺失或异常结构统一当作空字典处理。"""

    return value if isinstance(value, dict) else {}


def _is_intent(event: dict) -> bool:
    """判断事件是否代表一次智能体任务的开始。"""

    payload = _as_dict(event.get("payload"))
    return (
        event.get("channel") == "agent"
        and event.get("direction") == "request"
        and isinstance(payload.get("intent"), dict)
    )


def _split_runs(events: list[dict]) -> list[list[dict]]:
    """把复用同一 trace_id 的多次回放拆开。

    官方实例编号在重复回放时保持不变；第二个 intent 因此代表新一轮，而不是
    上一轮攻击链的后续步骤。
    """

    runs: list[list[dict]] = []
    current: list[dict] = []
    seen_intent = False
    for event in events:
        is_intent = _is_intent(event)
        if is_intent and seen_intent:
            runs.append(current)
            current = []
        current.append(event)
        seen_intent = seen_intent or is_intent
    if current:
        runs.append(current)
    return runs


def _build_step(event: dict, position: int) -> dict:
    """把一条原始事件压缩成证据链中的一个可读步骤。"""

    channel = event.get("channel")
    direction = event.get("direction")
    source = str(event.get("source") or "unknown")
    destination = str(event.get("destination") or "unknown")
    operation = str(event.get("operation") or "unknown")
    payload = _as_dict(event.get("payload"))

    kind = "event"
    summary = f"{source} 向 {destination} 执行 {operation}"
    evidence: dict = {"status": event.get("status")}

    if channel == "agent" and direction == "request":
        identity = _as_dict(payload.get("identity"))
        intent = _as_dict(payload.get("intent"))
        scope = _as_dict(identity.get("scope"))
        prompt = str(intent.get("prompt") or "")[:200]
        kind = "intent"
        summary = f"{source} 向 Agent 提交任务：{prompt or '未记录文本意图'}"
        evidence = {
            "actor": identity.get("sub"),
            "role": identity.get("role"),
            "tenant_scope": scope.get("tenant"),
            "prompt": prompt,
            "skill": intent.get("skill"),
            "model": intent.get("model"),
        }
    elif direction == "request":
        params = _as_dict(payload.get("params"))
        arguments = _as_dict(params.get("arguments"))
        kind = "tool_request"
        summary = f"{source} 调用 {destination}.{operation}"
        evidence = {"arguments": arguments, "rpc_method": payload.get("method")}
        evidence["application_frames"] = event.get("application_frames", {"status": "MISSING", "frames": []})
    elif direction == "response":
        result = _as_dict(payload.get("result"))
        rows = result.get("rows")
        kind = "tool_response"
        summary = f"{source} 向 {destination} 返回 {operation} 结果"
        evidence = {"status": event.get("status"), "request_event_id": event.get("request_event_id")}
        if isinstance(rows, list):
            tenants = sorted(
                {
                    str(row["tenant"])
                    for row in rows
                    if isinstance(row, dict) and row.get("tenant") is not None
                }
            )
            evidence["row_count"] = len(rows)
            evidence["tenants"] = tenants
    elif direction == "decision":
        findings = [
            finding
            for finding in payload.get("findings", [])
            if isinstance(finding, dict)
        ]
        decision = str(payload.get("decision") or "unknown")
        kind = "security_decision"
        summary = f"TraceGuard 作出 {decision} 决定"
        evidence = {
            "decision": decision,
            "severity": payload.get("severity"),
            "rule_ids": [
                finding["rule_id"]
                for finding in findings
                if isinstance(finding.get("rule_id"), str)
            ],
            "reasons": [
                finding["reason"]
                for finding in findings
                if isinstance(finding.get("reason"), str)
            ],
            "status": event.get("status"),
            "request_event_id": payload.get("request_event_id"),
        }

    trusted = {key: event.get(key) for key in ("context_id", "invocation_id", "attempt_id", "chain_ref", "parent_invocation_id", "caused_by_event_id") if event.get(key) is not None}
    if trusted:
        evidence["trusted_context"] = trusted
    return {
        "position": position, "event_id": event.get("event_id"),
        "observed_at": event.get("observed_at"), "kind": kind,
        "source": source, "destination": destination, "operation": operation,
        "summary": summary, "evidence": evidence,
    }


def build_chains(events: Iterable[dict], *, application_messages=None) -> list[dict]:
    """按 ``trace_id`` 分组并返回按时间排列的可解释证据链。

    没有有效 ``trace_id`` 的记录无法证明属于哪条调用链，因此会被忽略。
    没有阻断决定的链只标记为 ``observed``，不猜测它是否真正完成业务。
    """

    traces: dict[str, list[dict]] = {}
    for event in events:
        if not isinstance(event, dict):
            continue
        trace_id = event.get("trace_id")
        if not isinstance(trace_id, str) or not trace_id.strip():
            continue
        traces.setdefault(trace_id, []).append(event)

    chains = []
    for trace_id in sorted(traces):
        ordered = sorted(
            traces[trace_id],
            key=lambda event: str(event.get("observed_at") or "9999"),
        )
        for occurrence, run_events in enumerate(
            _split_runs(ordered),
            start=1,
        ):
            steps = [
                _build_step(event, position)
                for position, event in enumerate(run_events, start=1)
            ]
            decisions = [
                step["evidence"]
                for step in steps
                if step["kind"] == "security_decision"
            ]
            blocking_decisions = [
                item for item in decisions if item.get("decision") == "block"
            ]
            blocked = bool(blocking_decisions)
            severity_decisions = blocking_decisions if blocked else decisions
            severity = next(
                (
                    str(item["severity"])
                    for item in reversed(severity_decisions)
                    if item.get("severity")
                ),
                "none",
            )
            chains.append(
                {
                    "chain_id": f"{trace_id}#{occurrence}",
                    "trace_id": trace_id,
                    "occurrence": occurrence,
                    "outcome": "blocked" if blocked else "observed",
                    "severity": severity,
                    "steps": steps,
                }
            )
    if application_messages is not None:
        attach_application_links(chains, application_messages)
    return chains


def attach_application_links(chains, messages):
    """只消费生产者的显式当前引用；正文保留在原 messages.jsonl 中。"""
    index = {}
    for row in messages:
        if isinstance(row, dict) and row.get("record_id"):
            index.setdefault(row["record_id"], []).append(row)
    def record(identity, task, context, kind):
        rows = index.get(identity, [])
        if len(rows) != 1:
            return None
        row = rows[0]
        return row if (row.get("kind"), row.get("task_observation_id"), row.get("context_id")) == (kind, task, context) else None
    all_messages = [row for rows in index.values() if len(rows) == 1 for row in rows]
    for chain in chains:
        steps = chain["steps"]
        links = []
        for step in steps:
            if step["kind"] != "tool_request":
                continue
            evidence = step["evidence"]
            if evidence.get("rpc_method") not in (None, "tools/call") or step["destination"] == "langflow":
                continue
            frames = _as_dict(evidence.get("application_frames"))
            current = _as_dict(frames.get("message_context"))
            task = current.get("task_observation_id")
            context = _as_dict(evidence.get("trusted_context")).get("context_id")
            link = {"request_event_id": step["event_id"], "status": "MISSING",
                    "message_artifact": "application-frames/messages.jsonl",
                    "response_event_ids": [item["event_id"] for item in steps if item["kind"] == "tool_response" and item["evidence"].get("request_event_id") == step["event_id"]],
                    "decision_event_ids": [item["event_id"] for item in steps if item["kind"] == "security_decision" and item["evidence"].get("request_event_id") == step["event_id"]]}
            if task and context and frames.get("status") == "CAPTURED":
                link.update(status="PARTIAL", task_observation_id=task, context_id=context,
                            model_call_id=current.get("model_call_id"), assistant_message_ref=current.get("assistant_message_ref"),
                            observation_id=frames.get("observation_id"), input_message_refs=[], loaded_skills=[])
                model = record(current.get("model_call_id"), task, context, "model_call")
                assistant = record(current.get("assistant_message_ref"), task, context, "message")
                dispatches = [row for row in all_messages if row.get("kind") == "tool_dispatch"
                              and row.get("task_observation_id") == task and row.get("context_id") == context
                              and row.get("observation_id") == frames.get("observation_id")
                              and row.get("model_call_id") == current.get("model_call_id")
                              and row.get("assistant_message_ref") == current.get("assistant_message_ref")
                              and row.get("tool_call_id") == current.get("tool_call_id")
                              and row.get("tool_call_index") == current.get("tool_call_index")
                              and row.get("tool") == step["operation"]]
                replies = [row for row in all_messages if row.get("kind") == "model_response"
                           and row.get("task_observation_id") == task and row.get("context_id") == context
                           and row.get("model_call_id") == current.get("model_call_id") and row.get("message_ref") == current.get("assistant_message_ref")]
                if model and assistant and len(dispatches) == len(replies) == 1:
                    refs = model.get("message_refs", [])
                    inputs = [record(ref, task, context, "message") for ref in refs]
                    schema = record(model.get("tools_ref"), task, context, "tool_schema")
                    if refs and all(inputs) and schema and model.get("link_status") == "MATCHED" and model.get("capture_status") == "CAPTURED":
                        link.update(status="LINKED", input_message_refs=refs, tools_ref=model["tools_ref"],
                                    dispatch_ref=dispatches[0]["record_id"], model_response_ref=replies[0]["record_id"])
                        link["loaded_skills"] = [{"message_ref": item["record_id"], **item["origin"]} for item in inputs if _as_dict(item.get("origin")).get("kind") == "loaded_skill"]
            links.append(link)
        chain["application_links"] = links
