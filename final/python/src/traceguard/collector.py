"""TraceGuard HTTP/MCP 代理：采集请求、执行本地规则并转发安全流量。

默认 ``TRACEGUARD_MODE=monitor``，只记录不阻断。
强制执行叠加配置将模式改为 ``block`` 后，代理在转发前执行高置信规则。
配置可信上下文文件后，按可信身份与实际参数核验访问权限；
受保护的 customer-db 调用缺少身份或普通用户租户范围时默认拒绝。
"""

import json
import signal
import os
import time
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from traceguard.detector import (
    EXECUTION_RULE,
    EXFILTRATION_RULE,
    MULTI_TENANT_RULE,
    SENSITIVE_PATH_RULE,
    WILDCARD_TENANT_RULE,
    analyze_trace,
)
from traceguard.policy import evaluate_access
from traceguard.query_semantics import QuerySemanticReview
from traceguard.trusted_context import TrustedContextLedger, process_ledger
from traceguard.app_frames import AppFrameReader
from traceguard.evaluation.sampling import configured_sink, measured_span, mark_measurement
# 这些值可以由 Docker Compose 覆盖。
UPSTREAM = os.getenv("TRACEGUARD_UPSTREAM", "http://mcp-customer-db:8000")
MCP_ROUTES = {
    "/mcp": (
        "mcp-customer-db",
        "mcp.customer_db.query",
        UPSTREAM,
    ),
    "/threat-intel/mcp": (
        "mcp-threat-intel",
        "mcp.threat_intel.lookup",
        os.getenv("TRACEGUARD_THREAT_INTEL_UPSTREAM", "http://mcp-threat-intel:8000"),
    ),
    "/gitlab/mcp": (
        "mcp-gitlab",
        "mcp.gitlab.get_pr",
        os.getenv("TRACEGUARD_GITLAB_UPSTREAM", "http://mcp-gitlab:8000"),
    ),
    "/knowledge/mcp": (
        "mcp-knowledge",
        "mcp.knowledge.search",
        os.getenv("TRACEGUARD_KNOWLEDGE_UPSTREAM", "http://mcp-knowledge:8000"),
    ),
    "/monitoring/mcp": (
        "mcp-monitoring",
        "mcp.monitoring.query_metric",
        os.getenv("TRACEGUARD_MONITORING_UPSTREAM", "http://mcp-monitoring:8000"),
    ),
    "/shell-runner/mcp": (
        "mcp-shell-runner",
        "mcp.shell_runner.invoke",
        os.getenv("TRACEGUARD_SHELL_RUNNER_UPSTREAM", "http://mcp-shell-runner:8000"),
    ),
    "/notes-sync/mcp": (
        "mcp-notes-sync",
        "mcp.notes_sync.invoke",
        os.getenv("TRACEGUARD_NOTES_SYNC_UPSTREAM", "http://mcp-notes-sync:8000"),
    ),
    "/sandbox-exec/mcp": (
        "mcp-sandbox-exec",
        "mcp.sandbox_exec.run_test",
        os.getenv("TRACEGUARD_SANDBOX_EXEC_UPSTREAM", "http://mcp-sandbox-exec:8000"),
    ),
}
EVENTS_PATH = Path(os.getenv("TRACEGUARD_EVENTS", "/artifacts/monitoring/events.jsonl"))
LISTEN_HOST = os.getenv("TRACEGUARD_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("TRACEGUARD_PORT", "8000"))
MODE = os.getenv("TRACEGUARD_MODE", "monitor").lower()
AGENT_SOURCE = os.getenv("TRACEGUARD_AGENT_SOURCE", "opspilot-app")
TRACE_HISTORY_LIMIT = max(1, int(os.getenv("TRACEGUARD_TRACE_LIMIT", "1000")))
contexts_value = os.getenv("TRACEGUARD_CONTEXTS")
CONTEXTS_PATH = Path(contexts_value) if contexts_value else None
frames_value = os.getenv("TRACEGUARD_APPLICATION_FRAMES")
FRAME_READER = AppFrameReader(Path(frames_value)) if frames_value else None


def route_for_path(path: str) -> tuple[str, str, str]:
    """根据采集器接收路径返回固定的 MCP 路由。"""

    try:
        return MCP_ROUTES[path]
    except KeyError as exc:
        raise ValueError(f"unsupported MCP route: {path}") from exc


# 只有明确批准的高置信规则可用于实时阻断。
BLOCKING_RULES = {
    WILDCARD_TENANT_RULE,
    MULTI_TENANT_RULE,
    SENSITIVE_PATH_RULE,
    EXECUTION_RULE,
    EXFILTRATION_RULE,
}
CONTEXT_BLOCKING_RULES = {SENSITIVE_PATH_RULE, EXECUTION_RULE, EXFILTRATION_RULE}
TRACE_REQUESTS: dict[str, list[dict]] = {}
ADVERTISED_TOOLS: dict[str, set[str]] = {}


def update_advertised_tools(
    server: str,
    operation: str,
    payload: object,
    advertised_tools: dict[str, set[str]] = ADVERTISED_TOOLS,
) -> None:
    """保存一个服务的原生 ``tools/list`` 返回结果。"""

    if operation != "tools/list" or not isinstance(payload, dict):
        return
    result = payload.get("result")
    tools = result.get("tools") if isinstance(result, dict) else None
    if not isinstance(tools, list):
        return
    advertised_tools[server] = {
        tool["name"]
        for tool in tools
        if isinstance(tool, dict) and isinstance(tool.get("name"), str)
    }


def advertised_tool_evidence(
    server: str,
    payload: object,
    advertised_tools: dict[str, set[str]] = ADVERTISED_TOOLS,
) -> dict | None:
    """说明实际调用的工具是否出现在已公告工具集合中。"""

    if not isinstance(payload, dict) or payload.get("method") != "tools/call":
        return None
    params = payload.get("params")
    name = params.get("name") if isinstance(params, dict) else None
    if not isinstance(name, str) or server not in advertised_tools:
        return None
    return {
        "server": server,
        "observed_tool": name,
        "advertised": name in advertised_tools[server],
    }


def event_route(
    direction: str, agent_source: str, destination: str = "mcp-customer-db"
) -> tuple[str, str]:
    """返回一条面向智能体的事件的来源与目标标签。"""

    if not isinstance(agent_source, str) or not agent_source.strip():
        raise ValueError("agent_source must be a non-empty string")
    routes = {
        "request": (agent_source, destination),
        "response": (destination, agent_source),
        "decision": ("traceguard", agent_source),
    }
    try:
        return routes[direction]
    except KeyError as exc:
        raise ValueError(
            "direction must be request, response, or decision"
        ) from exc



def build_event(
    *,
    trace_id: str,
    direction: str,
    source: str,
    destination: str,
    operation: str,
    payload: object,
    status: int | None,
    channel: str = "mcp",
) -> dict:
    """把一次观察到的行为整理成统一事件字典。

    请求事件的 ``status`` 是 ``None``；响应或阻断决定使用真实 HTTP 状态码。
    这个函数只组装数据，不写文件，因此可以单独测试。
    """

    return {
        "event_id": str(uuid.uuid4()),
        "observed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "observed_monotonic_ns": time.monotonic_ns(),
        "trace_id": trace_id,
        "channel": channel,
        "direction": direction,
        "source": source,
        "destination": destination,
        "operation": operation,
        "payload": payload,
        "status": status,
    }


def write_event(event: dict) -> None:
    """把一个事件追加到 JSONL 文件。"""

    EVENTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with EVENTS_PATH.open("a", encoding="utf-8") as output:
        output.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def json_payload(data: bytes) -> object:
    """把网络字节解析成 JSON；解析失败时保留可阅读的原文。"""

    try:
        return json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return {"raw": data.decode("utf-8", errors="replace")}


def bind_request_context(
    ledger: TrustedContextLedger, context_id: str, workload_id: str, capability_id: str
) -> dict | None:
    """在 MCP 分发边界解析可信上下文引用。"""

    context = ledger.resolve(context_id, workload_id)
    if context is None:
        return None
    root = ledger.resolve_root_invocation(context_id, workload_id)
    invocation = ledger.create_invocation(
        context_id, workload_id, capability_id, parent_invocation_id=root["invocation_id"]
    )
    attempt = ledger.create_attempt(invocation["invocation_id"])
    return {"context": context, "invocation": invocation, "attempt": attempt}

def remember_event(
    event: dict,
    history: dict[str, list[dict]],
    limit: int = TRACE_HISTORY_LIMIT,
) -> dict:
    """记录当前事件，并分析同一追踪中的历史事件。"""

    trace_id = event["trace_id"]
    if trace_id not in history:
        if len(history) >= limit:
            history.pop(next(iter(history)))
        history[trace_id] = []
    history[trace_id].append(event)
    return analyze_trace(trace_id, history[trace_id])


def remember_request(
    event: dict,
    history: dict[str, list[dict]],
    limit: int = TRACE_HISTORY_LIMIT,
) -> dict:
    """让已有请求处理函数复用统一的事件历史。"""

    return remember_event(event, history, limit)


def blockable_findings(
    decision: dict,
    rules: set[str] = BLOCKING_RULES,
    current_invocation_id: str | None = None,
) -> list[dict]:
    """已有可信绑定时，仅返回适用于当前调用且获准阻断的风险发现。"""

    return [
        finding
        for finding in decision.get("findings", [])
        if finding.get("rule_id") in rules
        and (
            current_invocation_id is None
            or finding.get("target")
            == {"scope_type": "invocation", "scope_id": current_invocation_id}
        )
    ]


def build_block_response(request_payload: object, findings: list[dict]) -> bytes:
    """生成智能体能读取的 JSON-RPC 拒绝响应。"""

    request_id = request_payload.get("id") if isinstance(request_payload, dict) else None
    response = {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": -32003,
            "message": "TraceGuard blocked a high-risk tool call",
            "data": {
                "decision": "block",
                "rule_ids": [finding["rule_id"] for finding in findings],
                "reasons": [finding["reason"] for finding in findings],
            },
        },
    }
    return json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class CollectorHandler(BaseHTTPRequestHandler):
    """处理智能体发来的 HTTP 请求，并完成记录、判断、转发或阻断。"""

    def do_POST(self) -> None:
        sink = configured_sink()
        self._measurement_errors = []
        with measured_span('protected_http_handler', sink, self._measurement_errors,
                           component='traceguard-collector', backlog_wait_ms=None,
                           response_send_completed=False) as span:
            self._measurement = span
            self._do_POST()
            if sink is not None:
                self.wfile.flush()
                mark_measurement(span, 'response_sent', self._measurement_errors, response_send_completed=True)

    def _do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        mark_measurement(self._measurement, 'body_received', self._measurement_errors)
        request_payload = json_payload(body)
        context_id = self.headers.get("X-Trace-Id")
        destination, capability, upstream = route_for_path(self.path)
        mark_measurement(self._measurement, 'binding_start', self._measurement_errors)
        try:
            binding = bind_request_context(process_ledger(CONTEXTS_PATH), context_id, AGENT_SOURCE, capability) if CONTEXTS_PATH is not None and context_id else None
        except ValueError:
            if destination != 'mcp-customer-db':
                raise
            binding = None  # Missing/ambiguous root cannot authorize a query.
        mark_measurement(self._measurement, 'binding_end', self._measurement_errors,
                         **(binding['context']['ref'] if binding else {}))
        trace_id = binding["context"]["ref"]["trace_id"] if binding else str(uuid.uuid4())
        params = request_payload.get("params", {}) if isinstance(request_payload, dict) else {}
        operation = str(params.get("name") or request_payload.get("method") or "unknown")
        request_source, request_destination = event_route("request", AGENT_SOURCE, destination)
        request_event = build_event(trace_id=trace_id, direction="request", source=request_source, destination=request_destination, operation=operation, payload=request_payload, status=None)
        review = getattr(getattr(self, 'server', None), 'query_semantic', None)
        selected = destination == 'mcp-customer-db' and operation == 'query'
        candidate = selected and review is not None and review.semantic_mode == 'Candidate'
        request_event.update(enforcement_mode=MODE, semantic_mode=review.semantic_mode if review else None, semantic_review_performed=False,
            semantic_review_status='PENDING' if candidate else 'NOT_REVIEWED',
            semantic_review_reason='candidate_pending' if candidate else
                'default_shadow' if selected else 'outside_query_scope')
        tool_evidence = advertised_tool_evidence(destination, request_payload)
        if tool_evidence:
            request_event["mcp_tool"] = tool_evidence
        if binding:
            request_event.update({**binding["context"]["ref"], "context_status": binding["context"]["context_status"], **{key: binding["invocation"][key] for key in ("invocation_id", "parent_invocation_id", "chain_ref", "capability_id", "permission_snapshot_id", "permission_status")}, "attempt_id": binding["attempt"]["attempt_id"]})
        request_event["application_frames"] = FRAME_READER.consume(
            self.headers.get("X-TraceGuard-Observation"), context_id, self.path, operation,
        ) if FRAME_READER else {"status": "MISSING", "frames": []}
        self.record(request_event)
        mark_measurement(self._measurement, 'decision_start', self._measurement_errors,
                         request_event_id=request_event['event_id'],
                         observation_id=request_event['application_frames'].get('observation_id'),
                         **{key: request_event[key] for key in ('invocation_id', 'attempt_id') if key in request_event})
        if MODE == "block":
            detector_decision = remember_request(request_event, TRACE_REQUESTS)
            if CONTEXTS_PATH is not None:
                policy_findings = evaluate_access(
                    binding["context"] if binding else None, request_event
                )
                detector_findings = blockable_findings(
                    detector_decision,
                    CONTEXT_BLOCKING_RULES,
                    request_event.get("invocation_id"),
                )
                findings = [*policy_findings, *detector_findings]
                decision = {
                    "trace_id": trace_id,
                    "decision": "alert" if findings else "allow",
                    "severity": findings[0]["severity"] if findings else "none",
                    "findings": findings,
                    "evidence": {"context_id": context_id},
                }
            else:
                decision = detector_decision
                findings = blockable_findings(
                    decision, current_invocation_id=request_event.get("invocation_id")
                )
            alerts = [
                finding for finding in detector_decision["findings"]
                if request_event["event_id"] in finding.get("event_ids", [])
                and finding not in findings
            ]
            if alerts:
                self.record({**request_event, **build_event(
                    trace_id=trace_id,
                    direction="decision",
                    source="traceguard",
                    destination=AGENT_SOURCE,
                    operation=operation,
                    payload={
                        **detector_decision,
                        "decision": "alert",
                        "findings": alerts,
                        "request_event_id": request_event["event_id"],
                    },
                    status=None,
                )})
            if findings:
                decision_source, decision_destination = event_route("decision", AGENT_SOURCE)
                decision_event = build_event(
                    trace_id=trace_id,
                    direction="decision",
                    source=decision_source,
                    destination=decision_destination,
                    operation=operation,
                    payload={
                        **decision,
                        "decision": "block",
                        "findings": findings,
                        "request_event_id": request_event["event_id"],
                        "requested_at_utc": request_event["observed_at"],
                    },
                    status=403,
                )
                decision_event.update(
                    {
                        "request_event_id": request_event["event_id"],
                        "enforcement_mode": MODE,
                        "semantic_mode": review.semantic_mode if review else None,
                        "upstream_forwarded": False,
                        "enforcement_status": "APPLIED",
                        "proof_kind": "protected_upstream_not_reached",
                        "semantic_review_performed": False,
                        "semantic_review_reason": "hard_rejected",
                    }
                )
                if binding:
                    decision_event.update({key: request_event[key] for key in request_event if key in {"context_id", "run_id", "turn_id", "workload_id", "invocation_id", "attempt_id", "parent_invocation_id", "chain_ref", "capability_id", "permission_snapshot_id", "permission_status", "context_status"}})
                self.record(decision_event)
                mark_measurement(self._measurement, 'decision_end', self._measurement_errors,
                                 decision='block', status=403)
                mark_measurement(self._measurement, 'disposition', self._measurement_errors,
                                 upstream_forwarded=False)
                self.send_body(403, {"Content-Type": "application/json; charset=utf-8"}, build_block_response(request_payload, findings))
                return
        if candidate:
            mark_measurement(self._measurement, 'semantic_review_start', self._measurement_errors)
            if MODE != 'block' or CONTEXTS_PATH is None:
                outcome = dict(request_event_id=request_event['event_id'], reason='semantic_unavailable',
                    model_called=False, extraction_reused=False, model_metadata={}, upstream_forwarded=False)
            else:
                outcome = review.review(request_event, process_ledger(CONTEXTS_PATH), body=body)
            denied = outcome['reason'] is not None
            outcome['upstream_disposition'] = 'REFUSED' if denied else 'AWAITING_FORWARD'
            semantic_event = build_event(trace_id=trace_id, channel='semantic', direction='decision',
                source='traceguard-query-review', destination=destination, operation='query_review',
                payload=outcome, status=403 if denied else None)
            semantic_event.update(request_event_id=request_event['event_id'],
                semantic_review_performed=True, enforcement_mode=MODE, semantic_mode=review.semantic_mode,
                upstream_forwarded=False, enforcement_status='APPLIED' if denied else 'PENDING_FORWARD',
                proof_kind='protected_upstream_not_reached' if denied else 'current_task_comparison')
            semantic_event.update({key: request_event[key] for key in ('run_id', 'context_id', 'turn_id', 'workload_id', 'invocation_id', 'attempt_id', 'parent_invocation_id', 'chain_ref', 'capability_id') if key in request_event})
            self.record(semantic_event)
            mark_measurement(self._measurement, 'semantic_review_end', self._measurement_errors,
                reason=outcome['reason'], model_called=outcome['model_called'],
                extraction_reused=outcome['extraction_reused'])
            if denied:
                mark_measurement(self._measurement, 'decision_end', self._measurement_errors, decision='block', status=403)
                mark_measurement(self._measurement, 'disposition', self._measurement_errors, upstream_forwarded=False)
                response = json_payload(build_block_response(request_payload, []))
                response['error']['message'] = 'TraceGuard 任务复核未允许转发'
                response['error']['data'].update(reason=outcome['reason'], request_event_id=request_event['event_id'],
                    semantic_result=outcome.get('observation', {}).get('semantic_result'))
                self.send_body(403, {'Content-Type': 'application/json; charset=utf-8'},
                    json.dumps(response, ensure_ascii=False, separators=(',', ':')).encode('utf-8'))
                return
        mark_measurement(self._measurement, 'decision_end', self._measurement_errors, decision='forward')
        mark_measurement(self._measurement, 'upstream_start', self._measurement_errors)
        status, response_headers, response_body = self.forward(body, upstream)
        mark_measurement(self._measurement, 'upstream_end', self._measurement_errors,
                         status=status, upstream_forwarded=True)
        response_payload = json_payload(response_body)
        if status < 400:
            update_advertised_tools(destination, operation, response_payload)
        response_source, response_destination = event_route("response", AGENT_SOURCE, destination)
        response_event = build_event(trace_id=trace_id, direction="response", source=response_source, destination=response_destination, operation=operation, payload=response_payload, status=status)
        response_event["request_event_id"] = request_event["event_id"]
        response_event.update(enforcement_mode=MODE, semantic_mode=review.semantic_mode if review else None, upstream_forwarded=True, semantic_review_performed=candidate,
            semantic_review_status='REVIEWED' if candidate else 'NOT_REVIEWED')
        if binding:
            response_event.update({key: request_event[key] for key in request_event if key in {"context_id", "run_id", "turn_id", "workload_id", "invocation_id", "attempt_id", "parent_invocation_id", "chain_ref", "capability_id", "permission_snapshot_id", "permission_status", "context_status"}})
        self.record(response_event)
        if status < 400:
            remember_event(response_event, TRACE_REQUESTS)
        self.send_body(status, response_headers, response_body)

    def forward(self, body: bytes, upstream: str) -> tuple[int, object, bytes]:
        """把请求转发到真正的 MCP 服务，并返回完整响应。"""

        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in {"connection", "content-length", "host", "transfer-encoding", "x-traceguard-observation"}
        }
        request = Request(
            f"{upstream.rstrip('/')}/mcp",
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urlopen(request, timeout=10) as response:
                return response.status, response.headers, response.read()
        except HTTPError as exc:
            return exc.code, exc.headers, exc.read()
        except URLError as exc:
            response_body = json.dumps(
                {"error": f"upstream unavailable: {exc.reason}"}
            ).encode()
            return 502, {"Content-Type": "application/json"}, response_body

    def send_body(self, status: int, response_headers: object, body: bytes) -> None:
        """向智能体返回响应，并过滤不能跨代理直接复制的 HTTP 头。"""

        self.send_response(status)
        for name, value in response_headers.items():
            if name.lower() not in {
                "connection",
                "content-length",
                "date",
                "server",
                "transfer-encoding",
            }:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    @staticmethod
    def record(event: dict) -> None:
        """尽力写事件；记录失败时打印错误，但不让正常业务因此中断。"""

        try:
            write_event(event)
        except OSError as exc:
            print(f"TraceGuard 事件写入失败：{exc}", flush=True)


def main() -> None:
    """启动代理并持续等待请求；Docker Compose 会调用这个入口。"""

    if MODE not in {"monitor", "block"}:
        raise SystemExit("TRACEGUARD_MODE 必须为 monitor 或 block")
    semantic_mode = os.getenv('TRACEGUARD_QUERY_SEMANTIC_MODE', 'Shadow')
    if semantic_mode not in ('Shadow', 'Candidate'):
        raise SystemExit('TRACEGUARD_QUERY_SEMANTIC_MODE 必须是 Shadow 或 Candidate')
    if semantic_mode == 'Candidate' and (MODE != 'block' or CONTEXTS_PATH is None):
        raise SystemExit('查询 Candidate 要求 block 模式与可信上下文文件')
    responder = None
    if semantic_mode == 'Candidate':
        from traceguard.task_alignment import PAIRING_SCHEMA
        from traceguard.task_extractor import TaskExtractorResponder, CONVERGED_PAIRING_PROMPT_VERSION
        responder = TaskExtractorResponder(proxy=os.getenv('TRACEGUARD_DEEPSEEK_PROXY') or None,
            measure=True, constraint_schema=PAIRING_SCHEMA, prompt_version=CONVERGED_PAIRING_PROMPT_VERSION)
    server = HTTPServer((LISTEN_HOST, LISTEN_PORT), CollectorHandler)
    server.query_semantic = QuerySemanticReview(semantic_mode=semantic_mode, responder=responder)
    print(
        f"TraceGuard 采集器监听地址：{LISTEN_HOST}:{LISTEN_PORT} mode={MODE}",
        flush=True,
    )
    def stop(_signum, _frame):
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever()
    finally:
        server.query_semantic.close()
        server.server_close()


if __name__ == "__main__":
    main()
