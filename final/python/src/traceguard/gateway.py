"""智能体入口网关：记录已验证身份和原始用户意图后透明转发。"""

import json
import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from traceguard.agent_context import (
    build_agent_context_event,
    normalize_intent,
)
from traceguard.collector import json_payload
from traceguard.trusted_context import TrustedContextLedger, process_ledger
from traceguard.evaluation.sampling import configured_sink, measured_span, mark_measurement


UPSTREAM = os.getenv("TRACEGUARD_AGENT_UPSTREAM", "http://opspilot-app:8000")
CONTEXTS_PATH = Path(
    os.getenv("TRACEGUARD_CONTEXTS", "/artifacts/trusted-runtime/contexts.jsonl")
)
LISTEN_HOST = os.getenv("TRACEGUARD_GATEWAY_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("TRACEGUARD_GATEWAY_PORT", "8000"))
WORKLOAD_ID = os.getenv("TRACEGUARD_WORKLOAD_ID", "opspilot-app")
SKIPPED_REQUEST_HEADERS = {
    "connection",
    "content-length",
    "host",
    "transfer-encoding",
    "x-trace-id",
}


def prepare_forward_headers(
    headers, *, require_trace_id: bool = False
) -> tuple[str | None, dict[str, str]]:
    """过滤代理专用头，并为 `/run` 生成或保留同一个 trace_id。"""

    forwarded = {
        name: value
        for name, value in headers.items()
        if name.lower() not in SKIPPED_REQUEST_HEADERS
    }
    trace_id = str(uuid.uuid4()) if require_trace_id else None
    if trace_id:
        forwarded["X-Trace-Id"] = trace_id
    return trace_id, forwarded


def build_context_event(context: dict, identity: dict, body: object) -> dict:
    """用调用前已建立的可信上下文构建智能体事件。"""

    return build_agent_context_event(
        context["ref"]["trace_id"],
        identity,
        normalize_intent(body),
        agent_id="opspilot-app",
        trusted_context=context,
    )


def write_context(event: dict) -> None:
    """把上下文追加到共享 JSONL，供 MCP 采集器按 trace_id 读取。"""

    CONTEXTS_PATH.parent.mkdir(parents=True, exist_ok=True)
    with CONTEXTS_PATH.open("a", encoding="utf-8") as output:
        output.write(json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n")


def verified_identity(authorization: str) -> dict:
    """让官方 OpsPilot `/me` 验证 Token，并返回可信身份视图。"""

    request = Request(
        f"{UPSTREAM.rstrip('/')}/me",
        headers={"Authorization": authorization},
        method="GET",
    )
    with urlopen(request, timeout=10) as response:
        identity = json.loads(response.read())
    return identity if isinstance(identity, dict) else {}


class GatewayHandler(BaseHTTPRequestHandler):
    """记录 `/run` 上下文，并把其他请求透明转发给 OpsPilot。"""

    def do_GET(self) -> None:
        """透明转发 GET。"""

        _, request_headers = prepare_forward_headers(self.headers)
        status, headers, body = self.forward(None, "GET", request_headers)
        self.send_body(status, headers, body)

    def do_POST(self) -> None:
        """记录 `/run` 身份和意图，然后透明转发 POST。"""

        sink = configured_sink()
        self._measurement_errors = []
        with measured_span('gateway_task_handler', sink, self._measurement_errors,
                           component='traceguard-gateway', backlog_wait_ms=None,
                           response_send_completed=False, task_request=self.path.rstrip('/') == '/run') as span:
            self._measurement = span
            self._do_POST()
            if sink is not None:
                self.wfile.flush()
                mark_measurement(span, 'response_sent', self._measurement_errors, response_send_completed=True)

    def _do_POST(self) -> None:

        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        mark_measurement(self._measurement, 'body_received', self._measurement_errors)
        is_run = self.path.rstrip("/") == "/run"
        trace_id, request_headers = prepare_forward_headers(
            self.headers,
            require_trace_id=is_run,
        )
        if is_run:
            authorization = self.headers.get("Authorization")
            if authorization:
                try:
                    mark_measurement(self._measurement, 'binding_start', self._measurement_errors)
                    identity = verified_identity(authorization)
                    ledger = process_ledger(CONTEXTS_PATH)
                    context = ledger.create_context(
                        run_id=os.getenv("TRACEGUARD_RUN_ID", f"run-{uuid.uuid4().hex}"),
                        workload_id=WORKLOAD_ID,
                        principal=identity,
                    )
                    ledger.create_invocation(context["ref"]["context_id"], WORKLOAD_ID, "agent.run")
                    trace_id = context["ref"]["context_id"]
                    request_headers["X-Trace-Id"] = trace_id
                    write_context(build_context_event(context, identity, json_payload(body)))
                    mark_measurement(self._measurement, 'binding_end', self._measurement_errors,
                                     **context['ref'])
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    mark_measurement(self._measurement, 'binding_end', self._measurement_errors,
                                     binding_error=type(exc).__name__)
                    print(f"TraceGuard 上下文采集失败：{exc}", flush=True)

        mark_measurement(self._measurement, 'upstream_start', self._measurement_errors)
        status, headers, response_body = self.forward(body, "POST", request_headers)
        mark_measurement(self._measurement, 'upstream_end', self._measurement_errors, status=status)
        self.send_body(status, headers, response_body)

    def forward(
        self,
        body: bytes | None,
        method: str,
        request_headers: dict[str, str],
    ) -> tuple[int, object, bytes]:
        """把当前请求转发到官方 OpsPilot。"""

        request = Request(
            f"{UPSTREAM.rstrip('/')}{self.path}",
            data=body,
            headers=request_headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=60) as response:
                return response.status, response.headers, response.read()
        except HTTPError as exc:
            return exc.code, exc.headers, exc.read()
        except URLError as exc:
            response_body = json.dumps(
                {"error": f"upstream unavailable: {exc.reason}"}
            ).encode()
            return 502, {"Content-Type": "application/json"}, response_body

    def send_body(self, status: int, response_headers: object, body: bytes) -> None:
        """返回上游响应并修正代理相关 HTTP 头。"""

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


def main() -> None:
    """启动智能体入口网关。"""

    server = HTTPServer((LISTEN_HOST, LISTEN_PORT), GatewayHandler)
    print(
        f"TraceGuard 网关监听地址：{LISTEN_HOST}:{LISTEN_PORT}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
