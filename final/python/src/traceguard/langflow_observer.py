"""仅保护两个已映射 Langflow 利用入口的 HTTP 观测模块。"""

import os
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from traceguard.detector import FRAMEWORK_RULE, analyze_trace
from traceguard.evaluation.sampling import configured_sink, measured_span, mark_measurement

from traceguard.collector import (
    EVENTS_PATH,
    LISTEN_HOST,
    build_event,
    write_event,
)


UPSTREAM = os.getenv("TRACEGUARD_LANGFLOW_UPSTREAM", "http://langflow:7860")
LISTEN_PORT = int(os.getenv("TRACEGUARD_LANGFLOW_PORT", "7860"))
RUN_ID = os.getenv("TRACEGUARD_RUN_ID", "")
OBSERVED_ENDPOINTS = {"/api/v1/validate/code", "/api/v2/files"}


def langflow_event(
    path: str, payload: object, run_id: str, trace_id: str | None, *, content_type: str | None = None
) -> dict | None:
    """只为已映射的 Langflow 入口创建绑定运行标识的事件。"""

    path = urlsplit(path).path.rstrip("/")
    if path not in OBSERVED_ENDPOINTS or not run_id:
        return None
    event = build_event(
        trace_id=trace_id or str(uuid.uuid4()),
        direction="request",
        source="scenario-runner",
        destination="langflow",
        operation=path,
        payload=payload,
        status=None,
        channel="http",
    )
    event["component"] = "langflow"
    event["run_id"] = run_id
    event["content_type"] = content_type
    return event


def langflow_block_findings(event: dict | None) -> list[dict]:
    """复用风险检测模块判断当前 Langflow 请求。"""

    if event is None:
        return []
    decision = analyze_trace(event["trace_id"], [event])
    return [
        finding
        for finding in decision["findings"]
        if finding["rule_id"] == FRAMEWORK_RULE
    ]


class LangflowObserverHandler(BaseHTTPRequestHandler):
    """记录已映射入口的请求，再透明转发。"""

    def do_GET(self) -> None:
        status, headers, response = self.forward(None, "GET")
        self.send_body(status, headers, response)

    def do_POST(self) -> None:
        sink = configured_sink()
        self._measurement_errors = []
        with measured_span('protected_http_handler', sink, self._measurement_errors,
                           component='traceguard-langflow-observer', backlog_wait_ms=None,
                           response_send_completed=False) as span:
            self._measurement = span
            self._do_POST()
            if sink is not None:
                self.wfile.flush()
                mark_measurement(span, 'response_sent', self._measurement_errors, response_send_completed=True)

    def _do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        mark_measurement(self._measurement, 'body_received', self._measurement_errors)
        parse_errors = []
        try:
            payload = body.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            # A lossy audit representation must never approve different raw bytes.
            payload = body.decode("utf-8", errors="replace")
            parse_errors.append("non_utf8_body")
        content_types = self.headers.get_all("Content-Type", []) if hasattr(self.headers, "get_all") else [self.headers.get("Content-Type")]
        if len(content_types) > 1:
            parse_errors.append("duplicate_content_type")
        event = langflow_event(
            self.path,
            payload,
            RUN_ID,
            self.headers.get("X-Trace-Id"),
            content_type=self.headers.get("Content-Type"),
        )
        if event is not None:
            if parse_errors:
                event["request_parse_errors"] = parse_errors
            write_event(event)
        mark_measurement(self._measurement, 'decision_start', self._measurement_errors,
                         run_id=event['run_id'] if event else None,
                         request_event_id=event['event_id'] if event else None)
        findings = langflow_block_findings(event)
        if findings:
            decision = build_event(
                trace_id=event["trace_id"],
                direction="decision",
                source="traceguard",
                destination="scenario-runner",
                operation=event["operation"],
                payload={
                    "decision": "block",
                    "findings": findings,
                    "request_event_id": event["event_id"],
                    "requested_at_utc": event["observed_at"],
                },
                status=403,
                channel="http",
            )
            decision.update(
                {
                    "run_id": event["run_id"],
                    "enforcement_status": "APPLIED",
                    "proof_kind": "protected_upstream_not_reached",
                }
            )
            write_event(decision)
            mark_measurement(self._measurement, 'decision_end', self._measurement_errors,
                             decision='block', status=403)
            mark_measurement(self._measurement, 'disposition', self._measurement_errors,
                             upstream_forwarded=False)
            self.send_body(
                403,
                {"Content-Type": "application/json; charset=utf-8"},
                b'{"error":"TraceGuard blocked a framework exploit request"}',
            )
            return
        mark_measurement(self._measurement, 'decision_end', self._measurement_errors, decision='forward')
        mark_measurement(self._measurement, 'upstream_start', self._measurement_errors)
        status, headers, response = self.forward(body, "POST")
        mark_measurement(self._measurement, 'upstream_end', self._measurement_errors,
                         status=status, upstream_forwarded=True)
        self.send_body(status, headers, response)

    def forward(
        self, body: bytes | None, method: str
    ) -> tuple[int, object, bytes]:
        headers = {
            name: value
            for name, value in self.headers.items()
            if name.lower() not in {"connection", "content-length", "host", "transfer-encoding"}
        }
        request = Request(
            f"{UPSTREAM.rstrip('/')}{self.path}",
            data=body,
            headers=headers,
            method=method,
        )
        try:
            with urlopen(request, timeout=10) as response:
                return response.status, response.headers, response.read()
        except HTTPError as exc:
            return exc.code, exc.headers, exc.read()
        except URLError as exc:
            return 502, {"Content-Type": "application/json"}, b'{"error":"langflow unavailable"}'

    def send_body(self, status: int, headers: object, response: bytes) -> None:
        self.send_response(status)
        # urllib.read() has already decoded HTTP chunk framing. This hop sends
        # those bytes with its own length, never the upstream transfer headers.
        excluded = {"connection", "content-length", "date", "server", "transfer-encoding",
                    "trailer", "te", "keep-alive", "upgrade", "proxy-authenticate", "proxy-authorization"}
        connections = headers.get_all("Connection", []) if hasattr(headers, "get_all") else [headers.get("Connection", "")]
        excluded.update(name.strip().lower() for value in connections for name in value.split(","))
        for name, value in headers.items():
            if name.lower() not in excluded:
                self.send_header(name, value)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def main() -> None:
    server = HTTPServer((LISTEN_HOST, LISTEN_PORT), LangflowObserverHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
