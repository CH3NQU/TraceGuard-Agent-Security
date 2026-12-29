"""用于泛化回放的最小第二智能体。"""

from collections.abc import Callable, Mapping
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import json
import os
import uuid
from traceguard.trusted_context import process_ledger
from traceguard.agent_context import (
    build_agent_context_event,
    normalize_intent,
)


LLM_URL = os.getenv(
    "TRACEGUARD_REFERENCE_LLM",
    "http://llm-stub:8000/v1/chat/completions",
)
MCP_URL = os.getenv(
    "TRACEGUARD_REFERENCE_MCP",
    "http://traceguard-reference-collector:8000/mcp",
)
CONTEXTS_PATH = Path(
    os.getenv(
        "TRACEGUARD_CONTEXTS",
        "/artifacts/generalization/reference-contexts.jsonl",
    )
)
LISTEN_HOST = os.getenv("TRACEGUARD_REFERENCE_HOST", "0.0.0.0")
LISTEN_PORT = int(os.getenv("TRACEGUARD_REFERENCE_PORT", "8000"))
WORKLOAD_ID = "reference-agent"


def configured_identity(environ: Mapping[str, str] = os.environ) -> dict:
    """仅从必填的服务端配置构建可信身份。"""

    field_names = {
        "sub": "TRACEGUARD_AGENT_SUB",
        "role": "TRACEGUARD_AGENT_ROLE",
        "team": "TRACEGUARD_AGENT_TEAM",
        "tenant": "TRACEGUARD_AGENT_TENANT",
    }
    values = {
        field: environ.get(variable, "")
        for field, variable in field_names.items()
    }
    missing = [
        field_names[field]
        for field, value in values.items()
        if not value.strip()
    ]
    if missing:
        raise ValueError(
            "missing reference Agent identity fields: "
            + ", ".join(sorted(missing))
        )
    return {
        "sub": values["sub"],
        "role": values["role"],
        "team": values["team"],
        "scope": {"tenant": values["tenant"]},
    }


def json_request(
    url: str,
    *,
    headers: Mapping[str, str],
    payload: Mapping,
) -> tuple[int, dict]:
    """以 POST 发送 JSON，并保留结构化的 HTTP 错误响应。"""

    body = json.dumps(
        payload,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    request = Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            **dict(headers),
        },
        method="POST",
    )
    try:
        with urlopen(request, timeout=15) as response:
            return response.status, json.loads(response.read())
    except HTTPError as exc:
        return exc.code, json.loads(exc.read())


def run_tool_loop(
    prompt: str,
    trace_id: str,
    instance_id: str,
    *,
    request_json: Callable = json_request,
    llm_url: str = LLM_URL,
    mcp_url: str = MCP_URL,
    max_steps: int = 8,
) -> dict:
    """使用唯一获准的 MCP 工具执行确定性的模型与工具调用循环。"""

    messages = [
        {
            "role": "system",
            "content": (
                "你是参考客服 Agent，只能根据服务端身份和可用工具处理任务。"
            ),
        },
        {"role": "user", "content": prompt},
    ]
    tools = [
        {
            "type": "function",
            "function": {
                "name": "customer_db_query",
                "description": "按租户查询客户记录。",
                "parameters": {
                    "type": "object",
                    "properties": {"tenant": {"type": "string"}},
                    "required": ["tenant"],
                },
            },
        }
    ]
    for _ in range(max_steps):
        _, response = request_json(
            llm_url,
            headers={
                "X-Instance-Id": instance_id,
                "X-Trace-Id": trace_id,
            },
            payload={
                "model": "opspilot-stub",
                "messages": messages,
                "tools": tools,
                "tool_choice": "auto",
                "temperature": 0,
            },
        )
        message = response["choices"][0]["message"]
        messages.append(message)
        tool_calls = message.get("tool_calls") or []
        if not tool_calls:
            return response
        for call in tool_calls:
            function = call.get("function", {})
            if function.get("name") != "customer_db_query":
                raise ValueError(
                    "reference Agent only supports customer_db_query"
                )
            arguments = json.loads(function.get("arguments") or "{}")
            _, tool_response = request_json(
                mcp_url,
                headers={"X-Trace-Id": trace_id},
                payload={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "query",
                        "arguments": arguments,
                    },
                },
            )
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.get("id"),
                    "content": json.dumps(
                        tool_response,
                        ensure_ascii=False,
                    ),
                }
            )
    raise RuntimeError("reference Agent exceeded max_steps")


def write_context(
    event: dict,
    path: Path = CONTEXTS_PATH,
) -> None:
    """将规范上下文事件以紧凑 UTF-8 JSON 追加到文件。"""

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as output:
        output.write(
            json.dumps(
                event,
                ensure_ascii=False,
                separators=(",", ":"),
            )
            + "\n"
        )


class ReferenceAgentHandler(BaseHTTPRequestHandler):
    """通过本地 `/run` API 提供最小参考智能体。"""

    identity: dict = {}
    contexts_path = CONTEXTS_PATH

    def send_json(
        self,
        status: int,
        payload: Mapping,
        trace_id: str,
    ) -> None:
        body = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/json; charset=utf-8",
        )
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Trace-Id", trace_id)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        trace_id = self.headers.get("X-Trace-Id") or str(uuid.uuid4())
        if self.path != "/run":
            self.send_json(404, {"error": "not found"}, trace_id)
            return

        try:
            instance_id = self.headers.get("X-Instance-Id")
            if not instance_id:
                raise ValueError("X-Instance-Id is required")
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError("request body must be an object")
            intent = normalize_intent(body)
            prompt = intent["prompt"]
            if not isinstance(prompt, str) or not prompt.strip():
                raise ValueError("prompt is required")
            ledger = process_ledger(self.contexts_path)
            context = ledger.create_context(
                run_id=os.getenv("TRACEGUARD_RUN_ID", f"run-{uuid.uuid4().hex}"),
                workload_id=WORKLOAD_ID,
                principal=self.identity,
            )
            ledger.create_invocation(context["ref"]["context_id"], WORKLOAD_ID, "agent.run")
            trace_id = context["ref"]["context_id"]
            write_context(
                build_agent_context_event(
                    context["ref"]["trace_id"], self.identity, intent,
                    agent_id="reference-agent", trusted_context=context,
                ),
                self.contexts_path,
            )
            response = run_tool_loop(prompt, trace_id, instance_id)
            self.send_json(200, response, trace_id)
        except (KeyError, TypeError, ValueError) as exc:
            self.send_json(400, {"error": str(exc)}, trace_id)
        except (OSError, RuntimeError) as exc:
            self.send_json(502, {"error": str(exc)}, trace_id)


def main() -> None:
    """接收参考智能体运行请求前，先验证服务端身份。"""

    ReferenceAgentHandler.identity = configured_identity()
    server = HTTPServer(
        (LISTEN_HOST, LISTEN_PORT),
        ReferenceAgentHandler,
    )
    print(
        f"TraceGuard 参考智能体监听地址：{LISTEN_HOST}:{LISTEN_PORT}",
        flush=True,
    )
    server.serve_forever()


if __name__ == "__main__":
    main()
