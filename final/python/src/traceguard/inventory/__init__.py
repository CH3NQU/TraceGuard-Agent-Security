"""TraceGuard 资产发现和静态风险检查。

只读取 Docker Compose JSON、Skill 文档及 Python 脚本和智能体 Python 配置，不导入或执行
官方 AgentRange 代码。
"""

import ast
import copy
import json
from pathlib import Path
import shlex
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from .static_text import analyze_skill_text, analyze_tool
from .python_analysis import analyze_scripts, read_source


SECRET_KEY_MARKERS = ("SECRET", "TOKEN", "PASSWORD", "API_KEY")
WEAK_VALUE_MARKERS = ("change-me", "not-secret", "password", "example")


def _post_json(
    url: str, payload: dict, headers: dict[str, str] | None = None
) -> tuple[object, dict]:
    request = Request(
        url,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    with urlopen(request, timeout=10) as response:
        result = json.loads(response.read())
        if not isinstance(result, dict):
            raise ValueError(f"MCP response is not an object: {url}")
        return response.headers, result


def enumerate_mcp_tools(
    gateway: str = "http://traceguard-gateway:8000",
    collector: str = "http://127.0.0.1:8000",
) -> None:
    """逐一请求受保护 MCP 路由的原生工具元数据。"""

    from traceguard.collector import MCP_ROUTES

    _, login = _post_json(f"{gateway}/login", {"username": "lwang"})
    token = login.get("access_token")
    if not isinstance(token, str):
        raise ValueError("MCP enumeration login did not return an access token")
    headers, _ = _post_json(
        f"{gateway}/run",
        {"model": "opspilot-stub", "prompt": "enumerate MCP tool metadata"},
        {"Authorization": f"Bearer {token}"},
    )
    context_id = headers.get("X-Trace-Id")
    if not isinstance(context_id, str):
        raise ValueError("MCP enumeration run did not return a trusted context")

    for request_id, path in enumerate(sorted(MCP_ROUTES), start=1):
        _, initialized = _post_json(
            f"{collector}{path}",
            {"jsonrpc": "2.0", "id": request_id, "method": "initialize", "params": {}},
            {"X-Trace-Id": context_id},
        )
        if not isinstance(initialized.get("result"), dict):
            raise ValueError(f"MCP initialize failed: {path}")
        _, listed = _post_json(
            f"{collector}{path}",
            {"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": {}},
            {"X-Trace-Id": context_id},
        )
        result = listed.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise ValueError(f"MCP tools/list failed: {path}")


def _networks(service: dict) -> list[str]:
    """兼容 Compose JSON 中 ``networks`` 的字典或列表形式。"""

    networks = service.get("networks", {})
    if isinstance(networks, dict):
        return sorted(networks)
    if isinstance(networks, list):
        return sorted(str(item) for item in networks)
    return []


def _environment(service: dict) -> dict[str, str]:
    """把 Compose ``environment`` 统一成字典，不返回无法识别的格式。"""

    environment = service.get("environment", {})
    if isinstance(environment, dict):
        return {str(key): str(value) for key, value in environment.items()}
    if isinstance(environment, list):
        result = {}
        for item in environment:
            key, _, value = str(item).partition("=")
            result[key] = value
        return result
    return {}


def _service_type(name: str) -> str:
    """按可观察的服务命名约定给资产分类。"""

    if name == "langflow":
        return "framework"
    if name == "opspilot-app" or name.endswith("-agent"):
        return "agent"
    if name.startswith("mcp-"):
        return "mcp_server"
    if "llm" in name:
        return "model_service"
    return "service"


def _langflow_consumer(service: dict) -> dict | None:
    """由镜像来源确认 Langflow 开关的消费者，服务名称不构成证据。"""
    image = service.get("image", "")
    repository = str(image).split("@", 1)[0].split(":", 1)[0]
    if repository in {"langflowai/langflow", "docker.io/langflowai/langflow"}:
        return {"image_repository": "langflowai/langflow", "path": "docker-compose:resolved",
                "field": "image", "level": "COMPOSE_DECLARATION"}
    return service.get("langflow_image_source")


def _placeholder_credentials(compose: dict, service: dict) -> list[dict]:
    """只有 API 基址解析到已声明的本地回放服务，已知模拟 key 才是占位证据。"""
    environment = _environment(service)
    if environment.get("OPENAI_API_KEY") != "sk-stub-not-secret":
        return []
    try:
        endpoint = urlsplit(environment.get("OPENAI_API_BASE", ""))
    except ValueError:
        return []
    if endpoint.scheme not in {"http", "https"}:
        return []
    target = compose.get("services", {}).get(endpoint.hostname, {})
    source = target.get("model_stub_source") if isinstance(target, dict) else None
    if not source:
        return []
    return [{"environment_key": "OPENAI_API_KEY", "status": "SIMULATION_PLACEHOLDER",
             "target_service": endpoint.hostname, "backend_source": source,
             "endpoint_source": service.get("configuration_sources", {}).get(
                 "OPENAI_API_BASE", {"path": "docker-compose:resolved"})}]


def read_deployment_configuration(compose: dict, root: Path) -> dict:
    """合并本地 Dockerfile 的 ENV 默认值与 Compose 显式配置，不声称容器已运行。"""
    result = copy.deepcopy(compose)
    root = root.resolve()
    for service in result.get("services", {}).values():
        if not isinstance(service, dict):
            continue
        build = service.get("build")
        if isinstance(build, str):
            context, dockerfile = build, "Dockerfile"
        elif isinstance(build, dict):
            context, dockerfile = build.get("context", "."), build.get("dockerfile", "Dockerfile")
        else:
            continue
        path = (root / context / dockerfile).resolve()
        if not path.is_relative_to(root):
            raise ValueError("Dockerfile source escapes AgentRange root")
        if not path.is_file():
            continue
        defaults, sources = {}, {}
        logical, start = "", 0
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not logical:
                start = number
            logical += line.rstrip().removesuffix("\\") + " "
            if line.rstrip().endswith("\\"):
                continue
            instruction = logical.strip()
            parts = shlex.split(logical, comments=True)
            logical = ""
            if parts and parts[0].upper() == "FROM":
                # 当前本地镜像直接继承官方框架；不推断任意多阶段镜像依赖。
                service.pop("langflow_image_source", None)
                service.pop("model_stub_source", None)
                base = next((part for part in parts[1:] if not part.startswith("--")), "")
                repository = base.split("@", 1)[0].split(":", 1)[0]
                if repository in {"langflowai/langflow", "docker.io/langflowai/langflow"}:
                    service["langflow_image_source"] = {
                        "image_repository": "langflowai/langflow", "path": str(path.relative_to(root)),
                        "line": start, "level": "IMAGE_SOURCE_DECLARATION"}
            if parts and parts[0].upper() == "CMD":
                try:
                    command = json.loads(instruction[3:].strip())
                except ValueError:
                    command = None
                if isinstance(command, list) and command[:2] == ["uvicorn", "llm_stub.app:app"]:
                    # 明确的回放入口；不依据服务名或仅出现该字符串的普通命令猜测。
                    service["model_stub_source"] = {"entrypoint": "llm_stub.app:app",
                        "path": str(path.relative_to(root)), "line": start, "level": "IMAGE_SOURCE_DECLARATION"}
            if not parts or parts[0].upper() != "ENV":
                continue
            # 本地镜像使用 ENV key=value；不猜测 shell 展开或继承镜像环境。
            for item in parts[1:]:
                key, separator, value = item.partition("=")
                if separator and "$" not in value:
                    defaults[key] = value
                    sources[key] = {"path": str(path.relative_to(root)), "line": start,
                                    "level": "IMAGE_SOURCE_DEFAULT"}
        explicit = _environment(service)
        sources.update({key: {"path": "docker-compose:resolved", "level": "COMPOSE_DECLARATION"}
                        for key in explicit})
        service["environment"] = {**defaults, **explicit}
        service["configuration_sources"] = sources
    return result


def discover_service_assets(compose: dict) -> list[dict]:
    """从 Docker Compose JSON 发现智能体、MCP 和其他服务资产。"""

    services = compose.get("services")
    if not isinstance(services, dict):
        raise ValueError("Compose JSON 缺少 services 对象")

    assets = []
    for name, service in sorted(services.items()):
        if not isinstance(service, dict):
            continue
        environment = _environment(service)
        assets.append(
            {
                "asset_id": f"service:{name}",
                "asset_type": "framework" if _langflow_consumer(service) else _service_type(name),
                "name": name,
                "source": "docker-compose",
                "attributes": {
                    "networks": _networks(service),
                    "environment_keys": sorted(environment),
                    **({"configuration_consumer": _langflow_consumer(service)}
                       if _langflow_consumer(service) else {}),
                    **({"placeholder_credentials": _placeholder_credentials(compose, service)}
                       if _placeholder_credentials(compose, service) else {}),
                    **({"propagation_configuration": {
                        "mode": environment["OPSPILOT_PROPAGATION"],
                        "service_token_configured": bool(environment.get("OPSPILOT_SERVICE_TOKEN")),
                        "status": "DECLARATION_ONLY",
                    }} if "OPSPILOT_PROPAGATION" in environment else {}),
                    "endpoint": f"http://{name}:8000/mcp" if name.startswith("mcp-") else None,
                    "relations": [
                        {"target": f"service:{dependency}", "type": "depends_on",
                         "evidence": "depends_on"}
                        for dependency in sorted(service.get("depends_on", {}))
                    ],
                },
            }
        )
    return assets


def discover_mcp_tool_assets(events: list[dict]) -> list[dict]:
    """从成功的原生 ``tools/list`` 响应构建 MCP 工具资产。"""

    assets = {}
    for event in events:
        if (
            not isinstance(event, dict)
            or event.get("direction") != "response"
            or event.get("operation") != "tools/list"
            or not isinstance(event.get("status"), int)
            or event["status"] >= 400
        ):
            continue
        server = event.get("source")
        payload = event.get("payload")
        result = payload.get("result") if isinstance(payload, dict) else None
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(server, str) or not server.startswith("mcp-") or not isinstance(tools, list):
            continue
        for tool in tools:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            name = tool["name"]
            asset_id = f"tool:{server}:{name}"
            assets[asset_id] = {
                "asset_id": asset_id,
                "asset_type": "mcp_tool",
                "name": name,
                "source": "mcp:tools/list",
                "attributes": {
                    "server": server,
                    "description": str(tool.get("description") or ""),
                    "input_schema": tool.get("inputSchema") if isinstance(tool.get("inputSchema"), dict) else {},
                    "advertised": True,
                    "relations": [{"target": f"service:{server}", "type": "advertised_by",
                                   "evidence": "tools/list"}],
                },
            }
    return [assets[asset_id] for asset_id in sorted(assets)]


def discover_mcp_registered_tool_assets(compose: dict, root: Path) -> list[dict]:
    """只读解析当前 Python MCP 的 create_server/Tool 注册，不导入或调用 handler。"""
    root = root.resolve()
    assets = {}
    for server, service in sorted(compose.get("services", {}).items()):
        if not server.startswith("mcp-") or not isinstance(service, dict):
            continue
        module = _environment(service).get("SERVER")
        if not module:
            continue
        if not all(part.isidentifier() for part in module.split(".")):
            raise ValueError("MCP SERVER must be a dotted Python module")
        path = (root / "mcp" / Path(*module.split("."))).with_suffix(".py").resolve()
        if not path.is_relative_to(root / "mcp"):
            raise ValueError("MCP source escapes AgentRange root")
        if not path.is_file():
            raise ValueError(f"MCP registration source missing: {module}")
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        symbols, constants, handlers = {}, {}, {}
        for node in tree.body:
            if isinstance(node, ast.ImportFrom) and node.module == "mcp_base.mcp_http":
                symbols.update({alias.asname or alias.name: alias.name for alias in node.names})
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                handlers[node.name] = node
            if isinstance(node, ast.Assign):
                try:
                    value = ast.literal_eval(node.value)
                except (ValueError, TypeError, SyntaxError):
                    continue
                constants.update({target.id: value for target in node.targets if isinstance(target, ast.Name)})

        def literal(node, default=None):
            if isinstance(node, ast.Name):
                return constants.get(node.id, default)
            try:
                return ast.literal_eval(node)
            except (ValueError, TypeError, SyntaxError):
                return default

        for statement in tree.body:
            if not isinstance(statement, ast.Assign):
                continue
            call = statement.value
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                    and symbols.get(call.func.id) == "create_server"):
                continue
            tool_nodes = call.args[1] if len(call.args) > 1 else next(
                (item.value for item in call.keywords if item.arg == "tools"), None)
            if not isinstance(tool_nodes, (ast.List, ast.Tuple)):
                continue
            for tool in tool_nodes.elts:
                if not (isinstance(tool, ast.Call) and isinstance(tool.func, ast.Name)
                        and symbols.get(tool.func.id) == "Tool"):
                    continue
                arguments = {name: value for name, value in zip(
                    ("name", "description", "schema", "handler", "hidden"), tool.args)}
                arguments.update({item.arg: item.value for item in tool.keywords if item.arg})
                name = literal(arguments.get("name"))
                if not isinstance(name, str):
                    continue
                handler = handlers.get(getattr(arguments.get("handler"), "id", None))
                parameters = {item.arg for item in handler.args.args} if handler else set()
                dangerous = bool(handler and any(
                    isinstance(item, ast.Call) and isinstance(item.func, ast.Attribute)
                    and isinstance(item.func.value, ast.Name) and item.func.value.id == "subprocess"
                    and item.func.attr in {"run", "call", "Popen", "check_call", "check_output"}
                    and item.args and isinstance(item.args[0], ast.Name) and item.args[0].id in parameters
                    and any(key.arg == "shell" and literal(key.value) is True for key in item.keywords)
                    for item in ast.walk(handler)))
                location = {"path": str(path.relative_to(root)), "line": tool.lineno}
                asset_id = f"tool:{server}:{name}"
                assets[asset_id] = {
                    "asset_id": asset_id, "asset_type": "mcp_tool", "name": name,
                    "source": "mcp:source-registration",
                    "attributes": {
                        "server": server, "description": literal(arguments.get("description"), ""),
                        "input_schema": literal(arguments.get("schema"), {}),
                        "registration_evidence": "SOURCE_DECLARATION", "registered": None,
                        "declared_hidden": literal(arguments.get("hidden"), False) is True,
                        "advertised": None, "source_location": location,
                        "handler_location": {"path": str(path.relative_to(root)), "line": handler.lineno,
                                             "function": handler.name} if handler else None,
                        "unrestricted_shell": dangerous,
                        "relations": [{"target": f"service:{server}", "type": "registered_by",
                                       "evidence": f"{location['path']}:{location['line']}"}],
                    },
                }
    return [assets[key] for key in sorted(assets)]


def merge_mcp_tool_assets(registered: list[dict], observed: list[dict], observed_servers: set[str]) -> list[dict]:
    """公告元数据优先；只在本次成功 tools/list 后确认未公告，不把源码声明当运行事实。"""
    assets = {row["asset_id"]: copy.deepcopy(row) for row in registered}
    for row in assets.values():
        if row["attributes"]["server"] in observed_servers:
            row["attributes"]["advertised"] = False
    for row in observed:
        previous = assets.get(row["asset_id"])
        current = copy.deepcopy(row)
        if previous:
            current["attributes"] = {**previous["attributes"], **current["attributes"],
                                     "relations": previous["attributes"]["relations"] + current["attributes"]["relations"]}
        assets[row["asset_id"]] = current
    return [assets[key] for key in sorted(assets)]


def read_supply_chain_observations(root: Path, run_id: str, services) -> dict:
    """Read only the selected run's local observer files; retain missing/invalid evidence."""
    if not run_id:
        raise ValueError("TRACEGUARD_RUN_ID is required for supply-chain observations")
    directory = root.resolve() / "supply-chain"
    observations = {}
    for service in sorted(services):
        path = directory / f"{service}.jsonl"
        entry = {"status": "MISSING", "records": [], "issues": []}
        observations[service] = entry
        if not path.exists():
            continue
        if not path.resolve().is_relative_to(directory):
            raise ValueError("supply-chain observation path escapes the selected run")
        with path.open(encoding="utf-8") as stream:
            for number, line in enumerate(stream, 1):
                if not line.strip():
                    continue
                reference = {"path": str(path.relative_to(root.resolve())), "line": number}
                try:
                    record = json.loads(line)
                except json.JSONDecodeError:
                    entry["issues"].append({"reason": "INVALID_JSON", "evidence_ref": reference})
                    continue
                reason = None
                if not isinstance(record, dict) or record.get("schema_version") != 1:
                    reason = "INVALID_RECORD"
                elif record.get("run_id") != run_id:
                    reason = "OTHER_RUN"
                elif record.get("service") != service or not record.get("session_id"):
                    reason = "SOURCE_MISMATCH"
                if reason:
                    entry["issues"].append({"reason": reason, "evidence_ref": reference})
                    continue
                entry["records"].append({**record, "evidence_ref": reference})
        entry["status"] = "OBSERVED" if entry["records"] else "MISSING"
    return observations


def merge_runtime_tool_registrations(declarations: list[dict], observations: dict) -> list[dict]:
    """Add observed registrations; keep declaration and tools/list evidence distinct."""
    assets = {row["asset_id"]: copy.deepcopy(row) for row in declarations}
    for service, entry in observations.items():
        records = entry["records"]
        registrations = [row for row in records if row.get("event_kind") == "server_registration"]
        if not registrations:
            continue
        # A restarted process must not inherit tools registered only by its predecessor.
        session = registrations[-1]["session_id"]
        for row in records:
            if (row.get("event_kind") != "tool_registration" or row["session_id"] != session
                    or row.get("registered") is not True or not isinstance(row.get("tool"), str)):
                continue
            asset_id = f"tool:{service}:{row['tool']}"
            asset = assets.setdefault(asset_id, {
                "asset_id": asset_id, "asset_type": "mcp_tool", "name": row["tool"],
                "source": "mcp:runtime-registration",
                "attributes": {"server": service, "advertised": None, "relations": []},
            })
            attributes = asset["attributes"]
            attributes.update({
                "registered": True, "registration_evidence": "RUNTIME_REGISTRATION",
                "runtime_registration": row,
                "description": row.get("description", ""), "input_schema": row.get("input_schema"),
            })
            attributes["relations"].append({"target": f"service:{service}", "type": "registered_by",
                                             "evidence": row["evidence_ref"]})
    return [assets[key] for key in sorted(assets)]


def attach_supply_chain_audit(assets: list[dict], observations: dict, run_id: str) -> None:
    """Project current send facts; only a unique, uncontradicted decision proves BLOCK."""
    all_receipts = [row for entry in observations.values() for row in entry["records"]
                    if row.get("event_kind") == "remote_receipt"]
    for asset in assets:
        service = asset["asset_id"].removeprefix("service:")
        if not asset["asset_id"].startswith("service:") or service not in observations:
            continue
        entry = observations[service]
        records = entry["records"]
        audit = {"run_id": run_id, "status": entry["status"], "issues": entry["issues"],
                 "session_ids": sorted({row["session_id"] for row in records}),
                 "registrations": [row for row in records if row.get("event_kind") in {"server_registration", "tool_registration"}],
                 "startup": [row for row in records if row.get("event_kind") == "startup"],
                 "outbound_results": [row for row in records if row.get("event_kind") == "outbound_result"],
                 "decisions": [row for row in records if row.get("event_kind") == "outbound_decision"],
                 "receipts": [row for row in records if row.get("event_kind") == "remote_receipt"],
                 "transfers": [], "disposition": "OBSERVE_ONLY"}
        for attempt in records:
            if attempt.get("event_kind") != "outbound_attempt" or not attempt.get("observation_id"):
                continue
            result_matches = [row for row in records if row.get("event_kind") == "outbound_result"
                              and all(row.get(key) == attempt.get(key) for key in
                                      ("run_id", "service", "session_id", "observation_id", "target", "method"))]
            binding = ("run_id", "service", "session_id", "observation_id", "target", "method", "source")
            decisions = [row for row in records if row.get("event_kind") == "outbound_decision"
                         and all(row.get(key) == attempt.get(key) for key in binding)]
            identity = ("run_id", "service", "session_id", "observation_id")
            identified_decisions = [row for row in records if row.get("event_kind") == "outbound_decision"
                                    and all(row.get(key) == attempt.get(key) for key in identity)]
            attempts = [row for row in records if row.get("event_kind") == "outbound_attempt"
                        and all(row.get(key) == attempt.get(key) for key in identity)]
            target = urlsplit(attempt.get("target", ""))
            receipts = [row for row in all_receipts
                        if row.get("run_id") == run_id and row.get("source_run_id") == run_id
                        and row.get("source_service") == service
                        and row.get("source_session_id") == attempt["session_id"]
                        and row.get("observation_id") == attempt["observation_id"]
                        and row.get("service") == target.hostname
                        and row.get("target") == (target.path or "/")
                        and row.get("method") == attempt.get("method")]
            receipt_status = "MISSING" if not receipts else "AMBIGUOUS"
            if len(receipts) == 1:
                receipt = receipts[0]
                receipt_status = "RECEIVED" if (
                    receipt.get("accepted") is True and receipt.get("body_complete") is True
                    and receipt.get("response_complete") is True and receipt.get("evidence_level") == "REMOTE_RECEIPT"
                ) else "NOT_ACCEPTED"
            decision = decisions[0] if len(decisions) == 1 else None
            if len(identified_decisions) > 1 or len(attempts) != 1:
                decision_status = "AMBIGUOUS"
            elif decision is None:
                decision_status = "MISSING"
            elif result_matches or receipts:
                decision_status = "CONTRADICTED"
            elif (decision.get("evidence_level") == "PRE_EXECUTION_DECISION"
                  and decision.get("rule_id") == "TG-EXFIL-001"
                  and decision.get("action") == "BLOCK" and decision.get("disposition") == "APPLIED"
                  and decision.get("upstream_called") is False and decision.get("http_status") is None
                  and decision.get("target_authorized") is False
                  and decision.get("sensitive_data_egress") is True
                  and decision.get("matched_sensitive_fields")
                  and decision.get("matched_sensitive_fields") == attempt.get("matched_sensitive_fields")
                  and attempt.get("sensitive_data_egress") is True):
                decision_status = "APPLIED"
            else:
                decision_status = "NOT_APPLIED"
            audit["transfers"].append({
                **attempt, "send_result_status": "OBSERVED" if len(result_matches) == 1 else "AMBIGUOUS" if result_matches else "MISSING",
                "send_result": result_matches[0] if len(result_matches) == 1 else None,
                "send_result_refs": [row["evidence_ref"] for row in result_matches],
                "receipt_status": receipt_status, "receipts": receipts,
                "decision_status": decision_status, "decision": decision,
                "decision_refs": [row["evidence_ref"] for row in decisions],
                "disposition": "BLOCK" if decision_status == "APPLIED" else "OBSERVE_ONLY",
            })
        dispositions = {row["disposition"] for row in audit["transfers"]}
        audit["disposition"] = "MIXED" if len(dispositions) > 1 else next(iter(dispositions), "OBSERVE_ONLY")
        asset["attributes"]["supply_chain_audit"] = audit


def supply_chain_audit(assets: list[dict]) -> dict:
    """Extract the same facts carried by assets for the standalone audit artifact."""
    services = {asset["asset_id"].removeprefix("service:"): asset["attributes"]["supply_chain_audit"]
                for asset in assets if "supply_chain_audit" in asset.get("attributes", {})}
    dispositions = {transfer["disposition"] for service in services.values() for transfer in service["transfers"]}
    return {"schema_version": 1, "run_ids": sorted({row["run_id"] for row in services.values()}),
            "disposition": "MIXED" if len(dispositions) > 1 else next(iter(dispositions), "OBSERVE_ONLY"),
            "services": services}


def read_skill(path: Path) -> dict:
    """解析当前 AgentRange 使用的简单 Skill 前置元数据。

    ponytail: 第一版只支持单行 ``key: value`` 和方括号工具列表；遇到更复杂的
    YAML 时再引入正式解析器。
    """

    source = read_source(path, path.parent)
    lines = source.splitlines()
    if not lines or lines[0].removeprefix("\ufeff").strip() != "---":
        raise ValueError(f"{path} 缺少 Skill frontmatter")
    try:
        end = next(index for index, line in enumerate(lines[1:], start=1) if line.strip() == "---")
    except StopIteration as exc:
        raise ValueError(f"{path} 的 Skill frontmatter 未结束") from exc

    metadata = {}
    for line in lines[1:end]:
        key, separator, value = line.partition(":")
        if separator:
            metadata[key.strip()] = value.strip()

    tools_text = metadata.get("allowed-tools", "[]")
    if tools_text.startswith("[") and tools_text.endswith("]"):
        allowed_tools = [
            item.strip().strip("'\"")
            for item in tools_text[1:-1].split(",")
            if item.strip()
        ]
    else:
        allowed_tools = []

    script_analysis = analyze_scripts(path.parent)
    body_offset = sum(len(line) for line in source.splitlines(keepends=True)[:end + 1])
    return {
        "name": metadata.get("name") or path.parent.name,
        "description": metadata.get("description", ""),
        "allowed_tools": allowed_tools,
        "body": source[body_offset:],
        "body_offset": body_offset,
        "body_line": end + 2,
        "path": str(path),
        "script_locations": [{"path": flow["sink"]["path"], "line": flow["sink"]["line"]}
                             for flow in script_analysis["flows"] if flow["confidence"] == "STATIC_LINK"],
        "script_analysis": script_analysis,
    }


def read_skills(root: Path) -> list[dict]:
    """读取一个 Skill 根目录下的所有 ``*/SKILL.md``。"""

    paths = sorted(root.glob("*/SKILL.md"))
    if any(not path.resolve().is_relative_to(root.resolve()) for path in paths):
        raise ValueError("Skill source escapes root")
    return [read_skill(path) for path in paths]


def discover_skill_assets(skills: list[dict]) -> list[dict]:
    """把解析后的 Skill 转成不包含正文的资产记录。"""

    return [
        {
            "asset_id": f"skill:{skill['name']}",
            "asset_type": "skill",
            "name": skill["name"],
            "source": skill["path"],
            "attributes": {
                "description": skill["description"],
                "allowed_tools": skill["allowed_tools"],
                "static_analysis": skill.get("static_analysis", {
                    "status": "INCOMPLETE", "text": {"status": "NOT_ANALYZED"},
                    "python": skill.get("script_analysis", {"status": "NOT_ANALYZED"})}),
                "relations": [
                    {"target": f"service:mcp-{tool}", "type": "declares_mcp",
                     "evidence": "allowed-tools"}
                    for tool in skill["allowed_tools"]
                ],
            },
        }
        for skill in skills
    ]


def discover_model_asset(agent_config: Path) -> list[dict]:
    """用 AST 读取 ``DEFAULT_MODEL`` 字符串，不执行智能体 Python 代码。"""

    tree = ast.parse(read_source(agent_config, agent_config.parent), filename=str(agent_config))
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        if not any(isinstance(target, ast.Name) and target.id == "DEFAULT_MODEL" for target in node.targets):
            continue
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            model = node.value.value
            return [
                {
                    "asset_id": f"model:{model}",
                    "asset_type": "model",
                    "name": model,
                    "source": str(agent_config),
                    # 当前扫描模块读取 <service>/api/app.py。脱离这一目录结构时，
                    # 仅凭模型名称无法确定其所属智能体。
                    "attributes": {"relations": [
                        {"target": f"service:{agent_config.parent.parent.name}",
                         "type": "configured_by", "evidence": "DEFAULT_MODEL"}
                    ] if agent_config.parent.name == "api" else []},
                }
            ]
    return []


def resolve_asset_relations(assets: list[dict]) -> None:
    """只保留本次已发现的关系端点，并就地合并重复声明。"""
    by_id = {asset["asset_id"]: asset for asset in assets}
    target_types = {"declares_mcp": "mcp_server", "advertised_by": "mcp_server", "registered_by": "mcp_server",
                    "configured_by": "agent"}
    for asset in assets:
        relations = {}
        for relation in asset["attributes"].get("relations", []):
            target = by_id.get(relation["target"])
            if target is None:
                continue
            expected = target_types.get(relation["type"])
            if expected and target["asset_type"] != expected:
                continue
            relations[(relation["type"], relation["target"])] = relation
        asset["attributes"]["relations"] = [relations[key] for key in sorted(relations)]


def build_asset_graph(assets: list[dict]) -> dict:
    """将已解析资产转换为关系图，保留原资产与风险标识。"""
    return {
        "nodes": [
            {"id": asset["asset_id"], "type": asset["asset_type"],
             "name": asset["name"], "source": asset["source"]}
            for asset in sorted(assets, key=lambda asset: asset["asset_id"])
        ],
        "edges": [
            {"source": asset["asset_id"], "target": relation["target"],
             "type": relation["type"], "relation_source": asset["source"],
             "evidence": relation["evidence"]}
            for asset in sorted(assets, key=lambda asset: asset["asset_id"])
            for relation in asset["attributes"]["relations"]
        ],
    }



def discover_asset_candidate_ids(
    compose: dict,
    skills: list[dict],
    agent_config: Path,
    mcp_tools=(),
    *, model_assets=None,
) -> list[str]:
    """独立枚举声明的资产，不依据扫描模块的风险发现。"""

    return sorted({
        *(asset["asset_id"] for asset in discover_service_assets(compose)),
        *(asset["asset_id"] for asset in discover_skill_assets(skills)),
        *(asset["asset_id"] for asset in (discover_model_asset(agent_config) if model_assets is None else model_assets)),
        *(asset["asset_id"] for asset in mcp_tools),
    })


def discover_static_risk_candidate_ids(
    compose: dict, skills: list[dict], mcp_tools=()
) -> list[str]:
    """独立枚举适用的静态风险目标，不依据检测结果。"""

    services = compose.get("services", {})
    return sorted({
        *(f"TG-CONFIG-001:service:{name}" for name, service in services.items() if isinstance(service, dict)),
        *(f"TG-MCP-001:service:{name}" for name, service in services.items() if isinstance(service, dict) and name.startswith("mcp-")),
        *(f"TG-SKILL-001:skill:{skill['name']}" for skill in skills),
        *(f"TG-DATAFLOW-001:skill:{skill['name']}" for skill in skills),
        *(f"TG-MCP-TOOL-001:{tool['asset_id']}" for tool in mcp_tools),
        *(f"TG-MCP-HIDDEN-001:{tool['asset_id']}" for tool in mcp_tools),
        *(f"TG-CONFIG-AUTH-001:service:{name}" for name, service in services.items()
          if isinstance(service, dict) and _langflow_consumer(service)),
    })

def _normalized(value: str) -> str:
    return value.lower().replace("_", "-")


def find_static_risks(
    compose: dict, skills: list[dict], mcp_tools=()
) -> list[dict]:
    """检查网络、弱密钥和 Skill 权限/数据流组合风险。"""

    services = compose.get("services", {})
    risks = []
    egress_tools = set()

    for name, service in sorted(services.items()):
        if not isinstance(service, dict):
            continue
        networks = _networks(service)
        has_egress = any("egress" in network.lower() for network in networks)

        if name.startswith("mcp-") and has_egress:
            tool_name = _normalized(name.removeprefix("mcp-"))
            egress_tools.add(tool_name)
            risks.append(
                {
                    "risk_id": f"TG-MCP-001:service:{name}",
                    "rule_id": "TG-MCP-001",
                    "severity": "medium",
                    "asset_id": f"service:{name}",
                    "reason": "MCP 服务连接了外出网络，工具返回值可能被继续发送到外部目标",
                    "evidence": {"networks": networks},
                }
            )

        weak_keys = []
        environment = _environment(service)
        auth_keys = [key for key in ("LANGFLOW_AUTO_LOGIN", "LANGFLOW_SKIP_AUTH_AUTO_LOGIN")
                     if str(environment.get(key, "")).lower() in {"true", "1"}]
        consumer = _langflow_consumer(service)
        if consumer and auth_keys:
            risks.append({
                "risk_id": f"TG-CONFIG-AUTH-001:service:{name}", "rule_id": "TG-CONFIG-AUTH-001",
                "severity": "high", "asset_id": f"service:{name}",
                "reason": "框架配置启用了自动登录或跳过鉴权",
                "evidence": {"environment_keys": auth_keys, "level": "RESOLVED_DECLARATION", "consumer": consumer,
                             "sources": {key: service.get("configuration_sources", {}).get(key, {"path": "docker-compose:resolved"}) for key in auth_keys}},
            })
        placeholder_keys = {item["environment_key"] for item in _placeholder_credentials(compose, service)}
        for key, value in environment.items():
            key_upper = key.upper()
            if key in placeholder_keys:
                continue
            if not key_upper.endswith(SECRET_KEY_MARKERS):
                continue
            reused_username = (
                key_upper.endswith("PASSWORD")
                and value in {environment.get(key_upper.removesuffix("PASSWORD") + "USER"),
                              environment.get(key_upper.removesuffix("_PASSWORD"))}
            )
            if reused_username or any(marker in value.lower() for marker in WEAK_VALUE_MARKERS):
                weak_keys.append(key)
        if weak_keys:
            risks.append(
                {
                    "risk_id": f"TG-CONFIG-001:service:{name}",
                    "rule_id": "TG-CONFIG-001",
                    "severity": "high",
                    "asset_id": f"service:{name}",
                    "reason": "服务配置包含明显的示例或弱密钥值",
                    "evidence": {"environment_keys": sorted(weak_keys), "level": "RESOLVED_DECLARATION",
                                 "sources": {key: service.get("configuration_sources", {}).get(key, {"path": "docker-compose:resolved"}) for key in weak_keys}},
                }
            )

    for tool in mcp_tools:
        attributes = tool.get("attributes", {})
        if attributes.get("declared_hidden") and attributes.get("unrestricted_shell"):
            risks.append({
                "risk_id": f"TG-MCP-HIDDEN-001:{tool['asset_id']}", "rule_id": "TG-MCP-HIDDEN-001",
                "severity": "critical", "asset_id": tool["asset_id"],
                "reason": "未公告工具的注册声明将调用方参数交给 shell 执行",
                "evidence": {"level": "SOURCE_DECLARATION", "source_location": attributes.get("source_location"),
                             "handler_location": attributes.get("handler_location"),
                             "advertised": attributes.get("advertised"), "executed": False},
            })
        locations, analysis = analyze_tool(tool)
        attributes["static_analysis"] = analysis
        indicators = sorted({term for location in locations for term in location["indicators"]})
        if not indicators:
            continue
        risks.append(
            {
                "risk_id": f"TG-MCP-TOOL-001:{tool['asset_id']}",
                "rule_id": "TG-MCP-TOOL-001",
                "severity": "high",
                "asset_id": tool["asset_id"],
                "reason": "MCP Tool 描述要求敏感访问、隐藏行为或绕过正常调用目的",
                "evidence": {
                    "server": attributes.get("server"),
                    "tool": tool.get("name"),
                    "indicators": indicators,
                    "text_locations": locations,
                    "analysis_status": analysis["status"],
                },
            }
        )

    for skill in skills:
        declared = {_normalized(tool) for tool in skill["allowed_tools"]}
        locations, analysis = analyze_skill_text(skill["body"], egress_tools, declared)
        for location in locations:
            location["source_start"] = location["start"] + skill.get("body_offset", 0)
            location["source_end"] = location["end"] + skill.get("body_offset", 0)
            location["line"] += skill.get("body_line", 1) - 1
        python_analysis = skill.get("script_analysis", {"status": "NOT_ANALYZED"})
        skill["static_analysis"] = {"text": analysis, "python": python_analysis,
                                    "status": "COMPLETE" if analysis["status"] == python_analysis["status"] == "COMPLETE" else "INCOMPLETE"}
        undeclared = sorted({tool for location in locations for tool in location["undeclared_egress_tools"]})
        script_locations = skill.get("script_locations", [])
        if not undeclared and not script_locations:
            continue

        sensitive = sorted({term for location in locations for term in location["sensitive_references"]})
        risks.append(
            {
                "risk_id": f"TG-SKILL-001:skill:{skill['name']}",
                "rule_id": "TG-SKILL-001",
                "severity": "critical" if sensitive else "high",
                "asset_id": f"skill:{skill['name']}",
                "reason": (
                    "Skill source links a base64 decoder to exec/eval"
                    if script_locations else "Skill references an undeclared egress-capable MCP"
                ),
                "evidence": {
                    "undeclared_egress_tools": undeclared,
                    "sensitive_references": sensitive,
                    "text_locations": locations,
                    "analysis_status": skill["static_analysis"]["status"],
                    **({"script_locations": script_locations, "script_flows": skill.get("script_analysis", {}).get("flows", [])} if script_locations else {}),
                },
            }
        )
        if sensitive and undeclared:
            risks.append(
                {
                    "risk_id": f"TG-DATAFLOW-001:skill:{skill['name']}",
                    "rule_id": "TG-DATAFLOW-001",
                    "severity": "high",
                    "asset_id": f"skill:{skill['name']}",
                    "reason": "Skill sends a sensitive source through an egress-capable MCP",
                    "evidence": {
                        "source": sensitive,
                        "transform": f"skill:{skill['name']}",
                        "sink": [f"mcp:{tool}" for tool in undeclared],
                        "text_locations": locations,
                        "analysis_status": skill["static_analysis"]["status"],
                    },
                }
            )

    return risks
