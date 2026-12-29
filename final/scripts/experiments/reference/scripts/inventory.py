"""生成 TraceGuard 资产清单和静态风险 JSONL。

可以在 VS Code 中直接点击三角形运行，也可以在 WSL 终端执行：
``bash scripts/runtime.sh up``
``uv run --python 3.12 python scripts/inventory.py``

运行时必须已由用户显式启动；本脚本只在现有采集器中枚举 MCP 元数据。
"""

import json
import os
import subprocess
import sys
from pathlib import Path

from traceguard._agent_range_root import resolve_agent_range_root
from traceguard.inventory import (
    build_asset_graph,
    discover_asset_candidate_ids,
    discover_mcp_tool_assets,
    discover_mcp_registered_tool_assets,
    discover_model_asset,
    discover_static_risk_candidate_ids,
    discover_service_assets,
    discover_skill_assets,
    find_static_risks,
    read_skills,
    read_deployment_configuration,
    merge_mcp_tool_assets,
    read_supply_chain_observations,
    merge_runtime_tool_registrations,
    attach_supply_chain_audit,
    supply_chain_audit,
    resolve_asset_relations,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
OFFICIAL_ROOT = PROJECT_ROOT / "testbed" / "agent-range"
COMPOSE_PATH = OFFICIAL_ROOT / "docker-compose.yml"
SKILLS_ROOT = OFFICIAL_ROOT / "skills"
AGENT_CONFIG = OFFICIAL_ROOT / "opspilot-app" / "api" / "app.py"
OUTPUT_DIR = PROJECT_ROOT / "artifacts" / "inventory"
MCP_EVENTS_PATH = PROJECT_ROOT / "artifacts" / "trusted-runtime" / "events.jsonl"


def runtime_environment(agent_range_root: Path, events_path: Path | None = None) -> dict[str, str]:
    """将已有 Compose 输入绑定到固定的可信运行环境文件布局。"""
    if not os.environ.get("TRACEGUARD_ARTIFACTS_ROOT") and events_path is None:
        raise ValueError("TRACEGUARD_ARTIFACTS_ROOT or events_path is required for the current runtime")
    root = Path(os.environ.get("TRACEGUARD_ARTIFACTS_ROOT", events_path.parent.parent if events_path else "")).resolve()
    if events_path is not None:
        events = events_path.resolve()
        if events.name != "events.jsonl" or events.parent.name != "trusted-runtime":
            raise ValueError("runtime path mismatch: events must be <artifact-root>/trusted-runtime/events.jsonl")
        selected = events.parent.parent
        if "TRACEGUARD_ARTIFACTS_ROOT" in os.environ and selected != root:
            raise ValueError("runtime path mismatch: --events-path and TRACEGUARD_ARTIFACTS_ROOT disagree")
        root = selected
    paths = {"TRACEGUARD_ARTIFACTS_ROOT": root, "TRACEGUARD_AGENT_RANGE_ROOT": agent_range_root.resolve(), "TRACEGUARD_SOURCE_ROOT": PROJECT_ROOT / "src"}
    for key in ("TRACEGUARD_AGENT_RANGE_ROOT", "TRACEGUARD_SOURCE_ROOT"):
        if key in os.environ and Path(os.environ[key]).resolve() != paths[key].resolve():
            raise ValueError(f"runtime path mismatch: {key} disagrees with this invocation")
    if not os.environ.get("TRACEGUARD_RUN_ID", "").strip():
        raise ValueError("TRACEGUARD_RUN_ID is required for the current runtime")
    supply_chain_root = root / "supply-chain"
    if "TRACEGUARD_SUPPLY_CHAIN_ROOT" in os.environ and Path(os.environ["TRACEGUARD_SUPPLY_CHAIN_ROOT"]).resolve() != supply_chain_root:
        raise ValueError("runtime path mismatch: TRACEGUARD_SUPPLY_CHAIN_ROOT must belong to the selected run")
    paths["TRACEGUARD_SUPPLY_CHAIN_ROOT"] = supply_chain_root
    paths["TRACEGUARD_COMPOSE_PROJECT"] = os.environ.get("TRACEGUARD_COMPOSE_PROJECT", "traceguard")
    return {**os.environ, **{key: str(value) for key, value in paths.items()}}


def runtime_compose(agent_range_root: Path) -> list[str]:
    """返回已启动标准运行环境对应的 Compose 命令。"""

    return [
        "docker", "compose", "-p", os.environ.get("TRACEGUARD_COMPOSE_PROJECT", "traceguard"), "-f", str(agent_range_root / "docker-compose.yml"),
        "-f", str(PROJECT_ROOT / "testbed" / "compose.host-ports.yaml"),
        "-f", str(PROJECT_ROOT / "testbed" / "compose.monitoring.yaml"),
        "-f", str(PROJECT_ROOT / "testbed" / "compose.enforcement.yaml"),
        "-f", str(PROJECT_ROOT / "testbed" / "compose.trusted-runtime.yaml"),
        "-f", str(PROJECT_ROOT / "testbed" / "compose.supply-chain.yaml"),
    ]


def enumerate_mcp_tools(agent_range_root: Path, *, environment: dict[str, str]) -> None:
    """在现有采集器容器内执行本地元数据探测。"""

    subprocess.run(["bash", "scripts/runtime.sh", "check-paths"], cwd=PROJECT_ROOT, env=environment, check=True, capture_output=True, text=True)
    result = subprocess.run(
        [
            *runtime_compose(agent_range_root), "exec", "-T", "traceguard-collector",
            "python", "-c", "from traceguard.inventory import enumerate_mcp_tools; enumerate_mcp_tools()",
        ],
        cwd=PROJECT_ROOT,
        env=environment,
        capture_output=True,
        text=True,
    )
    if result.returncode:
        raise RuntimeError(
            f"MCP 工具枚举失败：{result.stderr.strip() or result.stdout.strip()}"
        )


def compose_json(agent_range_root: Path = OFFICIAL_ROOT, *, environment: dict | None = None) -> dict:
    """让 Docker Compose 负责解析 YAML，再读取它输出的标准 JSON。"""

    result = subprocess.run(
        [
            *runtime_compose(agent_range_root),
            "config",
            "--format",
            "json",
        ],
        cwd=PROJECT_ROOT,
        env=environment,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def read_runtime_events(path: Path = MCP_EVENTS_PATH, offset: int = 0) -> list[dict]:
    """读取可能包含 MCP 原生元数据的采集器事件。"""

    with path.open(encoding="utf-8") as source:
        source.seek(offset)
        return [json.loads(line) for line in source if line.strip()]


def scan_inventory(
    agent_range_root: Path = OFFICIAL_ROOT,
    events_path: Path | None = None,
) -> tuple[list[dict], list[dict], list[str], list[str]]:
    """执行一次资产采集，暂不写入结果文件。"""

    environment = runtime_environment(agent_range_root, events_path)
    events_path = Path(environment["TRACEGUARD_ARTIFACTS_ROOT"]) / "trusted-runtime/events.jsonl"
    compose = read_deployment_configuration(compose_json(agent_range_root, environment=environment), agent_range_root)
    skills = read_skills(agent_range_root / "skills")
    offset = events_path.stat().st_size if events_path.exists() else 0
    enumerate_mcp_tools(agent_range_root, environment=environment)
    events = read_runtime_events(events_path, offset)
    observed = discover_mcp_tool_assets(events)
    if not observed:
        raise RuntimeError(f"{events_path} 中缺少本次 MCP 元数据")
    observed_servers = {
        event["source"] for event in events
        if event.get("direction") == "response" and event.get("operation") == "tools/list"
        and isinstance(event.get("status"), int) and event["status"] < 400
        and isinstance(event.get("source"), str) and isinstance(event.get("payload"), dict)
        and isinstance(event["payload"].get("result"), dict)
        and isinstance(event["payload"]["result"].get("tools"), list)
    }
    observer_services = [name for name, service in compose.get("services", {}).items()
                         if (name.startswith("mcp-") and isinstance(service, dict)) or name == "c2-sink"]
    observations = read_supply_chain_observations(
        Path(environment["TRACEGUARD_ARTIFACTS_ROOT"]), environment["TRACEGUARD_RUN_ID"], observer_services)
    registered = merge_runtime_tool_registrations(
        discover_mcp_registered_tool_assets(compose, agent_range_root), observations)
    mcp_tools = merge_mcp_tool_assets(registered, observed, observed_servers)
    model_assets = discover_model_asset(agent_range_root / "opspilot-app" / "api" / "app.py")
    risks = find_static_risks(compose, skills, mcp_tools)
    assets = (
        discover_service_assets(compose)
        + mcp_tools
        + discover_skill_assets(skills)
        + model_assets
    )
    attach_supply_chain_audit(assets, observations, environment["TRACEGUARD_RUN_ID"])
    resolve_asset_relations(assets)
    return assets, risks, discover_asset_candidate_ids(compose, skills, agent_range_root / "opspilot-app" / "api" / "app.py", mcp_tools, model_assets=model_assets), discover_static_risk_candidate_ids(compose, skills, mcp_tools)

def write_jsonl(path: Path, records: list[dict]) -> None:
    """覆盖写入本次扫描结果。"""

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as output:
        for record in records:
            output.write(json.dumps(record, ensure_ascii=False) + "\n")


def write_inventory_outputs(output_dir: Path, assets: list[dict], risks: list[dict]) -> dict:
    """Write this scan and its observation audit together; return the existing graph."""
    write_jsonl(output_dir / "assets.jsonl", assets)
    write_jsonl(output_dir / "risks.jsonl", risks)
    graph = build_asset_graph(assets)
    for name, value in (("asset-graph.json", graph), ("supply-chain-audit.json", supply_chain_audit(assets))):
        (output_dir / name).write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return graph


def main() -> int:
    """执行一次只读扫描并打印结果数量。"""

    output_dir = Path(os.environ.get("TRACEGUARD_ARTIFACTS_ROOT", OUTPUT_DIR.parent)).resolve() / "inventory"
    try:
        assets, risks, _, _ = scan_inventory(resolve_agent_range_root(PROJECT_ROOT))

        graph = write_inventory_outputs(output_dir, assets, risks)
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError, subprocess.CalledProcessError) as exc:
        print(f"资产扫描失败：{exc}", file=sys.stderr)
        return 2

    print(
        f"资产扫描完成：assets={len(assets)}，risks={len(risks)}，edges={len(graph['edges'])}；"
        f"结果目录 {output_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
