"""Resolve the packaged or explicitly configured AgentRange resources."""
import os
from pathlib import Path


def resolve_agent_range_root(repository_root: Path) -> Path:
    configured = os.environ.get("TRACEGUARD_AGENT_RANGE_ROOT")
    root = Path(configured) if configured else repository_root / "testbed" / "agent-range"
    root = root.resolve()
    if not (root / "docker-compose.yml").is_file():
        raise ValueError("找不到 AgentRange 根目录；请设置 TRACEGUARD_AGENT_RANGE_ROOT 或准备默认靶场目录")
    return root
