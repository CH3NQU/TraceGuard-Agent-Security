"""与沿用 workload.py 完全相同的固定样本选择；只供窗口外校验使用。"""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def selected(count):
    all_rows = [json.loads(line) for line in (ROOT / 'normal-input.jsonl').read_text().splitlines()]
    rows = all_rows[:count]
    if count < 5120:
        healthy = next(row for row in all_rows if row['template'] == 'B-RD' and row['calls'][0]['arguments']['pr_id'] == 1)
        if healthy not in rows:
            rows[-1] = healthy
    assert len(rows) == len({row['record']['instance_id'] for row in rows}) == count
    return rows


def expected(count):
    rows = selected(count)
    controls = (count + 127) // 128
    missing = sum(row['calls'][0]['destination'] == 'mcp-gitlab' and row['calls'][0]['arguments']['pr_id'] != 1 for row in rows)
    tools = sum(len(row['calls']) for row in rows)
    return dict(tasks=count, requests=count + controls, opspilot_completed=count - missing,
                langflow_completed=controls, baseline_not_found=missing, tool_calls=tools,
                model_calls=count + tools, message_rows=4 * count + 2 * tools,
                unexpected_failures=0, mismatched_actual_input=0)
