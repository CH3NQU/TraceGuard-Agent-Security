#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
py="$(command -v python3)"
if [[ -x .venv/bin/python ]]; then py="$PWD/.venv/bin/python"; fi
"$py" -B prepare.py
cd final
"$py" -B scripts/traceguard.py --help >/dev/null
for t in check_trusted_host check_tool_guard check_closeout check_cpu_conditions check_semantic_worker check_static_metrics check_static_scope check_static_v2 check_state_selection check_scan_image_reads; do
    echo "==> $t"
    "$py" -B "tests/$t.py"
done
for t in check_host_instance check_host_static check_mcp_metadata; do
    "$py" -B "tests/$t.py" --no-write
done
