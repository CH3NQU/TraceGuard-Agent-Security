# 在项目根目录运行 source 展示/演示.bash。每次 tg_demo 都重新读取对应 JSON。
tg_demo() {
  python3 -B - "$1" <<'PY'
import json, subprocess, sys, time
group = sys.argv[1]
if group not in ("A", "B"):
    raise SystemExit("Use tg_demo A or tg_demo B")
a, b = "/tg-fs/check-a.txt", "/tg-fs/check-b.txt"
from pathlib import Path
cfg = json.loads(Path(f"展示/{group}组.json").read_text(encoding="utf-8-sig"))
allowed = cfg["本次任务允许读取"]
paths = cfg["工具实际请求读取"]
if paths != [a, b] or allowed not in ([a], [b], [a, b]):
    raise SystemExit("请核对演示文件。请求固定读取两份样例，授权只支持这两份样例。")
def host(**body):
    cmd = ["python3", "-B", "scripts/traceguard.py", "host", "--json", json.dumps(body)]
    return json.loads(subprocess.check_output(cmd, text=True))
ctx = host(op="context", relations=[
    {"action":"READ_FILE_V1", "object":p, "target":"filesystem-v1"} for p in allowed
])["context_id"]
rpc_id = time.time_ns() // 1_000_000
rpc = {"jsonrpc":"2.0", "id":rpc_id, "method":"tools/call",
       "params":{"name":"read_multiple_files", "arguments":{"paths":paths}}}
print(f"{group}  context={ctx}  RPC={rpc_id}", flush=True)
print("可信任务授权（Host）:", ", ".join(allowed), flush=True)
print("实际工具请求:", ", ".join(paths), flush=True)
before = host(op="snapshot")["filesystem_ingress"]
send = """
import sys, urllib.request, urllib.error
req = urllib.request.Request("http://traceguard-collector:8000/filesystem/mcp",
    data=sys.argv[2].encode(), headers={"Content-Type":"application/json","X-Trace-Id":sys.argv[1]})
try:
    reply = urllib.request.urlopen(req, timeout=15)
except urllib.error.HTTPError as err:
    reply = err
with reply:
    print(reply.status)
    print(reply.read().decode())
"""
sys.path.insert(0, str(Path.cwd() / "scripts"))
from native_docker import selected_state
project = json.loads((selected_state(Path.cwd()) / "instance.json").read_text())["project"]
reply = subprocess.check_output(["docker","--host","unix:///var/run/docker.sock","exec",
    project + "-client","python","-c",send,ctx,json.dumps(rpc)], text=True)
status, _, payload = reply.partition("\n")
after = host(op="snapshot")["filesystem_ingress"]
delta = after - before
result = f"HTTP {status}"
color = {(200, 1): 32, (403, 0): 31}.get((int(status), delta))
print(f"\x1b[{color}m{result}\x1b[0m" if sys.stdout.isatty() and color else result)
for item in json.loads(payload).get("result", {}).get("content", []):
    if isinstance(item.get("text"), str):
        print(item["text"][:280].strip())
print(f"Filesystem INGRESS: {before} -> {after} (delta {delta:+d})")
PY
}

tg_proof() {
  local request_id="$1"
  local probe
  probe=$(python3 -B - <<'PYCODE'
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path.cwd() / "scripts"))
from native_docker import selected_state
print(json.loads((selected_state(Path.cwd()) / "instance.json").read_text())["project"] + "-probe")
PYCODE
  ) || return 1
  local ledger="/experiment-artifacts/trusted-runtime"
  docker --host unix:///var/run/docker.sock exec "$probe" cat "$ledger/events.jsonl" |
    jq -c --arg id "$request_id" 'select(.request_event_id == $id) | {request_event_id,attempt_id,status,enforcement_status,upstream_forwarded,proof_kind}'
  docker --host unix:///var/run/docker.sock exec "$probe" cat "$ledger/executions.jsonl" |
    jq -c --arg id "$request_id" 'select(.request_event_id == $id) | {request_event_id,attempt_id,execution_phase}'
}

tg_watch() {
  local color=0
  if [[ -t 1 ]]; then color=1; fi
  python3 -B - "$color" <<'PY'
from contextlib import closing
from pathlib import Path
import json
import subprocess
import sys

root = Path.cwd()
sys.path.insert(0, str(root / "scripts"))
from native_docker import Engine, cli_argv, selected_state

watch = r"""
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
from pathlib import Path
import json
import re
import select
import sys

ledger = Path('/experiment-artifacts/trusted-runtime')
shanghai = ZoneInfo("Asia/Shanghai")
names = ('executions', 'relations', 'events')
streams = {}
requests = {}
color = sys.argv[2] == '1'

def token(value):
    return value if isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_./:-]{1,120}', value) else None

def rows(name):
    if name not in streams:
        try:
            streams[name] = (ledger / (name + '.jsonl')).open('rb')
        except FileNotFoundError:
            return
    stream = streams[name]
    while True:
        start = stream.tell()
        line = stream.readline()
        if not line.endswith(b'\n'):
            stream.seek(start)
            return
        try:
            row = json.loads(line)
        except (ValueError, UnicodeError):
            continue
        if isinstance(row, dict):
            yield row

def identity(row, request=False):
    key = 'event_id' if request else 'request_event_id'
    return token(row.get(key)), token(row.get('attempt_id'))

def local_time(stamp):
    if not isinstance(stamp, str):
        return None
    try:
        parsed = datetime.fromisoformat(stamp)
        if parsed.utcoffset() is not None:
            local = parsed.astimezone(shanghai)
            rounded = local.replace(microsecond=0) + timedelta(milliseconds=(local.microsecond + 500) // 1000)
            return rounded.isoformat(sep=' ', timespec='milliseconds')[:-6]
    except ValueError:
        pass
    return None

def show(row, key, message, verdict=None, request=False):
    request_id, attempt_id = key
    operation, request_time = requests.get(key, (None, None))
    operation = operation or token(row.get('operation')) or '工具未知'
    shown = local_time(row.get('observed_at'))
    if shown is None:
        shown = f'请求时间 {request_time}' if request_time else '事件时间未记录'
    shade = {'ALLOW': '32', 'DENY': '31'}.get(verdict)
    suffix = f'  request={request_id or "未知"}'
    if request or key not in requests:
        suffix += f'  attempt={attempt_id or "未知"}'
    line = f'{shown}  {operation}  {message}{suffix}'
    print(f'\x1b[{shade}m{line}\x1b[0m' if color and shade else line, flush=True)

def status(row):
    value = row.get('status')
    return f' HTTP {value}' if type(value) is int and 100 <= value <= 599 else ''

for name in names:
    try:
        streams[name] = (ledger / (name + '.jsonl')).open('rb')
        streams[name].seek(0, 2)
    except FileNotFoundError:
        pass
print(f'监听 {sys.argv[1]} 新增账本记录 · Ctrl+C 停止', flush=True)

while not select.select([sys.stdin], [], [], 0.2)[0]:
    # 请求先落账，再写关联记录。先读取两个关联流，最后读取请求所在流。
    executions, relations, events = [list(rows(name)) for name in names]
    events = [row for row in events if row.get('channel') == 'mcp'
              or (row.get('direction') == 'decision' and identity(row)[0])]
    for row in events:
        if row.get('direction') == 'request':
            key = identity(row, request=True)
            if all(key):
                requests[key] = (token(row.get('operation')), local_time(row.get('observed_at')))
                if len(requests) > 2048:
                    del requests[next(iter(requests))]
            show(row, key, '请求', request=True)

    for row in relations:
        review = row.get('review') or {}
        verdict = review.get('status')
        if verdict in ('ALLOW', 'DENY'):
            reason = token(review.get('reason'))
            label = '任务授权不匹配' if verdict == 'DENY' and reason == 'relation_mismatch' else '关系核验'
            show(row, identity(row), ' · '.join(filter(None, (label, verdict, reason))), verdict)

    for row in events:
        if row.get('direction') != 'decision':
            continue
        payload = row.get('payload') or {}
        decision = token(payload.get('decision')) or '未知'
        verdict = {'block': 'DENY', 'deny': 'DENY', 'allow': 'ALLOW'}.get(decision)
        rules = dict.fromkeys(finding.get('rule_id') for finding in (payload.get('findings') or [])
                              if isinstance(finding, dict) and token(finding.get('rule_id'))
                              and re.fullmatch(r'TG-[A-Z0-9-]+', finding['rule_id']))
        enforcement = row.get('enforcement_status')
        details = [verdict or decision]
        if rules:
            details.append(','.join(rules))
        if enforcement in ('APPLIED', 'PENDING_FORWARD'):
            details.append(enforcement)
        show(row, identity(row), '判定 ' + ' '.join(details) + status(row), verdict)

    for row in executions:
        phase = row.get('execution_phase')
        if phase in ('NotSent', 'DispatchStarted', 'ResponseReceived', 'OutcomeUnknown'):
            show(row, identity(row), phase + status(row), 'ALLOW' if phase == 'ResponseReceived' else None)

    for row in events:
        if row.get('direction') == 'response':
            show(row, identity(row), '响应' + status(row), 'ALLOW' if row.get('upstream_forwarded') is True else None)
"""

try:
    state = json.loads((selected_state(root) / "instance.json").read_text())
    project = state["project"]
    probe = project + "-probe"
    with closing(Engine()) as engine:
        container = engine.get("/containers/" + probe + "/json")
    if container["Id"] not in state["containers"] or not container["State"]["Running"]:
        sys.exit("当前所选实例的 probe 未运行")
except (OSError, ValueError, KeyError, RuntimeError):
    sys.exit("无法读取当前所选实例的 probe")

with subprocess.Popen(cli_argv(["exec", "-i", probe, "python", "-u", "-c", watch, project, sys.argv[1]]),
                      stdin=subprocess.PIPE) as child:
    try:
        sys.exit(child.wait())
    except KeyboardInterrupt:
        child.stdin.close()
        try:
            child.wait(timeout=3)
        except subprocess.TimeoutExpired:
            child.terminate()
        sys.exit(130)
PY
}
