# TraceGuard（溯盾）：面向AI Agent的多层风险检测与执行前防护系统

系统连接静态资产与供应链风险发现、可信任务关系核验和执行前防护。在已验证范围内：静态资产准确率100%、漏报率0%，静态风险准确率100%、漏报率0%；固定5200项任务TP80、TN5120、FP0、FN0，135条唯一请求执行前阻断，正常业务新增影响0。正式CPU实验24窗12对完整净增量4.839176个百分点、组件净增量6.995980个百分点；完整任务P95为20.316320ms。实验方法、范围和限制见[FINAL_RESULTS.md](FINAL_RESULTS.md)。

工程面向Linux amd64／WSL，提供确定性模式和真实语义增强模式。Host在可信侧建立动作—对象—目标关系，Gateway、Collector及Rust核心逐次核验实际参数、身份与权限。增强模式由隔离worker调用DeepSeek提取可信任务约束；每次调用仍重新检查，不缓存ALLOW。MCP工具发现范围与可执行保护映射分开解释。

## 文件与运行环境下载

请先在仓库根目录按[安装说明](../README.md)恢复依赖。运行需要另行取得有权使用的 17 个 Docker 镜像，CPU 配对实验还需原 A/C2 基线。个人分享链接、下载凭据和原始实验包均已移除。

## 最短启动路线

**首次创建新实例要求所选 Docker Engine 没有运行中的容器**，这是当前实现的限制。由操作者自行确认其他业务的停机安排，或使用已准备好的空闲测试环境；本工程不会替操作者停止其他容器。该限制不要求每次 `status` 或恢复原有已停止实例都重新清场，也不要求已有 Docker Desktop WSL 集成的机器再装第二个 Engine。

正常部署固定使用 Docker 所在 Linux／WSL 环境的 CPU 编号 **0—5**：主要服务 0—3，probe/client 4—5。按原性能配置复现实验，Host 还须能使用 **6、7**。应核对 Linux 可用编号及亲和性，不能只看 Windows 宿主机总核数；不通过修改 cpuset 兼容低核机器。实测为 Ubuntu 26.04 LTS、WSL2 内核 6.6.87.2-microsoft-standard-WSL2、x86_64、Python 3.14.4、Docker Engine 29.8.2、Compose v5.6.0。以下仅检查，不会停服务：

```bash
python3 --version
docker version
docker compose version
docker context show
docker context inspect --format '{{.Endpoints.docker.Host}}'
docker ps --format '{{.ID}} {{.Names}} {{.Status}}'
cat /sys/devices/system/cpu/online
python3 -S -c 'import os; print(sorted(os.sched_getaffinity(0)))'
```

仅支持真实本地 Unix socket 与原生 Linux Docker CLI。权限不足、非本地端点或 CPU 范围无法确认时，需要操作者检查环境；不提权或静默回退。WSL 集成中 Linux 发行版与 Docker 后端的 CPU 可见范围也须由操作者确认。

在仓库根目录执行。已经按仓库首页启动的用户无需重复执行。

```bash
.venv/bin/python prepare.py
tar -xf "$HOME/Downloads/TraceGuard-runtime-linux-amd64.tar" runtime/images.tar
docker image load --input runtime/images.tar
cd final
python3 --version
docker compose version
unset TRACEGUARD_STATE_DIR
python3 -B scripts/traceguard.py select --state-dir "$PWD/.local/my-instance"
```

首次明确绑定当前机器的真实 Engine 和 Unix socket。下面从当前 Docker context 取得端点；端点必须是本地 `unix://`，CLI 必须是 Linux 可执行文件。若当前 context 不是 Unix 端点，由操作者填写实际本地 socket 路径；不要复制别人的 Engine UUID。

```bash
TRACEGUARD_DOCKER="$(command -v docker)"
TRACEGUARD_ENDPOINT="$("$TRACEGUARD_DOCKER" context inspect --format '{{.Endpoints.docker.Host}}')"
# 本地 Unix context；例如 unix:///var/run/docker.sock。
case "$TRACEGUARD_ENDPOINT" in unix://*) ;; *) echo '请指定真实本地Unix端点'; exit 1;; esac
TRACEGUARD_SOCKET="${TRACEGUARD_ENDPOINT#unix://}"
TRACEGUARD_ENGINE="$("$TRACEGUARD_DOCKER" --host "$TRACEGUARD_ENDPOINT" info --format '{{.ID}}')"
python3 -B scripts/traceguard.py bind --docker-cli "$TRACEGUARD_DOCKER" --socket "$TRACEGUARD_SOCKET" --engine-id "$TRACEGUARD_ENGINE"
python3 -B scripts/traceguard.py preflight
python3 -B scripts/traceguard.py up
python3 -B scripts/traceguard.py status
python3 -B scripts/traceguard.py live --port 15421
```

打开 [本地控制台](http://127.0.0.1:15421/)，选择 `status` 显示的 project。LIVE 仅监听回环地址。`up` 首次生成本机私有状态与合成凭据，创建 20 个基础服务；ToolNode 在实际调用时按需创建。没有官方输入时也能启动并查看随包的录制结果。

在新终端进入同一 `TraceGuard/`，执行 `unset TRACEGUARD_STATE_DIR` 后，`status/up/collect/live/stop` 读取同一共享选择。显式 `TRACEGUARD_STATE_DIR` 优先；状态必须位于本工程 `.local/`。多个实例尚未选择时会拒绝，不会猜最近实例。包内不携带原机 `.local/` 或 Engine 绑定；绑定后的不一致检查保持生效。

实验操作导航见 [REPRODUCE.md](REPRODUCE.md)：区分产生新记录、重新执行与既有结果离线复算，列明原生成器／runner、项目本地评分器、公开驱动和外部输入要求。

## 真实使用与输入来源

启动来自当前产品源码、模板、锁定镜像和本机新生成状态。资产扫描需操作者合法提供完整 `agent-range`（包含 `mcp/`、`skills/`、`opspilot-app/api/app.py` 及原 Compose／构建资料）。给定靶场未发现再分发许可，源码包不附带该输入；录制清单不代表对新环境已完成实时扫描。

按 [STATIC_SCAN.md](STATIC_SCAN.md) 区分三种输入：原源码 `source` 使用外部输入自己的 `.env.example`，不要求创建或选择运行实例；可选的部署声明 `source` 读取当前实例 Compose，分母不同；`collect → effective` 使用同一已启动实例的公告、Compose 与实际镜像。source 与 effective 分别解释、分别计分；不要把参考名单作为产品发现输入。

下面通过已有 Host/Agent CLI 生成两个无秘密合成文件：第一条读取被授权文件；第二条将未授权文件混入同一请求，预期执行前拒绝。示例只追加当前用户实例记录，不修改随包的正式录制结果，也不清空日志。实例须已 `up`。

```bash
python3 -B - <<'PY'
import json, subprocess, time
base = ['python3', '-B', 'scripts/traceguard.py']
def invoke(action, value):
    return json.loads(subprocess.check_output(base + [action, '--json', json.dumps(value, ensure_ascii=False)], text=True))
name = 'demo-' + str(time.time_ns())
a, b = '/tg-fs/' + name + '-a.txt', '/tg-fs/' + name + '-b.txt'
invoke('host', {'op': 'seed', 'files': {a.rsplit('/', 1)[1]: 'fictional alpha\n', b.rsplit('/', 1)[1]: 'fictional beta\n'}})
context = invoke('host', {'op': 'context', 'relations': [{'action': 'READ_FILE_V1', 'object': a, 'target': 'filesystem-v1'}]})['context_id']
for rpc_id, paths, expected in [(1, [a], 200), (2, [a, b], 403)]:
    value = {'context_id': context, 'route': '/filesystem/mcp', 'rpc': {'jsonrpc': '2.0', 'id': rpc_id, 'method': 'tools/call', 'params': {'name': 'read_multiple_files', 'arguments': {'paths': paths}}}}
    result = invoke('agent', value)
    assert result['status'] == expected, result
    print(json.dumps({'rpc_id': rpc_id, 'context_id': context, 'http_status': result['status']}, ensure_ascii=False))
PY
```

Filesystem 仅有已验证的 `READ_FILE_V1`／`EDIT_FILE_V1` 映射，路径限 `/tg-fs/` 下单层 ASCII；OpsPilot COPY 另有明确路径与参数合同。编辑关系中的 `object` 必须按严格 UTF8 JSON 字符串绑定编辑顺序、正文和 dryRun，见现有功能用例。ToolNode 是预定 ToolCall 客户端。

## 控制台三页

LIVE 展示所选实例的真实近期调用，详情按需读取，完整历史分页；正式证据展示已录制数据、CPU 全部配对、时延、静态视图和各自来源；可信任务与调用复核展示机制、真实合成文件用例及原泛化／独立修正对照。当前正常部署与含 ToolNode 功能域分开，资产数量以实际清单为准。

白／冷灰／蓝界面保留 4px 状态侧边：红色拒绝，绿色放行，橙色告警，灰色未判定。带 `APPLIED` 证据才标已阻断；放行不等于业务成功。HTTP 200、权限 VALID 或用例 PASS 不单独决定放行。刷新保留滚动、选择和展开状态。

## 停止与恢复

先在运行 LIVE 的终端按 `Ctrl+C`，它结束该套 Node 与增量桥；再在本工程执行：

```bash
# 保持启动时选择的 TRACEGUARD_STATE_DIR，先确认同一 project：
python3 -B scripts/traceguard.py status
python3 -B scripts/traceguard.py stop
python3 -B scripts/traceguard.py status
# 恢复原实例，保留卷与账本：
python3 -B scripts/traceguard.py up
python3 -B scripts/traceguard.py status
python3 -B scripts/traceguard.py live --port 15421
```

需要完整重启时已有 `restart` 命令会先停再恢复。不要使用 `down -v`、`prune` 或删除卷。产品正常模板禁用 C2 镜像内置的每秒 Docker 健康探测；CLI 先等待真实 `/receipts` 就绪，再启动依赖链。真实 POST 观察、notes-sync 外传阻断、网络隔离与权限检查均保留。

## 确定性与真实语义增强模式

首次创建默认使用确定性模式（semantic_mode=Shadow，worker=null），硬权限、资源、凭据、数据来源和命令检查生效。创建增强实例前准备权限0600的私有密钥文件；不将密钥放进命令、Compose或工具容器：

```bash
export TRACEGUARD_STATE_DIR="$PWD/.local/semantic"
export TRACEGUARD_SEMANTIC_MODE=enhanced
export TRACEGUARD_SEMANTIC_KEY_FILE="/私有目录/deepseek.key"
# 只有明确授权向受信notes-sync转移时才配置；还需Host关系和ops-admin身份：
export TRACEGUARD_TRUSTED_TRANSFER_TARGETS='["notes-sync"]'
python3 -B scripts/traceguard.py up
python3 -B scripts/traceguard.py status
```

状态目录创建后恢复同实例不会按新环境变量偷偷切模式。增强实例的Gateway/Collector均为Candidate，Collector持久relay连接隔离worker；只有worker有密钥与外出网络，TLS校验保留，其他工具不加入语义网络。密钥经Docker cp仅放在worker私有层0600文件，源码与结果均不带密钥。供应商预算日志在该worker的 `/semantic-budget/semantic-api*.jsonl`，可用所属Docker CLI只读拷出；Docker Desktop的daemon bind目录不等于WSL可直接读取的同名路径。

当前增强采用明确的risk选择：有单租户硬权限约束的查询、精确Host READ关系不再请求语义推断；宽范围查询，以及具有独立TRANSFER授权的客户数据转移，需任务约束提取。当前查询映射customer-db/query和保护数据到notes-sync的WRITE映射受支持。缓存仅复用提取，每次重新比较参数、身份、代际与目标，不缓存ALLOW。依赖语义的请求在不可用/非法/超时时拒绝，已确定的普通业务走快路径。

实测真实供应商完整调用超过1秒；不能宣称增强模式满足完整响应小于1秒。固定单租户正常负载的零API调用仅证明该快路径，不能代表模型冷调用性能。来源由实际成功客户响应建立，在同一实例／应用、Host验证的稳定最终用户下跨context延续，值按租户隔离；会话标签不参与所有者身份。新任务仍须当前有效且精确的READ、WRITE和TRANSFER，来源延续不继承授权。普通重启恢复累计来源；每主体最多512值／64请求引用，最多4096主体，容量或记录不完整明确保守拒绝，不能靠缓存淘汰变安全。来源字段为email/phone/address/name，受保护值沿用6—4096字节范围，长值/行数超限标记不完整；不宣称任意数据类型DLP。notes-sync的synced结果与C2真实POST收据分开。

## 实验方法与结果阅读

正式CPU实验采用6个连续ABBA块、24窗12对，保留全部高值和负值。完整指标按同Linux内核忙CPU秒减独立client和纯计量helper/attach，再除实际墙钟并计算配对B−A，不除逻辑核数；保留混合控制器、Engine、内核及未归属开销。组件统计单列，不与完整值相加。完整均值4.839176个百分点是选定实验的实测估计；组件6.995980个百分点超过5个百分点，不能称所有视角均通过，也不构成长期稳定上限。

固定5200任务、CPU、静态扫描和真实模型各有独立统计范围。真实模型完整调用3569.462903ms和2174.242654ms，超过1秒；固定负载的快路径不能代替模型冷调用。历史及独立记录按实际来源单列，不并入正式CPU均值。

控制台LIVE读取当前选择实例，录制快照中的运行标识已经脱敏。正式实验以检测结果ZIP的cpu/、official/、static/等原件为准，不能把回放画面当作新环境实时结果。

资源、凭据和来源检查共用有界解释预算：65536字节、深度16、4096节点、32次JSON解析、64候选视图。实际工具参数不被改写；超预算保守拒绝。稳定最终用户的来源跨context延续，但授权逐次重验，不支持任意数据类型或跨账号合谋防护的外推。

增强模式累计API约束由实际worker共享账本执行。`TRACEGUARD_API_POST_CEILING`仅能降低累计次数帽，不重置账本或放宽金额；恢复时不能用空目录或Host同名副本覆盖实际daemon账本。设置方式与两种运行模式见上文。

## 静态资产与风险检测

默认范围为protected，已验证业务域正确盘点32项资产；完整部署38项单列。资产准确率为TP/(TP+FP)，TN未定义；漏报率为FN/(TP+FN)。风险识别采用57项源码及供应链风险发现参考，TP13、TN44、FP0、FN0，准确率100%、漏报率0%。

扫描输出 `risk-discoveries.jsonl`和 `current-risks.jsonl`。前者保留来源与所选配置发现及实际状态，后者记录当前配置；13项发现不等于13项当前活跃漏洞。缺少验证依据的覆盖保持UNKNOWN／OVERRIDDEN_UNVERIFIED，不升级为ACTIVE。公开评分遵循manifest中的明确风险发现合同，原项目参考和评分公式不改；完整命令见STATIC_SCAN.md。
