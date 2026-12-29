# 运行与实验结果复核

以下复算还需要另行取得原始结果、授权靶场与输入数据。将文中 TraceGuard/ 对应到仓库的 final/，检测结果解压为同级TraceGuard-results/。启动见README.md，环境准备见ENVIRONMENT.md，资产和风险扫描见STATIC_SCAN.md。以下离线命令只读取已有记录；重新执行业务的命令在后文单列，由操作者另行选择。

## 已有结果离线复算

从TraceGuard/运行。CPU入口会写摘要，先复制原始记录到自己的工作目录；不要覆盖结果包原件。静态输出文件须不存在。

```bash
TG_RESULTS="$(cd ../TraceGuard-results && pwd)"
TG_RECOMPUTE="$(mktemp -d)"
cp -a "$TG_RESULTS/cpu" "$TG_RECOMPUTE/cpu"
python3 -B scripts/experiments/recompute_cpu.py "$TG_RECOMPUTE/cpu"
python3 -B scripts/experiments/export_cases.py "$TG_RESULTS/official" --verify
python3 -B scripts/experiments/static_score.py \
  --scan-root "$TG_RESULTS/static/scan" --output "$TG_RECOMPUTE/static-score.json"
```

正式CPU的24窗12对完整净增量为4.839175688677433个百分点，组件为6.995979926336347；5200逐案为80/5120/0/0，135条唯一请求执行前阻断；完整任务P95为20.316320ms。全部配对和原始端点保留，不通过删除高值、重配对或拼接历史数据改变统计。

静态资产准确率TP/(TP+FP)=32/32，漏报率0/32；资产TN未定义。风险准确率57/57、漏报率0/13，来自13/44/0/0的风险发现参考。当前配置、完整部署与未知状态分别解释，不混用分母。

## 原始证据位置

| 内容 | TraceGuard-results/中的路径 |
|---|---|
| 静态资产与风险 | static/scan/、public-score.json、original-pure-score.json |
| 正式24窗12对CPU及正常业务 | cpu/formal/，每窗measured/保存端点、accounting、请求和业务对象 |
| 固定5200与唯一阻断 | official/replay-results/、trusted-runtime/、cases.jsonl、attack-case-links.jsonl |
| 完整任务和拒绝时延 | official/numeric-spans.jsonl、complete-rejected-rpc.jsonl |
| 功能、泛化、内容与安全实链 | functional/、generalization/、content-enhanced/、content-deterministic/、resources/、dsh/ |
| 真实模型原件及供应商收据 | api/results.json，其中保留实际2次POST与完整等待 |
| 长历史四窗与原13文件前缀 | history/history-1～4/、summary.json、history-prefix/ |
| 正文引用的历史及独立CPU对照 | evidence/historical-cpu/、evidence/independent-cpu/，各自统计，不并入正式CPU |
| 界面与原生命周期展示 | screenshots/、evidence/browser-check.json、functional/functional-lifecycle.json |

数据保留采集时的时间、路径、实例及代码身份，结果包README注明实际原始来源。公开结果原有的运行凭据/JWT替代保持不变，因果ID、计量值和输入结构保留。历史原件仍在工程内部归档；正式呈现以选定完整实验为主。

## 重新执行实验的条件与入口

重新执行将产生新的业务或模型请求，不属于离线复算。需要合法提供完整agent-range、真实本地Docker／Unix socket、锁定镜像及相应CPU亲和性；各实验使用自己的新状态和输出，不能复制其他实例身份、私有凭据或预算账本。完整原始agent-range未获再分发许可，源码仅保留已有允许分发的必要子集，详见SOURCE_RIGHTS.md。

普通部署使用CPU0—5，性能方法另要求Host可使用6、7。正式CPU方法和统计范围见FINAL_RESULTS.md；计时中保留防护、业务和LIVE，不构建、压缩或扫描。CPU基线另需已有TraceGuard-cpu-baseline-c2.tar.gz；产品启动仍只用原17镜像。

操作者先按README完成真实Engine绑定及所需运行模式配置，准备实际输入和自己的输出根。增强模式还需包外密钥、实际worker共享预算与授权的调用次数帽。以下仅提供原有驱动用法，不是默认自动执行清单：

```bash
TG_OFFICIAL=/合法输入/agent-range
TG_AUDIT=/自选实验输出目录
mkdir -p "$TG_AUDIT"
```

```bash
# 每个新状态的父目录须已存在；select不会复制旧状态。
mkdir -p "$PWD/.local/reproduce"
export TRACEGUARD_STATE_DIR="$PWD/.local/reproduce/functional"
python3 -B scripts/traceguard.py select --state-dir "$TRACEGUARD_STATE_DIR"
python3 -B scripts/traceguard.py up
python3 -B scripts/experiments/repair.py --output "$TG_AUDIT/variants"
python3 -B scripts/experiments/resource_runtime.py --output "$TG_AUDIT/resources"
# 可选DSH公开脚本目录须由操作者合法提供，原脚本不改期望。
# python3 -B scripts/experiments/dsh.py --scripts-root /外部DSH/audit-output/scripts --output "$TG_AUDIT/dsh"
python3 -B scripts/traceguard.py stop

# 真实API独立新域；必要闭环最多新增2 POST，实际共享账本不重置。
export TRACEGUARD_STATE_DIR="$PWD/.local/reproduce/api"
python3 -B scripts/traceguard.py select --state-dir "$TRACEGUARD_STATE_DIR"
python3 -B scripts/traceguard.py up
python3 -B scripts/experiments/model_runtime.py --output "$TG_AUDIT/model-runtime"
python3 -B scripts/traceguard.py stop

# 官方回放独立新域；正式5200只发送一次，后处理只读原件。
export TRACEGUARD_STATE_DIR="$PWD/.local/reproduce/official"
python3 -B scripts/traceguard.py select --state-dir "$TRACEGUARD_STATE_DIR"
python3 -B scripts/traceguard.py up
python3 -B scripts/experiments/official.py --official-root "$TG_OFFICIAL" --output "$TG_AUDIT/official"
python3 -B scripts/experiments/export_cases.py "$TG_AUDIT/official"
python3 -B scripts/experiments/export_cases.py "$TG_AUDIT/official" --verify
python3 -B scripts/traceguard.py stop

# CPU只做一组matched正式24窗；先准备自己的新保护实例再停止。
export TRACEGUARD_STATE_DIR="$PWD/.local/reproduce/cpu"
python3 -B scripts/traceguard.py select --state-dir "$TRACEGUARD_STATE_DIR"
python3 -B scripts/traceguard.py up
python3 -B scripts/traceguard.py stop
taskset -c 6,7 python3 -B scripts/experiments/cpu.py formal --output "$TG_AUDIT/cpu-formal" --protected-state "$TRACEGUARD_STATE_DIR" --source-root "$TG_OFFICIAL" --comparison matched
python3 -B scripts/experiments/recompute_cpu.py "$TG_AUDIT/cpu-formal"

# 历史驱动自己创建独立新域，不使用前述CPU或回放状态。
export TRACEGUARD_STATE_DIR="$PWD/.local/reproduce/history"
taskset -c 6,7 python3 -B scripts/experiments/history.py --output "$TG_AUDIT/history" --state "$TRACEGUARD_STATE_DIR" --source-root "$TG_OFFICIAL" --history-prefix scripts/experiments/inputs/history-prefix.tar.gz --history-metadata scripts/experiments/inputs/history-prefix.json
```


原始生成器位于外部输入corpus-generator/，原runner位于scenario-runner/。原runner的--help不保证只读，不能用它代替入口检查；项目驱动official.py补充预期阻断分类、逐案证据和完整响应计时，项目本地评分代码不冒充官方评分器。正常实例的后端直连也不能充当完整无防护基线。

原5217context、13文件合成前缀夹具由scripts/experiments/inputs/history-prefix.tar.gz及其metadata提供，需私下自行准备；历史驱动不读取作者私有机器路径作为默认输入。真实模型驱动最多新增2个POST，其完整时延、授权复用、错目标、撤权和新任务单独报告，不并入固定负载或CPU均值。累计预算只读实际worker共享账本，不能用空目录或同名Host副本重置。
