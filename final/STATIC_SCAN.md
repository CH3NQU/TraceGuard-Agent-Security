# 静态资产与风险检测

Host扫描连接源码声明、部署配置、镜像来源和工具公告，源码只解析，不导入或执行工具处理器。参考答案只由评价入口读取，不参与发现。Host路径使用Python标准库；Compose声明解析使用原生Docker Compose插件，不要求宿主PyYAML。

| 指标 | 统计对象与公式 | 已验证结果 |
|---|---|---|
| 静态资产准确率 | 默认protected资产；TP/(TP+FP) | TP32、FP0；100% |
| 静态资产漏报率 | FN/(TP+FN) | FN0；0% |
| 静态风险准确率 | 57项源码及供应链风险发现参考；(TP+TN)/(TP+TN+FP+FN) | TP13、TN44、FP0、FN0；100% |
| 静态风险漏报率 | FN/(TP+FN) | 0/13；0% |

资产TN保持空值，准确率表示盘点正确比例。完整部署38项资产与当前配置10项风险单列，不混用分母。项目参考结果不等同赛事方独立验收。

## 源码声明

从解包后的TraceGuard/执行，输入由操作者合法提供，输出目录须不存在。完整原始agent-range未获再分发许可，不随源码包分发。

```bash
python3 -B scripts/traceguard.py scan --view source \
  --source-root /合法输入/agent-range \
  --env-file /合法输入/agent-range/.env.example \
  --output var/scans/source
```

源码声明使用输入根自己的环境声明和docker-compose.yml，不要求创建、选择或启动运行实例。原生Docker包装层仍需按README绑定真实本地Engine、Unix socket和Linux CLI；端点绑定与运行实例选择是不同操作。环境文件和YAML必须位于所选源码根内。

## 部署声明与完整资产范围

读取当前已选状态；显式TRACEGUARD_STATE_DIR优先。按默认protected和完整deployment分别输出，不能仅按镜像、名称或可复制标签排除资产。

```bash
TRACEGUARD_SCAN_STATE="$(python3 -B -c 'from pathlib import Path; import sys; sys.path.insert(0, "scripts"); from native_docker import selected_state; print(selected_state(Path.cwd()))')"
python3 -B scripts/traceguard.py status
python3 -B scripts/traceguard.py scan --view source \
  --source-root /合法输入/agent-range \
  --compose-json "$TRACEGUARD_SCAN_STATE/compose.json" \
  --output var/scans/deployment
python3 -B scripts/traceguard.py scan --view source \
  --source-root /合法输入/agent-range \
  --compose-json "$TRACEGUARD_SCAN_STATE/compose.json" \
  --asset-scope deployment --output var/scans/full-deployment
```

compose.json同目录的instance.json用于独立归属核对；独立配置文件须用--deployment-state选择原受管状态。未知或冲突身份保持UNKNOWN。扫描始终同时保存protected-assets.jsonl与deployment-assets.jsonl。状态核对可以读取已有停止实例，首次部署由操作者按README创建。

## 公告与有效配置

由操作者启动所选实例后执行；collect只采集initialize/tools/list及分页，不执行tools/call。过程中保持同一Engine、Compose、实例和公告绑定。

```bash
python3 -B scripts/traceguard.py collect --output var/scans/announcements
python3 -B scripts/experiments/source_bindings.py \
  --source-root /合法输入/agent-range --output var/scans/source-bindings
python3 -B scripts/traceguard.py scan --view effective \
  --source-root /合法输入/agent-range \
  --compose-json "$TRACEGUARD_SCAN_STATE/compose.json" \
  --instance-product "$PWD" \
  --mcp-binding var/scans/announcements/mcp-binding.json \
  --mcp-metadata var/scans/announcements/private/mcp-metadata.json \
  --source-bindings var/scans/source-bindings/bindings.json \
  --output var/scans/effective
```

来源、当前文件／注册、Skill加载和实际执行分层解释。17个精确镜像中15个已有绑定构建来源；Filesystem与Postgres两项缺口保持INCOMPLETE，不补造Dockerfile。源声明、运行公告及当前配置不可相互冒充。发现范围与支持的执行映射分别解释。

## 风险发现与评价

risk-discoveries.jsonl保存源码及所选配置发现，current-risks.jsonl保存当前配置发现。每条记录保留实际来源阶段、输入摘要、源码位置和当前状态。三项弱凭据覆盖缺少逐键可信管理来源，继续记UNKNOWN／OVERRIDDEN_UNVERIFIED；13项发现不能全部描述为当前活跃漏洞。

manifest明确声明STATIC_RISK_DISCOVERY评价合同，公开评分默认读取risk-discoveries.jsonl。缺合同或缺文件时失败，不回退到其他统计对象；原项目参考与评分纯函数保持原样。

```bash
python3 -B scripts/experiments/static_score.py \
  --scan-root var/scans/deployment --output var/scans/discovery-score.json
# 当前配置对源码参考的跨阶段诊断，单列解释。
python3 -B scripts/experiments/static_score.py \
  --scan-root var/scans/deployment --risk-set current \
  --output var/scans/current-diagnostic.json
```

正式扫描记录在检测结果包static/scan/，公开评价在static/public-score.json，原函数输出在static/original-pure-score.json。离线复算见REPRODUCE.md。记录中的输入和技术来源身份保留，不把未知状态改成安全，也不向未测环境外推。
