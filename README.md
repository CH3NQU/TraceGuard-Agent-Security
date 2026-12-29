# TraceGuard 溯盾

**面向 AI Agent 的多层风险检测与执行前防护系统**  
2026 年第五届中国研究生网络安全创新大赛 · 揭榜赛题 2 · 全国三等奖

客服账号可以读 A 和 B，但当前工单只批准 A。若智能体一次要读两份，检查账号权限会漏掉 B。TraceGuard 在调用到达工具之前，逐个核对本次任务批准的对象，再把决定和实际派发记录关联起来。

[国赛源码](final/) · [实验方法与结果](final/FINAL_RESULTS.md) · [赛题](competition/problem.md) · [环境说明](final/ENVIRONMENT.md)

> 本仓库为个人竞赛归档，包含 AI 辅助完成的代码、合成测试和第三方依赖。限授权环境使用。公开或转发前请核对[来源与分发范围](final/SOURCE_RIGHTS.md)，尤其是官方靶场。请勿上传真实客户数据和模型密钥。

## 仓库结构

| 目录 | 内容 |
|---|---|
| [final](final/) | 唯一的工程目录。Rust 核心、Python 模块、[控制台](final/python/ui/)、部署配置和测试都在这里 |
| [competition](competition/) | 赛题摘要、授权输入说明和演示采集脚本 |
| [bundles](bundles/) | 供 prepare.py 还原的两个压缩依赖 |

安装依赖和运行 `bash check-final.sh` 时在仓库根目录操作。执行 `scripts/traceguard.py` 前先进入 `final/`。

## 一次批量请求怎样被拦住

两组请求都调用 `read_multiple_files`，参数均为 A 和 B。只改变业务侧给本次任务的授权。下表是决赛演示记录，入站次数取本次调用前后差值。

| 任务授权 | 请求对象 | 接口结果 | 文件工具入站增量 |
|---|---|---|---|
| [A、B](final/展示/A组.json) | A、B | 200，工具已响应 | +1 |
| [仅 A](final/展示/B组.json) | A、B | 403，整批未派发 | 0 |

终端返回 403 只能说明客户端收到了拒绝。项目还核对执行账本和接收端入站记录。并发时应按请求标识核对，避免被其他调用干扰。

## 代码阅读顺序

| 问题 | 实现 |
|---|---|
| 上线前，技能声明、工具注册和实际配置是否一致？ | [静态盘点](final/scripts/static_inventory.py) · [扫描范围](final/STATIC_SCAN.md) |
| 身份和任务授权来自哪里？ | [Gateway](final/rust/src/gateway.rs) · [可信 Host](final/adapters/trusted_host.py) |
| 一次读多个文件，怎样拆分授权对象？ | [文件操作映射](final/rust/src/filesystem_mapping.rs) · [动作、对象、目标](final/rust/src/relations.rs) |
| 谁在转发前做决定？ | [Collector](final/rust/src/collector.rs) · [权限策略](final/rust/src/policy.rs) |
| 换任务后如何识别原先读取的客户字段？ | [来源范围与匹配](final/rust/src/security.rs) · [账本索引](final/rust/src/ledger.rs) |
| 哪些限制交给模型？ | [约束提取](final/python/src/traceguard/semantic_worker.py) · [语义复核](final/rust/src/semantic_bridge.rs) |
| 工具链之外如何检查直接提交的代码和上传文件？ | [Langflow 接口校验](final/rust/src/langflow_validation.rs) |

受控入口内，业务系统提供可信授权，模型按需从任务原文提取限制。模型无权新增授权。复用已核实的限制时，程序仍检查实际请求和当前权限。跨任务检查限同一应用、同一用户及已支持的字段和目标。新工具需要映射参数、接入可信身份和授权，并验证真实效果。

## 不启动 Docker 也能做的检查

建议在 Linux x86_64 或 WSL2 的 Linux 文件系统中克隆。以下命令用 CPython 3.12 运行离线检查。首次安装 Python 包需要依赖缓存或网络，检查本身无需真实模型凭据。

```bash
# 先克隆仓库并进入根目录
python3.12 -m venv .venv
.venv/bin/python -m pip install --require-hashes -r requirements.txt
bash check-final.sh
```

脚本先运行 [prepare.py](prepare.py)，解压并校验仓库内的 Linux Node 和 ToolNode 依赖，再执行 13 个检查脚本，覆盖可信上下文、文件访问、装配、静态分析、语义提取替身和 CPU 对照配置等。单独恢复依赖可运行 `python3.12 prepare.py`。已存在且内容不同的文件不会被覆盖。

- [requirements.txt](requirements.txt) 引用决赛版 Python 锁定依赖。Host CLI 只使用标准库。开发环境配置和锁文件位于 [final/python](final/python/)。
- Rust 版本见 [rust-toolchain.toml](final/rust/rust-toolchain.toml)，源码和 Cargo.lock 在 [final/rust](final/rust/)。已附决赛核心，通常不必重新编译。
- Linux Node 24.18.0 及 [ToolNode 依赖清单](final/dependencies/toolnode-requirements.txt) 与宿主机的 Python 环境分开。

## Docker 运行包与启动

使用 [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) 或 [Docker Desktop WSL 集成](https://docs.docker.com/desktop/features/wsl/)。要求 Linux CLI、本地 Unix socket 和 Compose。首次建实例使用空闲测试 Engine。普通配置需可用 CPU 0–5，原性能实验还用到 6、7。请勿为演示停止其他项目。

本仓库不提供个人网盘地址或镜像访问凭据。请从授权来源取得原始运行包。外层文件名为 `TraceGuard-runtime-linux-amd64.tar`，其中的 `runtime/images.tar` 包含 [17 个锁定镜像](final/provenance/runtime-lock.json)。公开基础镜像单独拉取无法替代整个运行包。

将外层文件放入 Linux 用户的 Downloads 目录，或修改下面的路径。在仓库根目录执行：

```bash
set -e
.venv/bin/python prepare.py
archive="$HOME/Downloads/TraceGuard-runtime-linux-amd64.tar"
echo "6d8cd0591151b041d40c07347204c59410fbcb3ad7f063cc52278e45cd2f0858  $archive" | sha256sum -c -
tar -xf "$archive" runtime/images.tar
docker image load --input runtime/images.tar
cd final
unset TRACEGUARD_STATE_DIR TRACEGUARD_SEMANTIC_MODE TRACEGUARD_SEMANTIC_KEY_FILE TRACEGUARD_TRUSTED_TRANSFER_TARGETS
python3 -B scripts/traceguard.py select --state-dir "$PWD/.local/my-instance"
cli="$(command -v docker)"
ep="$("$cli" context inspect --format '{{.Endpoints.docker.Host}}')"
case "$ep" in unix://*) ;; *) echo '需要本地 Unix socket' >&2; exit 1;; esac
engine="$("$cli" --host "$ep" info --format '{{.ID}}')"
python3 -B scripts/traceguard.py bind --docker-cli "$cli" --socket "${ep#unix://}" --engine-id "$engine"
python3 -B scripts/traceguard.py preflight
python3 -B scripts/traceguard.py up
python3 -B scripts/traceguard.py status
python3 -B scripts/traceguard.py live --port 15421
```

打开 [本机 LIVE](http://127.0.0.1:15421/)。默认本地判定无需 API 密钥。结束时按 Ctrl+C，再在 final 目录执行 `python3 -B scripts/traceguard.py stop`。详细操作见[国赛使用说明](final/README.md)。其中的旧 ZIP 安装步骤仅适用于原交付件，Git 用户按本页操作即可。

## 靶场与实验边界

见[赛题摘要与输入说明](competition/problem.md)。需要原始靶场时，将[扫描说明](final/STATIC_SCAN.md)中的路径替换为授权输入的绝对路径。

| 决赛实验 | 样本与观察 |
|---|---|
| 静态检查 | 32 项资产正例匹配，57 项风险参考中检出 13 项正例，44 项负例无误报 |
| 固定回放，本地判定 | 80 项攻击全部检出，5,120 项正常任务无误报。169 次关联请求中拒绝 135 次，另外 34 次正常返回 |
| 执行验证 | 被拒请求派发数为 0。另测 9 项真实工具调用与 29 项变体，均符合预期 |
| 性能 | 固定回放完整任务 P95 为 20.316 ms。30 RPS 的 12 对 CPU 对照中，完整部署平均净增 4.839 个单核百分点，防护组件口径为 6.996 |
| 模型增强 | 独立实验两次完整调用约 3.57 s 和 2.17 s，包含模型等待 |

以上为[决赛记录](final/FINAL_RESULTS.md)，不代表任意模型自主规划时的检出率。CI 式离线检查不会重跑靶场。原始逐案结果包、真实密钥及 CPU 对照所需的独立 A/C2 基线镜像不随仓库分发，当前无法仅凭仓库复现原 CPU 数字。[复算说明](final/REPRODUCE.md)

## 版本说明

`final/` 以答辩工作区的 2026.10.22.10 核心为准。装配使用与源码清单校验值吻合的原版镜像采集脚本。另存的[演示版采集脚本](competition/mirror_incremental_demo.py)多同步一份执行账本，仅供比较。

本版本使用路径脱敏后重新构建的二进制文件和去除属主信息的依赖归档。展示数据中的实例及请求标识已替换。正式指标沿用决赛记录，不能当作脱敏后重新测量的结果。
