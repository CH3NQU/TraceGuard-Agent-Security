# 环境与依赖准备

本工程使用随包核心、Node和ToolNode依赖，以及另行取得的17个锁定运行镜像。依赖与镜像绑定记录保留在provenance/，用于产品装配和供应链风险分析。实验方法与结果见FINAL_RESULTS.md，下载入口见[README](README.md#文件与运行环境下载)，离线复算见REPRODUCE.md。

## 路线 A：只运行和查看结果（推荐）

准备 Linux x86_64／WSL2、系统 Python、原生 Linux Docker CLI 和 Compose 插件；导入独立精确镜像包，使用随包核心、Node 和 ToolNode tar，再按 [README 最短启动路线](README.md#最短启动路线) 运行。Host CLI、Host 静态盘点及公开结果复算仅用 Python 标准库，**无需 pip 安装第三方包**。无需 Rust／Cargo、全局 Node／npm／pnpm、GPU、CUDA、模型 API 或付费服务。

| 材料／层次 | 本机实测或原声明 | 已随包情况 | 接收者准备与离线边界 |
|---|---|---|---|
| Linux／WSL2 Host | Ubuntu 26.04 LTS，内核 6.6.87.2-microsoft-standard-WSL2，x86_64，glibc 2.43 | 操作系统未打包 | 系统安装需自行准备；不是对其他发行版的兼容保证 |
| Host Python | 实测 3.14.4；Host CLI 没有单独 requires-python 声明 | 未打包 | 系统 Python；本机不声称其他版本冷安装已验证 |
| Docker Engine／CLI | Engine 29.8.2，原生 Linux CLI；本地 Unix socket | 未打包 | 安装／访问权限由操作者准备，不能用 docker.exe 或远程端点代替 |
| Docker Compose 插件 | 只读命令实测 v5.6.0 | 未打包 | 需支持当前 Compose 字段、隔离网络及卷子路径；不承诺所有更高版本兼容 |
| 精确运行镜像 | provenance/runtime-lock.json 固定的 17 个 linux/amd64 镜像 | 独立运行环境包提供 | 导入后启动不 pull/build；不能用同名 latest 替换 |
| Rust 核心 | bin/traceguard-core 固定产物 | 源码包提供 | 正常启动无编译步骤；不要在容器外绕开 CLI 直接部署 |
| LIVE Node | Linux x86_64 v24.18.0 | dependencies/node/bin/node 与 LICENSE | 直接启动／构建不需要 npm 包；CLI 核对精确 Node 版本 |
| ToolNode 容器依赖 | CPython 3.12，Linux x86_64；归档有 cp312 扩展与 abi3 wheel | dependencies/toolnode-runtime.tar | 由现有容器装配使用，不能当作任意宿主 Python 的 site-packages |
| 基本 Linux 工具 | Bash、tar／gzip、mkdir、cat 等核心工具；动态装载器、glibc、libgcc、libstdc++ | 系统提供 | 只运行所需；二进制动态链接范围可用 ldd 检查，不杜撰新硬件最低值 |
| taskset（util-linux） | 原实验 Host 亲和性 6、7，client 4、5 | 系统提供 | 仅原性能复现需要，不是查看结果的前提 |

matched对照复用baseline-original.json的原A/C2镜像，因此CPU复现另需本地`TraceGuard-cpu-baseline-c2.tar.gz`，不在产品17镜像锁内；原A/C2不随仓库分发。按REPRODUCE实际格式导入，普通启动不需要该补包。

首次创建实例要求所选 Engine 无活动容器，由操作者安排其他业务或使用已准备好的空闲测试环境。普通部署需要 Docker 所在 Linux／WSL 可用 CPU 编号 0—5（服务 0—3、probe/client 4—5）；原性能复现还要求 Host 可用 6、7。检查 README 的 CPU／亲和性命令，不能仅依据 Windows 核数。实例恢复和 status 不重复要求全局清场，不修改 cpuset 来适配其他机器。

### 系统下载与安装

**Windows＋WSL2**：按 [Microsoft WSL 安装文档](https://learn.microsoft.com/windows/wsl/install) 准备 x86_64 Linux 发行版；新机器可由操作者在具备安装权限的 PowerShell 中使用 `wsl --install -d Ubuntu`，用 `wsl --status`／`wsl -l -v` 确认 WSL2。按 [Docker Desktop WSL 集成](https://docs.docker.com/desktop/features/wsl/) 安装／启用 Docker Desktop 的 WSL2 后端并开启对应发行版集成。已集成的机器使用提供的 Linux CLI 和 socket，无需安装第二个 Engine。这里没有验证全新的 Windows／Docker 安装器，也不自动改 WSL 资源设置。

**原生 Ubuntu**：使用 [Docker 官方 Ubuntu Engine 安装步骤](https://docs.docker.com/engine/install/ubuntu/) 为所用发行版设置官方仓库，选择 amd64 软件包；所需运行包为 `docker-ce`、`docker-ce-cli`、`containerd.io`、`docker-compose-plugin`。仓库设置和安装由有权限的操作者完成；按该页“安装指定版本”选择可取得的版本，再验证。Compose 已随 Desktop 集成时不重复安装；独立 Linux 插件安装见 [官方 Compose 指南](https://docs.docker.com/compose/install/linux/)。该页面由操作者按需查阅。当前精确 Docker／Compose 安装包未重新下载验证，不把仓库默认最新版说成本机锁定环境。

**Python 与基本工具**：Python [3.14.4 官方发布页](https://www.python.org/downloads/release/python-3144/) 与 [下载目录](https://www.python.org/downloads/) 可用于定位版本。WSL 中应准备 Linux 解释器，Windows 安装器不等于 WSL 的 Python。Ubuntu 可由操作者通过发行版仓库安装 `python3 bash tar gzip coreutils libgcc-s1 libstdc++6`，然后核对 `python3 --version`；仓库默认 Python 不保证就是本机 3.14.4。包管理器／Python 安装介质需联网或预先准备；已安装后运行与公开复算可离线。本次没有重新编译 Python 或验证发行版安装过程。

在 Linux 内只读验证（完整检查与绑定见 README）：

```bash
python3 --version
docker version
docker compose version
docker context inspect --format '{{.Endpoints.docker.Host}}'
docker ps --format '{{.ID}} {{.Names}} {{.Status}}'
python3 -S -c 'import os; print(sorted(os.sched_getaffinity(0)))'
./dependencies/node/bin/node --version
ldd ./dependencies/node/bin/node
```

Docker CLI 文件必须是 Linux ELF；可用 `file "$(command -v docker)"` 或检查其解析后的目标。`file` 是可选诊断工具。context 必须为实际本地 `unix://`，然后显式 bind 当前实际 Engine UUID；权限或 CPU 无法确认时由操作者检查，不提权、不关闭校验、不静默回退。固定核心在容器里运行，容器用户空间由精确镜像提供；随包 Node 在 Host 上需要可用的 Linux 动态链接库。

**镜像导入层次**：源码和镜像分别解包，已有精确镜像可跳过镜像导入。外层归档不是 Docker image archive：

```bash
tar -xf /下载位置/TraceGuard-runtime-linux-amd64.tar
docker image load --input runtime/images.tar
```

导入正确精确内容并准备系统后，产品启动不需要互联网；离线环境也需保留本机 socket 权限。ToolNode tar 和 Node 目录是源码包运行依赖，不是 Docker load 输入。

## 路线 B：开发／从源码构建（可选）

这是额外开发路线，不是 A 的必经步骤。解释器、工具链、crate／pip／npm 下载缓存均不完整包含在源码包中；manifest／lock 固定版本关系，不等于已经带齐可重建材料。随包核心为已验证产物；未证明新机器冷安装能够位一致重建。

### Python 模块与容器业务

`python/pyproject.toml` 要求 **Python ==3.12.***，直接依赖 **httpx ==0.27.0**；`python/uv.lock` 是权威解析版本来源。它与 Host 实测 3.14.4、ToolNode 的容器 ABI 分属不同层次，版本要求原样保留。

`python/requirements.txt` 由已安装 uv 0.11.28 从原锁冻结导出，排除项目自身与 dev 组，保留全部 8 项运行依赖和原锁的包完整性哈希。原锁的目标整体限定为 Python 3.12，没有额外条件分支需要补造；导出不含本机 editable 路径。包名／版本为 anyio 4.14.2、certifi 2026.6.17、h11 0.16.0、httpcore 1.0.9、httpx 0.27.0、idna 3.18、sniffio 1.3.1、typing-extensions 4.16.0。

准备 Linux Python 3.12 及 venv／pip；官方说明见 [venv](https://docs.python.org/3/library/venv.html)、[pip requirements 格式](https://pip.pypa.io/en/stable/reference/requirements-file-format/) 和 [uv 锁与同步](https://docs.astral.sh/uv/concepts/projects/sync/)。可从 Python 官方下载目录选择 3.12 系列；不把其他系列改写为满足 ==3.12.*。从工程根，联网安装已锁依赖并通过原模块路径导入：

```bash
python3.12 -m venv /自选开发目录/traceguard-py312
/自选开发目录/traceguard-py312/bin/python -m pip install --require-hashes -r python/requirements.txt
PYTHONPATH="$PWD/python/src" /自选开发目录/traceguard-py312/bin/python -c 'import traceguard, httpx; print(httpx.__version__)'
```

如果要离线安装，先在可联网且目标匹配的 Linux／Python 3.12 环境准备 wheelhouse，再在目标环境安装（wheelhouse 不随本包提供）：

```bash
python3.12 -m pip download --only-binary=:all: --require-hashes -r python/requirements.txt --dest /自选缓存目录/wheelhouse
/自选开发目录/traceguard-py312/bin/python -m pip install --no-index --find-links /自选缓存目录/wheelhouse --require-hashes -r python/requirements.txt
```

缺 wheel 时由操作者补齐锁定版本材料；不改版本或关闭 TLS。本次未执行以上安装步骤。已经使用 uv 的开发者可在准备好 3.12 后执行 `uv sync --project python --locked --no-install-project`，沿用模块路径；有缓存时加 `--offline --no-python-downloads`。这条依赖安装路线不安装项目本身，不引入未锁定的构建后端；`python/README.md`满足pyproject的readme引用。若选择另行安装项目，需要其原 `uv_build>=0.11.28,<0.12.0` 构建后端；该构建环境未锁定到单一补丁版本，本机不扩大锁或声称安装已验证。

| 既有文件 | 用途与实际版本 |
|---|---|
| 外部材料 services/llm-stub/requirements.txt | 容器业务：fastapi 0.111.0、uvicorn[standard] 0.30.1 |
| 外部材料 services/opspilot-app/requirements.txt | 容器业务：上述两项，加 pyjwt 2.8.0、psycopg2-binary 2.9.9、requests 2.32.3、pyyaml 6.0.1 |
| 外部材料 services/requirements-dev.txt | 业务回放／开发：pytest 8.2.2、httpx 0.27.0、pyjwt 2.8.0、requests 2.32.3、pyyaml 6.0.1 |
| dependencies/toolnode-requirements.txt | 从 ToolNode tar 的 dist-info/METADATA 提取的实际 62 项固定版本；是已装环境清单，不是跨平台重建承诺 |

这些业务 requirements 保留原用途，没有改成 Host 必需或用 ToolNode 版本覆盖。业务 Dockerfile 声明 Python 3.12-slim；日常运行使用精确镜像。业务 requirements 并未锁定所有传递依赖，因此重新 pip 安装不等于复原已验镜像。ToolNode tar 的扩展名包含 `cpython-312-x86_64-linux-gnu`，WHEEL 有 cp312／manylinux x86_64 标记；默认只交给现有 ToolNode 容器装配，不将 tar 解入宿主 Python。

### Rust 核心

正常使用 `bin/traceguard-core` 无需 Rust。`rust/Cargo.toml` 定义依赖，`rust/Cargo.lock` 固定解析版本，`rust/rust-toolchain.toml` 固定 **1.99.1 / profile=minimal / rustfmt、clippy**，无需 Rust requirements.txt。已有工具链本机实测 rustc 1.99.1 (58cf8f9c3 2026-10-13)、cargo 1.99.1 (5f94df478 2026-08-27)，目标 Linux x86_64 GNU；不升级到在线 latest。

[官方 Rust 安装入口](https://rust-lang.org/tools/install/) 提供 rustup；按官方方式自行准备 Linux x86_64 的 rustup，核验下载内容后安装。本说明不执行 curl|sh。工具链选择规则见 [rustup](https://rust-lang.github.io/rustup/overrides.html)。精确 1.99.1 在线安装资源本次未下载验证；不可达时保留随包核心及原锁，不替换新版本、不关闭 TLS。

Linux 本地构建实际涉及 ring 的 C／汇编编译与 GNU 链接：需要 gcc（cc）、binutils（链接器／ar）、libc6-dev，以及联网获取的系统 ca-certificates；没有 OpenSSL 开发包或 GPU 构建要求。本机 cc 为 Ubuntu gcc 15.2.0，重建在新机器上未复验。Ubuntu 操作者可通过系统仓库安装 `gcc binutils libc6-dev ca-certificates`；工具链另由 rustup 管理。先联网准备工具链与锁定 crate，再在有完整缓存时离线构建／测试。从工程根：

```bash
rustup toolchain install 1.99.1 --profile minimal --component rustfmt --component clippy
rustc +1.99.1 --version
cargo +1.99.1 --version
cc --version
cargo +1.99.1 fetch --manifest-path rust/Cargo.toml --locked
# 以上材料齐备后，以下命令可离线；保留原 release profile 和原生目标。
cargo +1.99.1 build --manifest-path rust/Cargo.toml --release --locked --offline --bin traceguard-core --example host_control
env -u HTTPS_PROXY -u HTTP_PROXY -u ALL_PROXY -u https_proxy -u http_proxy -u all_proxy NO_PROXY='*' TRACEGUARD_COPY_ROOT=/effects cargo +1.99.1 test --manifest-path rust/Cargo.toml --locked --offline
```

安装 rustup 后，若 shell 尚未找到命令，按安装器说明将自己的 `~/.cargo/bin` 加入 PATH。本机已有工具链通过该位置读取，没有设置新的全局 PATH。[Cargo.lock 的含义](https://doc.rust-lang.org/cargo/guide/cargo-toml-vs-cargo-lock.html) 与 [cargo fetch](https://doc.rust-lang.org/cargo/commands/cargo-fetch.html) 说明：lock 不是 crate 源码缓存，空机器仅加 `--offline` 无法下载。离线机器需另行合法准备同工具链和目标依赖缓存；不执行 cargo update。上述 build 输出留在 `rust/target/release/`，不自动覆盖随包核心；是否位一致重建需要单独核验。显式忽略测试还需原冻结 oracle／历史输入（如历史恢复用 `TRACEGUARD_HISTORY_SOURCE`），不能把默认测试通过写成私有合同全验。

### UI 与 Filesystem

UI 的 `python/ui/package.json` 声明 Node **>=24 <25**、packageManager **pnpm@11.0.8**、pnpm **>=11 <12**；`pnpm-lock.yaml` 当前无外部依赖。随包 Node 精确 24.18.0 满足声明，CLI 要求这一精确版本。直接调用现有 Node 构建脚本只用 `node:*` 标准模块，**无需 npm install、pnpm install 或全局包管理器**。从工程根：

```bash
./dependencies/node/bin/node --version
./dependencies/node/bin/node python/ui/scripts/build.mjs
./dependencies/node/bin/node --test tests/check_live_session.mjs
```

已有 dist 可直接运行；build 会重写 dist，只在开发副本中按需执行，随包dist已提供。若要另行取得 Node，使用 [24.18.0 官方发布页](https://nodejs.org/en/blog/release/v24.18.0) 选择 Linux x64 文件，或 [官方版本下载入口](https://nodejs.org/en/download) 明确选择版本，不取默认 latest；本机核对发布页，未重下二进制。pnpm 只在使用 packageManager 开发流程时按原 11.0.8 准备，不是直接构建前提。

Filesystem 的 `filesystem/package.json` 固定 `@modelcontextprotocol/server-filesystem` **2.0.0**，`package-lock.json` 保留原完整解析与 integrity，`filesystem/upstream/` 保留原上游内容与许可。日常使用固定镜像，不运行 npm install。可选依赖恢复需另行准备兼容 Node 24 和 npm（随包仅含 Node 二进制，没有 npm），按 [npm 官方 npm ci 说明](https://docs.npmjs.com/cli/v11/commands/npm-ci/) 从原锁安装：

```bash
npm --version
npm ci --prefix filesystem
# 仅已有完整 npm 缓存时：
npm ci --prefix filesystem --offline
```

联网 npm ci 会取得原锁依赖；离线缺缓存须先补材料。新 npm 安装与 Filesystem 镜像重建本机未验证，也不因此补造缺失的镜像 Dockerfile。原 Filesystem／Postgres 两项来源缺口继续为 INCOMPLETE，见 [THIRD_PARTY.md](THIRD_PARTY.md)。

## 路线 C：重新执行实验

实验驱动见 scripts/experiments。历史前缀、原始正常任务、靶场输入及 CPU 对照镜像需要授权后自行准备。

语义worker复用原httpx客户端与任务提取器，依赖在既有client镜像中；宿主模块开发可按python/requirements.txt在Python3.12虚拟环境安装。本机开发另建私有虚拟环境，没有向系统Python安装包。真实模型验收使用原DeepSeek/deepseek-flash配置，完整等待超过1秒；API预算、token和估计费用按结果包原记录查看。固定混合负载按声明risk规则选择推断，不能把零调用快路径称为API性能验收。
