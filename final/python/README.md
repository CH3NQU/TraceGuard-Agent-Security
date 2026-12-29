# TraceGuard Python 模块

此目录是可选开发／独立运行模块。`pyproject.toml` 要求 Python ==3.12.*，直接依赖 httpx==0.27.0；`uv.lock` 为权威解析版本来源，`requirements.txt` 只是其冻结导出。

Host CLI 的最短启动和公开结果复算使用标准库，不需要安装本模块。优先在独立 Python 3.12 虚拟环境安装已锁依赖，再通过 `PYTHONPATH` 指向本目录的 `src/`。命令、构建后端限制与离线缓存范围见 [工程环境说明](../ENVIRONMENT.md)，运行与镜像入口见 [工程 README](../README.md)。项目安装／新机器重建未在本次说明修订中执行。
