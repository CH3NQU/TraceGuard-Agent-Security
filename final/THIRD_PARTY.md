# 第三方来源

- Node.js v24.18.0 Linux x86_64：dependencies/node/LICENSE 保留上游完整许可及所列依赖声明。
- ToolNode/LangGraph Python 离线运行依赖：dependencies/toolnode-runtime.tar 保留原包内容及 dist-info 中的 LICENSE/METADATA；已规范归档路径、属主及时间戳，第三方文件字节不变，映射见 provenance/runtime-lock.json。
- Rust crates：rust/Cargo.lock 固定版本；本机固定工具链以已有离线缓存构建，公开版二进制经路径映射后重编译。附带可定位的依赖许可原件位于 provenance/licenses/rust，不代表在任意工具链上保证位一致重建。
- 官方测试业务与 Filesystem：官方测试业务需外部准备，filesystem/upstream/ 保留交付原件及可用的上游来源；不存在的再分发许可不予虚构。完整官方输入合同见 README。
- 镜像：精确内容及已核对的构建来源在 provenance/runtime-lock.json、image-sources.json。镜像 tar 不含 BuildKit 历史、卷或运行凭据；原 BuildKit 保留。

- HTML5命名字符引用表：rust/src/html_entities.rs由本机CPython 3.14标准库html.entities.html5排序导出（2231条），仅编译为常量，无新增运行依赖。上游Lib/html/entities.py，PSF License Version 2原件保留在provenance/licenses/python/LICENSE；安全解释中的数字引用拒绝无效标量及不允许控制符，不执行HTML。
