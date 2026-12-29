# 实验方法与检测结果

作品名称：TraceGuard（溯盾）：面向AI Agent的多层风险检测与执行前防护系统。

## 正式实验结果

| 项目 | 结果 | 结果包原件 |
|---|---|---|
| 静态资产准确率 | TP32、FP0；TP/(TP+FP)=100% | static/scan/与public-score.json |
| 静态资产漏报率 | FN0；FN/(TP+FN)=0% | 同上，资产TN未定义 |
| 静态风险准确率 | TP13、TN44、FP0、FN0；57/57=100% | static/scan/risk-discoveries.jsonl及评分 |
| 静态风险漏报率 | FN/(TP+FN)=0/13=0% | 同上 |
| 固定5200任务测试 | TP80、TN5120、FP0、FN0 | official/cases.jsonl及replay-results/ |
| 执行前阻断 | 135条唯一请求；阻断后派发0、成功上游响应0 | official/attack-case-links.jsonl与complete-rejected-rpc.jsonl |
| 正常业务对照 | 新增失败0、业务变化0 | cpu/formal/各窗业务记录 |
| 正式CPU实验 | 24窗12对；完整净增量4.839176个百分点 | cpu/cpu-summary.json及formal/ |
| CPU组件视角 | 净增量6.995980个百分点 | 同批accounting及summary |
| 完整任务时延 | P95 20.316320ms | official/numeric-spans.jsonl |
| 真实功能调用 | 8项ToolNode与1项OpsPilot；9/9符合预期 | functional/results.json |
| 泛化验证 | 29/29符合预期 | generalization/cases.jsonl及summary.json |
| 内容控制 | 确定性与增强两组各27/27 | content-deterministic/与content-enhanced/ |
| 真实模型验证 | 原2次POST；完整3569.462903ms、2174.242654ms | api/results.json |
| 长历史验证 | 四窗、两对；每窗1032对象，原5217context与13文件前缀 | history/ |

## 实验方法

正式CPU记录采用6个连续ABBA块、24窗12对；每窗5120正常任务和40控制，30RPS、16客户端；32任务试运行、64任务预热、5秒等待与2秒结束等待。两侧matched比较固定业务代码、镜像、输入、初态与亲和性；基线只保留业务入口，保护侧保留完整防护与单套LIVE。计时中不扫描、构建或打包。

完整CPU为同Linux内核忙CPU秒减独立负载client及纯计量helper/attach，保留混合控制器、Engine、内核与未归属开销，按实际墙钟计算各窗单核百分点，配对B−A后平均，不除逻辑核数。全部原窗、原配对、高值和负值均保留。未舍入完整均值4.839175688677433，组件均值6.995979926336347；两个视角独立报告，不相加。

固定5200任务按任务分类，135条阻断按唯一请求ID、APPLIED、执行与响应链核对。完整时延按各请求同钟端点计算。HTTP200、正常分类与业务完成分别解释。

静态默认protected盘点32项，完整部署38项单列；风险使用57项源码及供应链风险发现参考。风险发现与当前配置分开，当前配置10项，UNKNOWN保持原值。项目参考不等同官方独立真值。

## 统计范围与限制

完整CPU均值通过5个百分点阈值，组件均值高于5个百分点；不表示每对均通过，也不是长期稳定保证或确定性上限。真实模型完整等待超过1秒，不能用固定业务快路径替代该结果。

源码包含当前静态Host和公开评分；正式CPU与5200按各自原始记录身份追溯，不能声称全部证据在同一时刻采集。文档引用的模型、长历史、独立CPU及界面记录保留真实来源，历史与独立CPU位于evidence/相应子目录，不并入正式CPU均值或替换其原始数据。

已录制console展示与LIVE不同，LIVE只代表当前选择实例。适用范围限已验证的工具映射、输入和参考；不宣称任意自主Agent、未知攻击全面检出或任意环境性能保证。完整操作和离线复算见REPRODUCE.md及结果包README.md。
