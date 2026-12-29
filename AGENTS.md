# TraceGuard 仓库协作规范

## Canonical development environment

- TraceGuard 是 WSL2 Ubuntu 项目；canonical repository 为 `~/code/traceguard`，canonical worktree root 为 `~/code/traceguard-worktrees/`。
- 所有实现、测试、Shell 命令和 Git worktree 必须位于 `/home/...` 的 Linux-native 文件系统；不得使用通过 `/mnt/c` 挂载的 Windows-native Codex worktree 进行实现或测试。
- Codex App、VS Code 等 Windows 应用可以作为 UI 客户端，但仓库命令和项目工具链必须在 WSL 中运行。
- 使用 WSL-native Git、Bash、Python、`uv`、Node.js、pnpm 和 Docker tooling；存在 Linux-native 工具时不得混用 Windows binary。诊断命令缺失前先执行 `command -v <tool>`。
- 项目固定使用 Python 3.12 和 `uv`；前端固定使用 Node.js 24 和 pnpm 11。
- 仓库中的 Shell 脚本必须保持 LF 行尾。

## 权威资料

- 赛题摘要和本地输入说明保存在 `competition/`，仅在授权范围内使用。
- 官方 AgentRange 本地副本位于 `competition/agent-range/`，不得修改其中任何文件。
- 靶场接入应通过 TraceGuard 自有代码、Docker Compose Overlay、代理、Hook 或 Sidecar 完成。

## 工程规则

- 按里程碑推进，不一次性建设完整系统。
- 检测逻辑不得使用场景名称、`instance_id`、隐藏标签或官方语料中的固定答案。
- 实时检测路径必须本地运行、可解释，并且不依赖外部大模型 API。
- 每项实现都应先写测试或同步补齐测试，并记录精确的验证命令。
- 未经可复现实测，不得宣称准确率、延迟、CPU 或内存指标。
- 不得提交密钥、生成流量、模型权重、`.env` 文件或复制的官方靶场。
- 保留用户已有修改；提交应小而清晰，便于独立审查。

## 实现前必读

1. `README.md`
2. `final/README.md`
3. `final/ENVIRONMENT.md`

# One-Shot Competition Engineering Policy

This repository is a **single-user, local, competition-only prototype**.

It is developed and executed on the owner's personal WSL machine, stored in a private Git repository, and evaluated against a controlled competition testbed.

It is **not** a production SaaS, multi-tenant service, reusable framework, long-lived platform, or post-competition maintained product.

This policy overrides generic production-hardening instincts when they are not directly required by the current competition functionality or evaluation criteria.

## Primary Rule

Implement the **smallest code that makes the current competition capability correct and testable**.

Do not implement defensive engineering for hypothetical deployment, maintenance, hostile local users, future integrations, or post-competition reuse.

Every additional guard, abstraction, validation layer, integrity mechanism, recovery mechanism, or compatibility layer must answer:

> Which concrete current competition failure does this prevent?

If there is no concrete answer based on the current testbed, current accepted design, or explicit competition requirement:

**do not add it.**

## Explicitly Avoid by Default

Do not add the following unless directly required for a demonstrated current competition behavior:

* redundant SHA-256/checksum validation;
* artifact sealing;
* integrity receipts;
* truth-lock receipts;
* repeated snapshot digests;
* cryptographic signatures;
* filesystem tamper detection;
* repeated provenance hashes;
* create-only filesystem protocols;
* `fsync` hardening;
* permission/chmod hardening;
* lock files;
* file locking;
* atomic-write machinery where a normal write is sufficient;
* crash-recovery protocols;
* rollback machinery;
* transaction-like file operations;
* retry/backoff frameworks;
* speculative fallbacks;
* redundant path canonicalization and traversal defenses for repository-owned local paths;
* symlink-attack defenses for repository-owned local paths;
* hostile-local-user threat models;
* concurrent-writer defenses when execution is single-process/single-user;
* schema validation repeated at multiple trusted internal layers;
* validation of states that cannot occur through the current controlled execution path;
* generic gate frameworks;
* repeated preflight gates;
* repeated environment gates;
* repeated Git HEAD/status gates within one task;
* repeated smoke tests that duplicate focused/full tests;
* compatibility layers for old versions;
* migration infrastructure;
* plugin architectures;
* registries/factories/provider hierarchies without an immediate consumer;
* extensibility for hypothetical future backends;
* long-term maintainability infrastructure;
* post-competition upgrade paths.

## Hash Policy

Hashes are **not a default engineering requirement**.

Use a hash only when at least one of the following is true:

1. the competition explicitly requires it;
2. the current evaluator genuinely needs content identity to produce correct scoring;
3. removing it would create a demonstrated truth-leakage or scoring correctness bug.

Do not use hashes merely to defend against local file tampering, prove files were not modified by the owner, seal local artifacts, or create production-style integrity chains.

Prefer direct structured references and deterministic data flow when sufficient.

## Gate Policy

A function should not be surrounded by layers of gates merely because invalid input is theoretically possible.

Validate only at a **real current trust boundary**.

Inside TraceGuard-owned code, once data has passed the authoritative boundary validation, internal consumers should normally trust the validated representation.

Do not revalidate the same invariant at every layer.

## Error-Handling Policy

Handle errors that:

* occur in the current testbed;
* would corrupt current competition results;
* would make the current workflow unusable;
* would incorrectly turn an attack into a benign result.

Do not add recovery paths for hypothetical infrastructure failures.

A clear exception or failed evaluation is preferable to a large recovery framework.

## Security Functionality Exception

Do **not** simplify away behavior that is itself part of the competition security product.

The following remain first-class functional requirements:

* attack detection;
* authorization/permission reasoning;
* sensitive-data identification;
* runtime observation required by competition scenarios;
* trusted invocation/context identity needed for security reasoning;
* caller metadata being treated as untrusted where this affects detection correctness;
* truth isolation sufficient to prevent the detector from seeing evaluation answers;
* deterministic TP/FP/TN/FN evaluation;
* causal/data-flow relationships required to explain attack chains;
* enforcement semantics required by current competition scenarios;
* evidence required for the competition demo/report.

These are product behavior, not generic defensive hardening.

## Evaluation Harness Policy

The Evaluation Harness exists to measure TraceGuard honestly.

It does **not** need to defend against the repository owner maliciously editing local files.

Preserve:

* truth isolation from runtime detection;
* deterministic scoring;
* correct category/scope binding;
* correct TP/FP/TN/FN semantics;
* unsupported capability → honest FN where required;
* enough artifacts to reproduce and explain evaluation results.

Question and remove infrastructure whose only purpose is:

* local tamper resistance;
* cryptographic sealing;
* redundant artifact integrity verification;
* hostile filesystem defense;
* production-grade crash recovery.

## Trusted Execution Context Policy

Trusted context exists only to provide the minimum identity and causal facts required by the competition security logic.

Do not turn it into:

* an IAM platform;
* a distributed identity service;
* a ContextService mesh;
* a PKI system;
* an authorization microservice;
* a general-purpose provenance platform;
* a generic DAG engine.

Keep only fields with a concrete current consumer in Stage 2–5.

## Review Policy

Review findings are classified as:

### CORE_REQUIRED

Required by current competition behavior, demonstrated correctness, or an active security capability.

Implement/fix.

### LOCAL_HARDENING

Protects only against hostile local users, local file tampering, impossible internal states, crash recovery, concurrency not present in the current workflow, or similar production concerns.

Do not implement. Existing instances are candidates for deletion.

### FUTURE_MAINTENANCE

Exists for extensibility, migration, backwards compatibility, future backends, reusable frameworks, or post-competition maintenance.

Do not implement. Existing instances are candidates for deletion.

Reviewer severity labels do not override this policy.

A `Critical` finding that only protects against an out-of-scope production threat is still out of scope.

## Testing Policy

Tests should prove current competition behavior.

Do not preserve tests solely because they test defensive behavior that this policy intentionally removes.

When hardening code is intentionally removed:

* remove or simplify the corresponding hardening tests;
* retain behavior tests for actual competition requirements.

Do not increase test count as a goal.

## Verification Policy

Default workflow:

1. one repository/worktree sanity check at session start;
2. implement the bounded feature;
3. run focused tests for affected behavior;
4. run one broader regression suite at the milestone boundary;
5. run full verification once before merge/final competition delivery.

Avoid:

* full suite after every task;
* repeated smoke runs;
* repeated hash recomputation;
* repeated Git/status/preflight gates;
* per-task independent review.

## Agent / Skill Policy

Do not use full Superpowers SDD by default.

Do not create fresh implementer/reviewer agents per task.

Use:

* `brainstorming` only for unresolved architecture;
* `systematic-debugging` only for unexplained real failures;
* targeted TDD only for load-bearing competition logic;
* one stage-level review;
* `verification-before-completion` once at genuine completion.

Ponytail Lite remains the default simplicity constraint.

## Decision Bias

When choosing between:

A. 10 lines that work for the current controlled competition environment

and

B. 30 lines that additionally defend against hypothetical production failures,

choose **A**.

Version control is the primary protection against accidental code loss.

Git is sufficient for recovery from developer mistakes; do not build recovery infrastructure into application code for that purpose.
