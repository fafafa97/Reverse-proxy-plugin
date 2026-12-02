# Reverse-Proxy Session Isolator Plugin (`cpr.session-isolator`)

面向 `codex-proxy-rs`（CPR）网关的**零宿主侵入、双模式通用跨账号会话隔离与无损新建对话插件**。

兼容 **多活轮转号池（Rotating Multi-Account Pool）** 与 **多人拼车单活共享号（Shared Single-Active Cutover）** 两种主流部署拓扑：同一账号与凭据未变化时保持当前代次 `UUIDv7` 稳定以完整命中上游 Prompt Cache；一旦发生账号切换或同账号凭据原地更换，自动将协议状态净化重构为新账号上的「全新第 1 轮对话」，并对不可移植的残缺续接请求在网关本地零出站拦截。

---

## 1. 快速安装指南

> **重要说明**：CPR 插件后台只接受 `cpr-plugin package` 生成的预编译平台发行包（`.tar.gz`），**不支持上传 GitHub 源码 `Download ZIP`**。请使用以下任一标准方式安装：

### 方式一：从 GitHub Release 在线安装（推荐）
1. 打开 CPR 管理后台 -> **插件管理** -> **安装插件** -> 选择 **GitHub Release**。
2. 仓库地址填写：`fafafa97/Reverse-proxy-plugin`（标签留空默认获取最新稳定版 `v0.1.0`，也可手动指定 `v0.1.0`）。
3. 在查询出的发行资产列表中，选择与你运行 CPR 的机器一致的目标架构包并确认安装。
4. 安装完成后，由于所有配置项均内置安全默认值，CPR 会**自动创建并启用默认实例**（无需额外手工建绑定）。

### 方式二：下载预编译 `.tar.gz` 本地上传安装
1. 前往本仓库 [Releases](https://github.com/fafafa97/Reverse-proxy-plugin/releases) 页面，下载对应架构的 `.tar.gz` 文件（**不要解压**）：
   - Linux x86_64 / Docker 容器：`cpr.session-isolator-0.1.0-x86_64-unknown-linux-gnu.tar.gz`
   - Linux ARM64 / Docker 容器：`cpr.session-isolator-0.1.0-aarch64-unknown-linux-gnu.tar.gz`
   - macOS Apple Silicon：`cpr.session-isolator-0.1.0-aarch64-apple-darwin.tar.gz`
2. 打开 CPR 管理后台 -> **插件管理** -> **本地上传插件包**，选择刚下载的 `.tar.gz` 完成校验与启用。

---

## 2. 版本与平台兼容矩阵

本插件基于 `gateway-plugin-sdk`（RPC `protocolVersion = 7`，`manifestVersion = 2`）构建，声明四项核心能力（`middleware v6`、`retry_policy v2`、`observer v2`、`maintenance v1`），不耦合宿主调度器小版本差异，从而以**单一版本包通吃 `v3.33.0` 至最新 `v3.61.x+` 全系列宿主**：

| 维度 | 支持范围 | 说明 |
| --- | --- | --- |
| **CPR 宿主版本** | `>=3.33.0, <4.0.0` | 覆盖 `v3.33.0` 至 `v3.61.1+` 全部 `protocolVersion = 7` 发行版 |
| **Linux x86_64** | `x86_64-unknown-linux-gnu` | 基于 Ubuntu 22.04 (`glibc 2.35`) 构建，兼容 Debian 12 / Ubuntu 22.04+ / 官方 Docker 镜像 |
| **Linux ARM64** | `aarch64-unknown-linux-gnu` | 兼容 ARM64 云主机与容器环境 |
| **macOS Apple Silicon** | `aarch64-apple-darwin` | 兼容 M1 / M2 / M3 / M4 macOS 原生部署 |

---

## 3. 解决什么核心痛点？

当反向代理网关上游挂载 OpenAI / Codex 账号时，只要客户端（Codex CLI / IDE / SDK）拿着正在进行的对话落到**另一个上游账号**（或管理员**原地替换了失效账号的凭据**），直接转发原始报文会触发两类故障：

1. **跨账号加密态与服务端引用冲突**：
   - 请求体携带旧账号签发的 `previous_response_id`、`conversation`、`reasoning.encrypted_content`、`compaction`、`internal_chat_message_metadata_passthrough`、条目级服务端 ID（`rs_*` / `msg_*` / `fc_*`）及请求头 `x-codex-turn-state`；
   - 新账号收到后直接触发 `organization_mismatch` / `400 Bad Request` / `404 Not Found`。
2. **粗暴全剥导致同账号 Prompt Cache 碎裂**：
   - 若不区分归属、每轮都随机化会话 ID 并剥离 `reasoning`，同账号正常续聊的第 2、3、4... 轮将丢失工具链推理上下文并打碎前缀缓存。

**本插件的处理原则**：
- **同账号 + 同凭据版本**：保持当前代次的 `UUIDv7` 与 `prompt_cache_key` 恒定，原样保留同号 `reasoning.encrypted_content` 与续接状态，**零缓存损耗**；
- **换账号 / 原地换凭据 / `A -> B -> A` 回切**：推进 `epoch + 1` 并分配全新随机 `UUIDv7`（绝不复活旧代 UUID），对请求头与 JSON（含 `gzip` 压缩体及 WebSocket `response.create` 帧）执行白名单净室清洗；若请求缺失完整可移植历史（如仅带旧 `previous_response_id` 增量），直接在本地返回 `409 Conflict`（**0 字节出站**），促使客户端自动补发完整 `input[]`。

---

## 4. 系统架构与决策流程视图

### 4.1 全景模块与数据流图

![系统全景架构图](./docs/assets/architecture.svg)

### 4.2 五分支请求决策流程图

![五分支请求决策流程图](./docs/assets/decision-flow.svg)

### 4.3 四阶段洋葱链与双阶段账本分工

```text
收到客户端请求
  │
  ├─▶ [1. Stage::Http] 独立 /v1/responses/compact 守门
  │     └─ 默认 compactPolicy="reject" 时关闭上传流并返回 409 Conflict（0 字节出站）
  │
  ├─▶ [2. Stage::Request] 会话键提取 + PortabilityGate 可移植性预检
  │     └─ 识别 session-id / thread-id / prompt_cache_key，检查是否依赖旧号专属状态
  │
  ├─▶ [3. Stage::Attempt] 解析目标账号 (account_id, credential_fingerprint) + 256 桶 CAS 预占
  │     ├─ 分支 A（首次出现且历史完整）──────▶ 分配 epoch=1 + 新随机 UUIDv7，CAS 写 in_flight，净室清洗
  │     ├─ 分支 B（同号同凭据无冲突）────────▶ 保持当前 epoch + UUIDv7 不变，100% 命中同号缓存
  │     ├─ 分支 D（切号 / 换凭据 / A->B->A）─▶ 推进 epoch+1 + 新随机 UUIDv7，白名单剥离旧号加密态与旧 ID
  │     └─ 分支 E（需切代但历史残缺不可移植）─▶ 本地直接返回 409 Conflict（新账号 0 字节出站）
  │
  ├─▶ [4. Stage::Outbound] 最终传输层清洗防线（HTTP 明文 / gzip / WebSocket response.create）
  │     └─ 确保 Provider 序列化或 Chat->Responses 转换后的最终出站字节与握手头严格对齐当前代次
  │
  └─▶ [5. Observer + RetryPolicy + Maintenance]
        ├─ RequestCompleted：成功则 CAS 提交 active_owner；NotSent 失败回滚预占；不确定失败标记待重建
        ├─ RetryPolicy：429 / 401 / 403 / 已发送 / carpool_single 一律 Stop，尊重上游限流边界
        └─ Maintenance (plugin.reconcile)：每轮扫描 32/256 分桶，执行 TTL 淘汰、悬挂修复与 32 KiB 容量控制
```

---

## 5. 配置项参考（全部内置默认值，开箱即用）

| 配置键 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `mode` | `"auto" \| "pool_rotation" \| "carpool_single"` | `"auto"` | 运行拓扑模式：`carpool_single` 下禁用一切跨号故障转移重试 |
| `trustClientKeyIsolation` | `boolean` | `true` | 下游是否按 Client API Key 隔离租户；设为 `false` 时每次请求强制独立会话且不共享跨轮账本 |
| `compactPolicy` | `"reject" \| "allow_same_owner"` | `"reject"` | 是否在入口直接拦截独立 `/v1/responses/compact` 端点 |
| `sessionTtlSeconds` | `integer` (`300..604800`) | `86400` | 空闲会话映射在分桶账本中的保留时长（秒） |
| `maxSessionsPerBucket` | `integer` (`4..64`) | `32` | 单个分桶（共 256 桶，总上限 8,192 活跃会话）最大保留会话数 |
| `preserveReasoningPlaintextSummary` | `boolean` | `true` | 预留推理摘要策略开关（换号时始终移除不可跨号重放的加密 `reasoning` 条目以避免上游 400） |
| `credentialCacheTtlMs` | `integer` (`0..60000`) | `5000` | `host.auth.get_runtime` 非秘密凭据指纹的进程内缓存毫秒数 |

---

## 6. 本地构建与测试

```bash
# 1. 格式、严格 Clippy 与全套单元/RPC/子进程端到端测试（24 项）
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked

# 2. 安装官方打包器并构建当前目标平台安装包
cargo install --locked --git https://github.com/zyycn/codex-proxy-rs.git \
  --rev cad1a9245e0442e01be334aaa808964dee105133 codex-proxy-plugin-cli
bash scripts/package x86_64-unknown-linux-gnu
```

详细工程设计见 [docs/architecture.md](./docs/architecture.md)，多轮双模型评审与查漏记录见 [docs/peer-review-log.md](./docs/peer-review-log.md)，清单示例见 [manifest/plugin.example.json](./manifest/plugin.example.json)。
