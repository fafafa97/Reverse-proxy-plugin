# Reverse-Proxy Session Isolator Plugin (`cpr.session-isolator`)

面向 `codex-proxy-rs`（CPR）网关的**零宿主侵入、双模式通用跨账号会话隔离与陌生会话严拒插件**（当前版本 `v0.2.2`）。

兼容 **多活轮转号池 + 排班（Rotating Multi-Account Pool & Schedules）** 与 **多人拼车单活共享号（Shared Single-Active Cutover）** 两种主流部署拓扑：
- **外部陌生会话（`A → C`）严拒**：账本无出生记录且已含多轮历史/密文/旧状态头的请求，在 `Stage::Request` 本地直接返回 `409 Conflict`（**0 字节出站、0 账号租约**），提示用户新建对话并用深度链接/会话 ID/任务描述续接；
- **池内换号（`B → C`）全量协议净室清洗与缓存键重构**：推进 `epoch + 1` 并分配全新随机 `UUIDv7` 重构 `prompt_cache_key` 与全套会话/窗口/元数据 ID，剥离旧号 `reasoning.encrypted_content`、服务端条目 ID、`x-codex-turn-state`、追踪头及旁路透传头，不篡改任何可见对话正文；
- **同账号续聊（`C → C`）零缓存损耗 + 防第 3 轮回穿**：保持本代 `UUIDv7` 稳定以完整命中 Prompt Cache，同时通过切号污染指纹持续过滤客户端重发的旧号 `reasoning`/旧 ID，并在每轮 `Stage::Outbound` 持续覆写宿主按 `ClientKey` 映射的关联 ID（修补 `x-codex-window-id`、`x-codex-turn-metadata`、`<external_codex_git_state>` 回穿）。

---

## 1. 快速安装指南

> **重要说明**：CPR 插件后台只接受 `cpr-plugin package` 生成的预编译平台发行包（`.tar.gz`），**不支持上传 GitHub 源码 `Download ZIP`**。请使用以下任一标准方式安装：

### 方式一：从 GitHub Release 在线安装（推荐）
1. 打开 CPR 管理后台 -> **插件管理** -> **安装插件** -> 选择 **GitHub Release**。
2. 仓库地址填写：`fafafa97/Reverse-proxy-plugin`（标签选择 `v0.2.2` 或留空获取最新发行版）。
3. 在查询出的发行资产列表中，选择与你运行 CPR 的机器一致的目标架构包并确认安装。
4. 安装完成后，所有配置项均内置安全默认值，CPR 会自动创建并启用默认实例。

### 方式二：下载预编译 `.tar.gz` 本地上传安装
1. 下载或本地打包对应架构的 `.tar.gz` 文件（**不要解压**）：
   - Linux x86_64 / Docker 容器：`cpr.session-isolator-0.2.2-x86_64-unknown-linux-gnu.tar.gz`
   - Linux ARM64 / Docker 容器：`cpr.session-isolator-0.2.2-aarch64-unknown-linux-gnu.tar.gz`
   - macOS Apple Silicon：`cpr.session-isolator-0.2.2-aarch64-apple-darwin.tar.gz`
2. 打开 CPR 管理后台 -> **插件管理** -> **本地上传插件包**，选择 `.tar.gz` 完成校验与启用。

---

## 2. 版本与平台兼容矩阵

本插件基于 `gateway-plugin-sdk`（RPC `protocolVersion = 7`，`manifestVersion = 2`）构建，声明四项核心能力（`middleware v6`、`retry_policy v2`、`observer v2`、`maintenance v1`）：

| 维度 | 支持范围 | 说明 |
| --- | --- | --- |
| **CPR 宿主版本** | `>=3.63.1-rc.0, <4.0.0` | 同时兼容 `v3.63.1-rc.2` 预发布宿主与后续 `v3.63.1+` / `v3.64.x+` 正式版 |
| **Linux x86_64** | `x86_64-unknown-linux-gnu` | 兼容 Debian 12 / Ubuntu 22.04+ / 官方 Docker 镜像 |
| **Linux ARM64** | `aarch64-unknown-linux-gnu` | 兼容 ARM64 云主机与容器环境 |
| **macOS Apple Silicon** | `aarch64-apple-darwin` | 兼容 M1 / M2 / M3 / M4 macOS 原生部署 |

---

## 3. 核心防护流程

```text
收到客户端请求
  │
  ├─▶ [1. Stage::Http] 旧式独立 /v1/responses/compact 守门
  │     └─ compactPolicy="reject" 时关闭上传流并返回 409 Conflict（0 字节出站）
  │
  ├─▶ [2. Stage::Request] 语义压缩拦截 + 陌生会话（A -> C）零租约严拒
  │     ├─ 识别 compaction_trigger / turn_metadata.request_kind=="compaction"
  │     ├─ 提取全源会话键（turn-metadata / session-id / thread-id / prompt_cache_key / 无头确定性回退键）
  │     └─ 若 rejectForeignSessions=true 且账本无出生记录、但请求已带多轮历史/密文/旧状态头
  │        ──▶ 本地直接返回 409（foreign_session_rejected）与中文新建对话引导提示（0 租约、0 出站）
  │
  ├─▶ [3. Stage::Attempt] 解析目标账号 (account_id, credential_fingerprint) + 256 桶 CAS 预占
  │     ├─ 分支 A（全新第 1 轮 / WS generate:false 预热）─▶ 建档 epoch=1 + 新随机 UUIDv7
  │     ├─ 分支 B（同号同凭据无冲突 C -> C）────────────▶ 保持当前 epoch + UUIDv7，按污染指纹仅过滤旧号残留
  │     ├─ 分支 D（池内切号 B -> C / 换凭据 / 回切）────▶ 推进 epoch+1 + 新随机 UUIDv7，记录旧号密文/ID 污染指纹，净室清洗
  │     └─ 分支 E（需切代但含 previous_response_id/compaction/item_reference/file_id/body_omitted）
  │                                                    ──▶ 本地返回 409（0 字节出站，不覆盖原归属）
  │
  ├─▶ [4. Stage::Outbound] 最终传输层清洗防线（HTTP 明文 / gzip / WebSocket response.create）
  │     └─ 每轮持续用本代 UUIDv7 覆写宿主按 ClientKey 映射的 session-id / thread-id / prompt_cache_key /
  │        x-codex-window-id / x-codex-turn-metadata / <external_codex_git_state> XML，清掉旁路透传头，
  │        并持续剔除客户端在第 3 轮+重发的切号前旧号 reasoning 密文与旧条目 ID
  │
  └─▶ [5. Observer + RetryPolicy + Maintenance]
        ├─ RequestCompleted：成功则 CAS 提交 active_owner；NotSent 回滚预占；不确定失败标记待重建
        ├─ RetryPolicy：429 / 401 / 403 / 已发送 / 不可移植 / carpool_single 一律 Stop
        └─ Maintenance (plugin.reconcile)：每轮扫描 32/256 分桶，执行 TTL 淘汰与 32 KiB 容量控制
```

---

## 4. 配置项参考（全部内置默认值，开箱即用）

| 配置键 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `mode` | `"auto" \| "pool_rotation" \| "carpool_single"` | `"auto"` | 运行拓扑模式：`carpool_single` 下禁用一切跨号故障转移重试 |
| `trustClientKeyIsolation` | `boolean` | `true` | 下游是否按 Client API Key 隔离租户；设为 `false` 时每次请求强制独立会话且不共享跨轮账本 |
| `compactPolicy` | `"reject" \| "allow_same_owner"` | `"reject"` | 拦截旧式 `/responses/compact` 与语义 `compaction_trigger` / `request_kind=="compaction"` |
| `sessionTtlSeconds` | `integer` (`300..2592000`) | `604800`（7 天） | 空闲会话映射在分桶账本中的保留时长（秒，最长 30 天） |
| `maxSessionsPerBucket` | `integer` (`4..64`) | `32` | 单个分桶（共 256 桶，总上限 8,192 活跃会话）最大保留会话数 |
| `preserveReasoningPlaintextSummary` | `boolean` | `true` | 预留推理摘要策略开关（换号时始终移除不可跨号重放的旧号 `reasoning` 条目） |
| `credentialCacheTtlMs` | `integer` (`0..60000`) | `5000` | `host.auth.get_runtime` 非秘密凭据指纹的进程内缓存毫秒数 |
| `rejectForeignSessions` | `boolean` | `true` | 是否在网关本地严拒账本无出生记录的多轮外部陌生会话（`A → C`） |
| `foreignSessionMessage` | `string` (`1..1024`) | 中文新建对话引导提示 | 拦截陌生会话时返回给客户端的错误消息文本 |

---

## 5. 本地构建与测试

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --locked
bash -n scripts/package
```

详细工程规范见 [docs/architecture.md](./docs/architecture.md)，版本变更记录见 [release/notes.md](./release/notes.md)，清单示例见 [manifest/plugin.example.json](./manifest/plugin.example.json)。
