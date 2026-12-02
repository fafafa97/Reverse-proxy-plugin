## cpr.session-isolator

面向 `codex-proxy-rs` (`>=3.33.0, <4.0.0`, RPC protocol v7) 的零宿主侵入、双模式通用跨账号会话隔离与无损新建对话插件。

### 核心特性

- **双模式自适应兼容**：同时支持 **多活轮转号池（Rotating Multi-Account Pool）**（含 `A -> B -> A` 回切绝不复活旧 UUID）与 **多人拼车单活切号（Shared Single-Active Cutover）**（同账号 ID 原地更换凭据版本 `credential_revision` 自动切代）。
- **同账号零损耗缓存**：账号与凭据指纹未变时保持当前代次的会话 `UUIDv7` 与 `prompt_cache_key` 稳定不变，完整保留同号 `reasoning.encrypted_content` 与续接状态，最大化命中上游 Prompt Cache。
- **换号白名单净室重构**：跨账号或凭据换代时，在 `attempt` 与 `outbound` 双边界剥离前序账号服务端状态（`previous_response_id`、`conversation`、`reasoning` / `encrypted_content`、`compaction`、`internal_chat_message_metadata_passthrough`、条目级服务端对象 `id`、`x-codex-turn-state`、跨号链路追踪头 `traceparent` / `baggage`），分配全新随机 `UUIDv7` 作为新账号上的纯净第 1 轮对话（同步兼容 HTTP 明文、`gzip` 压缩载荷与原生 WebSocket `response.create` 帧）。
- **残缺续接与独立压缩零出站阻断**：对缺失完整上下文的 `previous_response_id`、`item_reference`、`compaction`、账号绑定 `file_id`、悬空未闭合工具调用以及默认策略下的 `/v1/responses/compact`，在网关本地直接返回 `409 Conflict`（零上游出站流量）。
- **尊重限流与配额边界**：对 `429`、`401/403`、配额耗尽、已发送/状态不明请求以及 `carpool_single` 模式严格返回 `RetryDecision::Stop`，绝不制造跨号限流风暴。
- **256 分桶两阶段 CAS 账本**：基于 `session_ledger`（`b00..bff`）执行发送前 `in_flight` 预写、`RequestCompleted` 终态提交/回滚与 32 桶轮询 TTL 回收。

### 支持平台与宿主版本

- **宿主版本范围**：`codex-proxy-rs >=3.33.0, <4.0.0`（一套发行包同时覆盖 `v3.33.0` 至最新 `v3.61.x+` 全部版本）
- **预编译平台包**：
  - `cpr.session-isolator-0.1.0-x86_64-unknown-linux-gnu.tar.gz`（Linux x86_64 / 官方 Docker 容器）
  - `cpr.session-isolator-0.1.0-aarch64-unknown-linux-gnu.tar.gz`（Linux ARM64 / Docker 容器）
  - `cpr.session-isolator-0.1.0-aarch64-apple-darwin.tar.gz`（macOS Apple Silicon）

### 安装方法

1. **从 GitHub Release 在线安装（推荐）**：
   - 登录 CPR 管理后台 -> **插件管理** -> **安装插件** -> 选择 **GitHub Release**；
   - 仓库填写 `fafafa97/Reverse-proxy-plugin`（版本留空默认拉取最新稳定版，或填 `v0.1.0`）；
   - 选择匹配当前服务器架构的 `.tar.gz` 资产点击安装，默认配置自动校验通过并立即启用实例。
2. **本地上传安装**：
   - 在本 Release 页面下载对应架构的 `cpr.session-isolator-0.1.0-<target>.tar.gz`（勿解压）；
   - 在 CPR 管理后台选择 **本地上传插件包** 导入即可自动创建并启用默认实例。
