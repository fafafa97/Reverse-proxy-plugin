# `cpr.session-isolator` v0.2.0 发行说明

## 核心更新

1. **外部陌生会话（`A → C`）零租约严拒**：
   - 新增 `rejectForeignSessions`（默认 `true`）与 `foreignSessionMessage` 配置项；
   - 在 `Stage::Request` 选号前即拦截账本无出生记录且携带多轮历史/密文/旧状态头的陌生会话（支持 Responses 与 Chat Completions），本地直接返回 `409 Conflict`（`code: "foreign_session_rejected"`，0 账号租约、0 字节出站）；
   - 全新第 1 轮对话、WebSocket `generate: false` 预热、以及在本网关诞生的无头 Chat Completions 会话正常放行。
2. **池内换号（`B → C`）全量协议净室清洗与防第 3 轮回穿**：
   - 切号时采集并持久化旧号 `reasoning` 密文与服务端条目 ID 的污染指纹（`tainted_ciphers` / `tainted_ids` / `tainted_prefix_len`），彻底杜绝同号第 3 轮续聊时客户端将旧号 `reasoning.encrypted_content` 或旧 `id` 重新带给新账号，同时完整保留新号自身的加密推理与 Prompt Cache 前缀；
   - 每轮 `Stage::Outbound` 持续用本代 `UUIDv7` 覆写 `session-id`、`thread-id`、`prompt_cache_key`、`x-codex-window-id`、`x-codex-turn-metadata` 内嵌 ID 与 `<external_codex_git_state>` XML，并清除 `x-codex-thread-id` / HTTP `conversation-id` 旁路头与跨号 `parent_thread_id` / `parent_turn_id`。
3. **对齐 `codex-proxy-rs v3.63.1-rc.2` 真实宿主协议**：
   - `engines.codex-proxy-rs` 调整为 `>=3.63.1-rc.0, <4.0.0`，避免在 `-rc.2` 预发布宿主上被 `semver` 安全隔离；
   - 新增对 `/v1/responses` 语义压缩（`compaction_trigger` 与 `turn_metadata.request_kind == "compaction"`）的拦截；
   - `body_omitted == true` 改为严格 fail-closed 拒绝；
   - 放行 Codex CLI 常见无状态工具项（`local_shell_call`、`web_search_call`、`tool_search_call`、`image_generation_call`、`mcp_call` 等）；
   - `sessionTtlSeconds` 默认值提升至 7 天（`604800`），上限提升至 30 天（`2592000`）。
