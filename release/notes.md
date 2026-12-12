# `cpr.session-isolator` v0.2.2 发行说明

## 核心修复

1. **修复 Codex Desktop / CLI 新建对话（Turn 1）被误判为陌生会话（Critical Fix）**：
   - 将 `detect_foreign_session` 改为基于明确上游历史证据的精准识别（`detect_foreign_session_reason`）：仅当存在 `x-codex-turn-state`、`previous_response_id`、非空 `conversation`、非空加密密文（`encrypted_content` / `encrypted_arguments` / `encrypted_function_args`）、真实字符串 `file_id`/`container_id`、上游输出专属 ID（`rs_`/`fc_`/`resp_`/`cmp_`/`lsh_`/`ws_`/`ig_`/`cu_`/`ts_`/`mcp_`）、`role == "assistant"` 消息，或明确的前轮模型/工具/压缩项（`reasoning`、`function_call`、`custom_tool_call`、`local_shell_call`、`shell_call`、`computer_call`、`tool_search_call`、`web_search_call`、`image_generation_call`、`mcp_call`、`item_reference`、`compaction*`）时，才判定为陌生多轮会话；
   - 全面放行 Codex Desktop / CLI 首轮合法控制与上下文条目（`configuration_update`、`additional_tools`、`agent_message`、客户端本地 `msg_`/`item_` ID、以及 `additional_tools.tools` 中包含 `file_id`/`container_id` 参数名的工具 JSON Schema），同步放开 `check_portability` 对这些条目的支持；
   - 在 409 JSON 的 `error.param` 中写入无正文的精确机器原因码（如 `foreign_turn_state_header`、`foreign_assistant_message`、`foreign_encrypted_blob`、`foreign_tool_history`），保留用户可见中文 `error.message` 一字不变。
2. **保留 `v0.2.1` 全部能力与宿主协议对齐**：
   - 按传输形态精确匹配宿主 409 帧格式（HTTP / Internal → `RawBytes`，WebSocket → `JsonDocument`）；
   - SDK 与打包工具链精确锁定至 `codex-proxy-rs v3.63.1-rc.2`（`0c8d3a59`）；
   - 外部陌生会话（`A → C`）零租约严拒 + 池内换号（`B → C`）全量协议净室清洗与第 3 轮防回穿。
