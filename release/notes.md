# `cpr.session-isolator` v0.2.1 发行说明

## 核心修复与更新

1. **修复 HTTP 409 短路响应帧格式与宿主协议不一致导致的 502（Critical Fix）**：
   - 对齐 `codex-proxy-rs` 宿主 `framing_for_response(transport, status)` 严格契约：
     - **HTTP / Internal 传输返回非 2xx（如 409 Conflict）**：使用 `MiddlewareBodyFraming::RawBytes`（同时携带 `content-type: application/json` 响应头），彻底消除 `Stage::Request` / `Stage::Attempt` 本地 409 拦截被宿主判为 `InvalidState -> 502 Bad Gateway` 的问题；
     - **WebSocket 传输返回 409 Conflict**：保持使用 `MiddlewareBodyFraming::JsonDocument`。
   - 新增 `error_response_framing(transport)` 辅助函数与覆盖 `http_sse`（含 320 KiB 大报文）、`http_json`、`web_socket`、`internal` 四种传输形态的端到端帧契约回归测试。
2. **SDK 与打包工具链精确对齐 `codex-proxy-rs v3.63.1-rc.2`**：
   - 将 `gateway-plugin-sdk` 与 `codex-proxy-plugin-cli` 锁定至 `codex-proxy-rs` `v3.63.1-rc.2` 精确提交 `0c8d3a596082c06169de72ea2c80fcb6725abd4f`。
3. **保留 `v0.2.0` 全部防穿对话能力**：
   - **外部陌生会话（`A → C`）零租约严拒**：`Stage::Request` 本地直接返回 `409 Conflict`（`code: "foreign_session_rejected"`）及可配置中文指引提示，0 账号租约、0 字节出站；
   - **池内换号（`B → C`）全量协议净室清洗与防第 3 轮回穿**：持久化切号污染指纹（`tainted_ciphers` / `tainted_ids` / `tainted_prefix_len`），新代 `UUIDv7` 重构缓存键，每轮 `Stage::Outbound` 持续覆写宿主关联 ID，不修改可见对话正文。
