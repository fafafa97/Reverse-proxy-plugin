# `cpr.session-isolator` 工程架构与运行规范（v0.2.0）

## 1. 协议与能力契约

- **插件标识**：`cpr.session-isolator`（`manifestVersion = 2`，`runtime = "trustedProcess"`，`main = "bin/session-isolator"`）
- **宿主兼容范围**：`codex-proxy-rs >=3.63.1-rc.0, <4.0.0`（RPC `protocolVersion = 7`；显式兼容 `v3.63.1-rc.2` 预发布号及后续正式版）
- **声明能力（4 项）**：
  1. `middleware` (`version: 6`)：挂载阶段 `["http", "request", "attempt", "outbound"]`，`inputFormats: ["openai"]`，`outputFormats: ["openai"]`
  2. `retry_policy` (`version: 2`)：`policy.retry_decision`
  3. `observer` (`version: 2`)：`observer.observe`（订阅 `request_completed` 与 `websocket_response`）
  4. `maintenance` (`version: 1`)：`plugin.reconcile`

---

## 2. 源码模块职责

| 模块 | 职责说明 |
| --- | --- |
| `src/main.rs` | 生产级 stdio 进程入口：通过 `PluginSession::accept(stdin, stdout)` 完成握手，加载 `SessionIsolator` 并驱动双向帧循环。 |
| `src/config.rs` | 解析并严格校验 9 项实例配置（含 `rejectForeignSessions` 与 `foreignSessionMessage`，`sessionTtlSeconds` 支持 300s～30d）。 |
| `src/guards.rs` | `Stage::Http` 独立 `/responses/compact` 守门，以及 `Stage::Request`/`Stage::Attempt` 标准化 `409 Conflict` 构造器（`foreign_session_rejected`、`compact_endpoint_isolated`、`history_required_for_account_switch`）。 |
| `src/history.rs` | 陌生会话检测（`detect_foreign_session`）、语义压缩检测（`is_semantic_compaction`）、无头确定性回退键（`derive_fallback_session_key`）、`check_portability`（兼容 WS `generate:false` 预热与 Codex CLI 无状态工具项）、`collect_tainted_history` 切号污染指纹采集，以及全协议层 `Stage::Outbound` 持续覆写（不修改可见对话正文）。 |
| `src/ledger.rs` | `session_ledger` 256 分桶（`b00..bff`，单桶 `< 32 KiB`）两阶段 CAS 状态机；全源会话锚点提取（含 `x-codex-turn-metadata` JSON）；`has_registered_session` 零租约预检；持久化保存 `had_cutover`、`tainted_ciphers`（上限 32）、`tainted_ids`（上限 48）与 `tainted_prefix_len` 溢出水位。 |
| `src/plugin.rs` | 串联 `Http -> Request -> Attempt -> Outbound -> Retry -> Observe` 完整生命周期：`Stage::Request` 快速拒接陌生会话与语义压缩；`body_omitted == true` 严格 fail-closed；`Stage::Outbound` 每轮持续覆写宿主 `ClientKey` 关联 ID 并按污染指纹剔除旧号残留。 |

---

## 3. 防第 3 轮回穿与前缀缓存一致性

当池内会话由账号 B 切往账号 C 时：
1. **Turn 2（`B → C`，`cutover = true`）**：在清洗前通过 `collect_tainted_history` 记录所有旧号 `reasoning` 密文与服务端条目 ID 的 16 字符 SHA-256 指纹（超出 32/48 上限时自动启用 `tainted_prefix_len` 索引水位），写入分桶账本；随后分配全新 `UUIDv7`，剥离全部旧号密文、旧 ID、`x-codex-turn-state`、追踪头及 `parent_thread_id`/`parent_turn_id`。
2. **Turn 3+（`C → C`，`cutover = false`）**：客户端本地仍保存着完整的历史记录（可能把 B 的 `reasoning_B` 和 `msg_B` 与 C 新生成的 `reasoning_C` 一并重发）。插件根据账本中的 `tainted_ciphers` / `tainted_ids` / `tainted_prefix_len` 精准剔除 B 的旧密文与旧 ID，同时原样保留 C 自己生成的 `reasoning_C`、`msg_C` 和 `turn_state_C`，使发往 C 的前缀与 Turn 2 逐字节一致，完整命中 Prompt Cache。
3. **持续覆写宿主关联 ID**：因 `codex-proxy-rs` 宿主在 `Stage::Attempt` 之后会按 `ClientKey` 映射 `session-id`、`x-codex-window-id`、`x-codex-turn-metadata` 与 `<external_codex_git_state>` XML，插件在每轮 `Stage::Outbound` 均以本代 `UUIDv7` 覆写这些协议字段并清除 `x-codex-thread-id` / HTTP `conversation-id` 旁路头。
