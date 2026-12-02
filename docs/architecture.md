# `cpr.session-isolator` 工程架构与运行规范（v0.1.0）

## 1. 协议与能力契约

- **插件标识**：`cpr.session-isolator`（`manifestVersion = 2`，`runtime = "trustedProcess"`，`main = "bin/session-isolator"`）
- **宿主兼容范围**：`codex-proxy-rs >=3.33.0, <4.0.0`（RPC `protocolVersion = 7`）
- **声明能力（4 项）**：
  1. `middleware` (`version: 6`)：挂载阶段 `["http", "request", "attempt", "outbound"]`，`inputFormats: ["openai"]`，`outputFormats: ["openai"]`
  2. `retry_policy` (`version: 2`)：`policy.retry_decision`
  3. `observer` (`version: 2`)：`observer.observe`（订阅 `request_completed` 与 `websocket_response`）
  4. `maintenance` (`version: 1`)：`plugin.reconcile`
- **不绑定 `scheduler` 与 `upstream_adapter` 的原因**：
  - 上游 CPR 从 `v3.33.0` 至 `v3.61.1+` 全系保持 `protocolVersion = 7` 与上述四项能力版本恒定（而 `scheduler` 在 `v3.51.0` 由 `v3` 升至 `v4`）；不耦合 `scheduler` 使单一预编译包可无警告覆盖 `v3.33.0 ~ v3.61.x+` 全部宿主版本，同时完整保留宿主原生 `session_bound` 会话粘性选号。
  - `middleware v6` 原生提供 `Stage::Outbound` 出站准备挂载，在内置 Provider 完成选号、OAuth 认证装配、Chat->Responses 转换及压缩编码之后、提交底层 HTTP/WebSocket 发送之前执行，既消除了 `upstream_adapter` 未命中格式静默回退原生上游的风险，又完整复用了宿主原生连接池、代理、TLS 与 Token 计费。

---

## 2. 源码模块职责

| 模块 | 职责说明 |
| --- | --- |
| `src/main.rs` | 生产级 stdio 进程入口：通过 `PluginSession::accept(stdin, stdout)` 完成握手，加载 `SessionIsolator` 并驱动双向帧循环。 |
| `src/config.rs` | 解析并严格校验握手下发的 7 项实例配置（拒绝未知字段与越界数值），空配置 `{}` 自动对齐 `plugin.json` 默认值。 |
| `src/guards.rs` | `Stage::Http` 独立 `/v1/responses/compact` 与 `/responses/compact` 短路拦截（先关闭上传流句柄再返回 `409 Conflict` JSON，0 下游调用）及统一 `409` 冲突响应构造器。 |
| `src/history.rs` | `check_portability` 可移植性门禁（拦截非空 `previous_response_id`、`conversation`、`item_reference`、`compaction`、嵌套 `file_id` 与未配对/乱序/悬空工具调用）；`sanitize_responses_value` 与 `rewrite_outbound_body` 支持明文 HTTP、`Content-Encoding: gzip` 与 WebSocket `response.create` 载荷的同号保缓存改写及跨号白名单净室重构。 |
| `src/ledger.rs` | `session_ledger` 命名空间 256 固定分桶（`b00..bff`，单桶上限 `30,720 B < 32 KiB`）两阶段 CAS 状态机；通过 `CallContext.credential_revision` 与 `host.auth.get_runtime` 计算非秘密凭据指纹（绝不读取或落盘明文密钥）；实现发送前 `in_flight` 预占、`NotSent` 回滚、`RequestCompleted` 提交/污染标记以及每次 32 桶轮询 TTL 回收。 |
| `src/plugin.rs` | 组合四项能力处理器，维护进程内有界在途请求表（`MAX_ACTIVE_REQUESTS = 4096`），串联 `Http -> Request -> Attempt -> Outbound -> Retry -> Observe` 完整生命周期，并在 `cancel` / `shutdown` 时即时清理临时上下文。 |

---

## 3. 两阶段 CAS 状态机与防复活设计

1. **防旧代 UUID 复活（Anti-Resurrection）**：
   - 每次新建会话（分支 A）或跨账号/换凭据切代（分支 D，含 `Acct A -> Acct B -> Acct A` 回切），均通过 `Uuid::now_v7()` 生成全新随机 UUID，并将 `epoch` 严格推进至 `max(entry.epoch, in_flight.candidate_epoch) + 1`，绝不使用确定性哈希复用旧代 UUID。
2. **发送前预写栅栏（Pre-Write Fence）**：
   - 在 `Stage::Attempt` 调用 `next.run` 之前，先通过带 `expected_version` 的 `StatePutRequest` 写入 `in_flight`（跨代切换时同步将 `active_owner` 置为 `None`）。若进程在发送途中崩溃或超时超过 `600s`，后续请求或 `reconcile` 会识别出未决状态并强制走净室切代重建，杜绝崩溃后误认旧归属。
3. **单调时间戳与容量水位**：
   - `complete_request` 取 `entry.updated_at_ms`、`completed_at_ms` 与当前系统时钟的单调上界，防止时钟偏移导致活跃会话被提前淘汰。
   - 单桶超出 `maxSessionsPerBucket` 或序列化超过 `30,720` 字节时，仅按最旧 `updated_at_ms` 淘汰空闲（`in_flight == None`）条目，绝不强拆在途预占。

---

## 4. 自动化验证矩阵

仓库内置 24 项离线可复现测试（`tests/contract.rs`、`tests/rpc.rs`、`tests/e2e_production.rs` 及 `src/ledger.rs` 单元测试）：
- **清单与默认配置契约**：断言 `plugin.json` 与 `manifest/plugin.example.json` 逐字节一致，所有属性默认值与 `PluginConfig::parse(&json!({}))` 精确匹配。
- **真实子进程握手注册**：直接 `spawn` 编译出的 `session-isolator` 可执行文件，通过 stdio 管道验证 `Hello -> Ready -> plugin.register -> Shutdown` 全流程与 4 项能力注册。
- **多号轮转池端到端闭环**：验证同账号第 2 轮复用同一 `UUIDv7` 且保留 `reasoning.encrypted_content`，切至账号 B（含 `gzip` 出站压缩）自动切新 UUID 并剥离旧加密态，再回切账号 A 时推进至第 3 个全新 UUID。
- **单号拼车原地换凭据闭环**：模拟同一 `account_id` 在 `host.auth.get_runtime` 中的 `credential_revision` 变更，验证自动推进代次清洗历史，且 `carpool_single` 模式下 `RetryDecision` 严格返回 `Stop`。
- **零出站拒绝闭环**：验证 `/v1/responses/compact` 在 `Stage::Http` 关闭上传句柄并返回 `409`，以及跨号携带 `previous_response_id` 增量请求在 `Stage::Attempt` 直接返回 `409`（0 次 `next` 调用，且不覆盖原账号归属）。
- **WebSocket 出站清洗**：验证 `Target::WebSocket` 下 `{"type":"response.create","response":{...}}` 载荷与握手头同步净化。
