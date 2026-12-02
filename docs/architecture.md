# `cpr.session-isolator` 通用跨账号会话隔离插件工程规范（R3 审计加固版）

## 1. 设计目标与硬性边界

1. **零宿主源码侵入**：不修改 `codex-proxy-rs` 任何内部 crate 或数据库表，100% 依托 `gateway-plugin-sdk`（`manifestVersion: 2`、进程 RPC `protocolVersion: 4`、`middleware: 5`、`scheduler: 3`、`upstream_adapter: 3`、`retry_policy: 2`、`observer: 2`、`maintenance: 1`）实现。
2. **双业务拓扑通用支持**：
   - **多活轮转号池（Rotating Multi-Account Pool）**：组内多账号并存，平时单会话强粘性锁死原号以保持前缀稳定；当原号不可用或触及配额水位且存在健康备选号时，平滑切往新号并推进 `epoch + 1`（含 `A(1) → B(2) → A(3)` 往返切换物理隔离）。
   - **多人拼车单活换号（Carpool Single-Active Cutover）**：组内同一时刻仅启用 1 个账号、绝不轮转（遇单号瞬时 429 不误踢唯一候选号）；当该账号额度用尽被管理员替换为新账号（或同槽位更新凭据使 `credential_revision` 递增）时，各成员未关闭的旧对话在下一轮发言时自动洗净重建为新账号上的全新对话。
3. **安全与诚实阻断红线**：
   - 绝不伪造加密设备证明（如 `x-oai-attestation`）或绕过宿主 ACL / 预算控制；
   - 绝不在缺少完整可移植上下文（如仅剩无底稿的 `previous_response_id` 增量、旧号私有 `compaction` 密文、异源 `file_id`）时向新账号“盲发残缺包”——不能证明安全可移植时一律本地拒绝（目标新号 0 次出站）；
   - 绝不在请求已进入 `Possible` 发送态或已向客户端输出半截流后跨账号重放拼接。

---

## 2. SDK 跨阶段上下文关联契约（严格对齐真实类型）

不同插件扩展阶段拥有的上下文字段并不相同，严禁假定所有阶段都自带 `client_key_id` 或 `credential_revision`：

| 扩展阶段 | SDK 入参中真实存在的身份字段 | 关联与安全使用规则 |
|---|---|---|
| `middleware: http` | `http::Call { request_id, call_id, parent_call_id, request }` | 位于路由与客户端认证之前，**无 `client_key_id`**。仅用于做入口路径/大小/编码检查及受管入口禁用 `/v1/responses/compact` 等非披露前置拦截。 |
| `middleware: websocket` | `websocket::Call { connection_id, direction, headers, message }` | 逐消息触发，**无 `request_id` 与 `client_key_id`**。仅处理帧格式边界、识别 `generate: false` 预热与控制帧，保留原生认证与连接生命周期。 |
| `middleware: request` | `MiddlewareRequestHead { request_id, client_key_id, account_group_ids, ... }` | 已完成客户端 Key 认证，尚未选号（**无 `account_id` 与 `cred_rev`**）。在此解析租户会话定位键，运行首道可移植性检查，以 `(instance_incarnation, request_id)` 写入进程内有界 `IntentTable`。 |
| `scheduler v3` | `AccountScheduleRequest { request_id, attempt_index, candidates, ... }` | 入参**无 `client_key_id` 与正文**。通过 `request_id` 从 `IntentTable` 读取原绑定 `account_id`，仅在 `candidates` 范围内执行 `Pick` / `DelegateFiltered` / `Delegate`（仅 `available == true` 的候选可被 `Pick`）。 |
| `retry_policy v2` | `RetryDecisionRequest { request_id, attempt_index, send_state, upstream_status, allowed_actions, ... }` | 只要 `send_state != SendState::NotSent` 或插件本地水位已置 `Possible`，一律返回 `RetryDecision::Stop`。 |
| `middleware: attempt` | `MiddlewareRequestHead { request_id, client_key_id, attempt_index, account_id, ... }` | 已选定 `account_id`（仍**无 `cred_rev`**）。在此执行 **`AdapterCoverageGate`**：确认本次请求必将进入本插件已注册覆盖的 `upstream_adapter` 协议/模型范围，否则立即短路拒绝，**严防未命中适配器时静默落回宿主原生 Provider**。 |
| `upstream_adapter v3` | `UpstreamAdapterRequest`（含只读 **`client_key_id`、`account_id`、`credential_revision`**）+ `CallContext` | **唯一权威出站门禁**！在此校验 `IntentTable`（核对 `client_key_id`、`account_id` 一致性）及真实的 `(account_id, credential_revision)`，执行两阶段 CAS 与正向白名单报文重建。 |
| `observer v2` / `maintenance v1` | `RequestCompleted`（`request_id`，Key/账号可空）；`reconcile` 无入口请求 | `observer` 仅作幂等终态辅助对账，不作为阻塞主链路或授权依据；`maintenance` 按固定槽号轮询回收过期且非在途记录。 |

---

## 3. 租户隔离、防复活账本与容量闭合计算

### 3.1 拼车租户隔离规则
1. **推荐部署形态（一人一独立 `Client Key`）**：拼车成员在网关管理端各执一把独立 `Client Key`，共同绑定到同一个单活 Account Group。此时 `client_key_id` 提供密码学强隔离的租户边界，互不串聊、互不探测。
2. **共享同一把明文 `Client Key` 模式（`sharedUntrustedKeyMode = true`）**：当多人确实共用同一把明文 Key 且无外部子身份认证时，UUID 或首轮文本摘要均不构成身份认证证明。开启此模式后，插件对所有请求强制按**自包含一次性请求（Stateless Ephemeral Fresh）**处理：每次分配全新随机上游 UUID、剥离一切传入密文与续接引用，从根源杜绝同 Key 成员互相续聊或读取对方上下文。

### 3.2 256 分桶账本与防旧代复活设计（`host.state`）
- **配额闭合算术（严格满足 SDK `manifest.rs` 硬限）**：
  - SDK 硬上限：`maximumRecords <= 10,000`，`maximumBytes <= 16 MiB`，`maximumValueBytes <= 256 KiB`，无 `state.list` API。
  - 本插件配置：`maximumRecords = 256`（固定键 `"b00"`～`"bff"`），`maximumValueBytes = 32768`（32 KiB），`maximumBytes = 8388608`（`256 × 32 KiB = 8 MiB` 精确闭合）。
  - 单条 `ThreadRecord` 大小控制：保留最近 **32 条**本代密文 HMAC（每条 16 字节 base64url = 22 字符），整条记录 JSON 序列化后 **≤ 1.1 KiB**；单桶上限 **24 条**活跃线程记录（`< 28 KiB`，预留安全余量），全局支持约 **6,000 条**并发活跃线程。
- **防删除后旧代复活（Anti-Resurrection）**：
  - 严禁仅用 `HMAC(secret, locator, epoch)` 推导确定性上游 UUID（否则记录因 TTL/满桶被删后重来时，会从 `epoch=1` 算出与历史完全相同的旧 UUID！）。
  - 每次新建记录或推进 `epoch + 1` 时，必须生成全新的不可预测 **`Uuid::now_v7()`** 作为 `upstream_session_id` / `upstream_thread_id` 与会话实例号 `session_incarnation`。
- **两阶段 CAS 写入与崩溃安全**：
  1. **发前预占（`Idle → Possible`）**：在 `upstream_adapter.execute` 发起任何网络 I/O 之前，先通过 `host.state.put(expected_version)` 将当前线程标为 `in_flight = Possible { op_id, fence, target_owner, tentative_epoch }`。CAS 失败则拒绝发送。
  2. **终态提交（`Possible → Idle`）**：收到上游唯一有效完成事件并核对 `(session_incarnation, op_id, fence)` 后，CAS 提交正式 `owner`、`epoch`、`upstream_*_id` 及新增 `owned_cipher_macs`，清除 `Possible`。
  3. **崩溃与 GC 保护**：若进程在 `Possible` 期间崩溃，重启后见到残留 `Possible` 绝不自动重放，要求客户端发起明确的新全量请求推进新 `epoch`；`maintenance` 巡检绝不删除仍处于 `Possible` 的记录。

---

## 4. 全路径可移植性门禁与白名单正向构造

### 4.1 统一前置门禁 `PortabilityGate`（覆盖首次、换号、同号断连重建）
所有非原连接 `ConnectionLocal` 续接的请求，在出站前均必须通过同一套完整性与可移植性检查：
1. 若携带非本插件签发或无完整基线可还原的 `previous_response_id`（含 `generate: false` 预热后的空 `input: []` 增量）→ 拒绝并返回 `409 history_required`；
2. 若 `input[]` 含非本代 `compaction` / `context_compaction` 密文且无完整明文覆盖底稿 → 拒绝并返回 `409 history_required`（严禁把未知前史伪造升格为 `developer` 消息，亦严禁静默截断前史只发后半截）；
3. 若 `input[]` 含异源私有 `file_id`、容器引用、`item_reference`、或非本代 `encrypted_function_args` / 独占密文输出 → 拒绝并返回 `409 attachment_required`；
4. 若 `function_call` / `custom_tool_call` 与对应 `*_output` 按 `call_id` 存在未闭合孤儿或重复冲突（注意：允许合法的并行调用乱序返回，按 `call_id` 集合做一一映射校验而非要求物理相邻）→ 拒绝请求。

### 4.2 出站白名单正向编码清单
1. **受管目标与请求头**：
   - 固定受信上游路径（拒绝请求体或头部注入任意绝对 URL，防止覆盖宿主认证头）；
   - 仅构造协议协商头与本代 `session-id`、`thread-id`、`x-client-request-id`；
   - `x-codex-parent-thread-id` 仅当父线程经验证同属当前认证主体、同一 `owner` 且父记录有效时映射，否则省略；
   - `x-codex-turn-state`（含 HTTP 头与 WebSocket `client_metadata["x-codex-turn-state"]` 两处！）仅在同 `owner`、同 `epoch`、同 `turn` 恢复时回传，换代或新轮一律清除；
   - 下游 `x-codex-installation-id`、`x-codex-window-id`、`x-codex-turn-metadata` 一律不转发；绝不伪造 `x-oai-attestation`。
2. **JSON 顶层字段**：
   - 原样保留经准入校验的 `model`、`instructions`（若 SDK 客户端使用）、`tools`、`tool_choice`、`parallel_tool_calls`、`reasoning`、`text`、`service_tier`、`stream`、`stream_options`、`include`、`prompt_cache_options`、`generate`（保留合法 `generate: false` 预热语义，不误转为计费生成）；
   - 仅支持 `store: false`（若调用方显式要求 `store: true` 持久化存储则明确返回不支持，不静默篡改调用契约）；
   - `prompt_cache_key` 按原策略省略或设为本代 `upstream_session_id`；Fresh 首轮不含 `previous_response_id`；`client_metadata` 仅白名单保留非身份类协议开关（如 Responses Lite 标记）。
3. **`input[]` 元素与本代密文白名单**：
   - 本代密文指纹：`mac = HMAC-SHA256(hmac_key, len_framed(scope, thread, account_id, cred_rev, epoch, item_kind, ciphertext_bytes))[..16]`（不依赖易变 `id`）。
   - 命中本代 `owned_cipher_macs` 的 `reasoning` 等密文项，使用干净结构重建保留；未命中的历史旧代 `reasoning` 隐藏推理项在全量可见消息完备时整项省略；若某条历史密文因超过 32 条滑窗被挤出白名单，按相同可见消息规则安全省略，不影响工具配对与文本连贯。
   - 彻底剥离消息与工具项上的旧代 `msg_...` / `fc_...` 顶层 `id`、`internal_chat_message_metadata_passthrough` 与外层 `tool_results` sidecar。
4. **流式响应编码（64 KiB 分块安全解析）**：
   - `call.host.upstream_http` 每次读取最多 64 KiB 原始字节块（不等于 UTF-8 字符边界或单条 SSE 事件边界），必须使用有界流式增量缓冲器处理跨块 UTF-8、CRLF 与单块多事件；
   - 每个发往下游的帧封装为标准 `UpstreamAdapterEvent`（合并同帧 canonical facts 与改写后的 client wire，保留真实 `Usage`、错误码与 `retry_after_ms`），将 `response.id` 在全事件生命周期一致投影为受控别名。

---

## 5. 离线合成验收测试矩阵（上线前置门禁）

| 组别 | 核心测试刺激 | 通过标准 |
|---|---|---|
| **G1 覆盖与防漏** | 分别发送 HTTP JSON、HTTP SSE、下游 WS、独立 `/responses/compact` 及未注册模型请求 | 受管生成 100% 进入本插件 `upstream_adapter`；未覆盖路径或 `compact` 被前置拦截，**原生上游收包数 = 0** |
| **G2 双拓扑切号** | ① 多活池 `A1 → B2 → A3`（含同 ID 更新 `cred_rev`）；<br>② 单活池仅 1 个账号遇瞬时 429，随后停 A 启 B | ① `B2`、`A3` 均收到全新 UUID 且零旧号密文/头，`B2` 第 2 轮输入前缀与首轮确定性对齐；<br>② 单活 429 不踢唯一号、不乱升 `epoch`，换 B 后首包干净新建 |
| **G3 拼车与防复活** | 相同首句的两个身份并发；GC 淘汰记录后携原 `thread-id` 重连；`Possible` 阶段强杀插件进程 | 两身份零状态交叉；GC 后重连分配全新 UUID 不复活 `E1`；崩溃残留 `Possible` 不自动重放 |
| **G4 复杂协议边界** | 并行双工具乱序返回、内联多图 vs 异源 `file_id`、WS `generate:false` 空数组续接、64 KiB 跨块拆半个中文字符 SSE | 合法并行工具与跨块 SSE 零损坏；异源 `file_id`、裸 delta、仅旧 compact 密文全部本地 `409` 拦截，目标新号 **0 次出站** |
