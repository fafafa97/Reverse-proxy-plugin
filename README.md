# Reverse-Proxy Session Isolator Plugin (`cpr.session-isolator`)

面向 `codex-proxy-rs`（CPR）网关的**零宿主侵入、双模式通用跨账号会话隔离与无损新建对话插件**设计规范。

本仓库提供经过三轮双模型对抗式设计与契约审计（Blind Design → Pure-Plugin Peer Review → R3 Contract & Edge-Case Audit）收敛的完整插件架构、全字段洗净规范、状态机与验收测试矩阵。

---

## 1. 解决什么核心痛点？

当反向代理网关上游挂载多个 OpenAI / Codex 账号时——无论是**多活轮转号池（Rotating Multi-Account Pool）**还是**多人拼车单活静态换号（Shared Single-Active Cutover）**——只要客户端（Codex CLI / IDE / SDK）拿着一个正在进行的“旧对话”落到了**另一个上游账号**（或原槽位更换了新账号凭据），直接转发原始报文会触发两类严重问题：

1. **跨账号协议冲突与密文剥离报错**：
   - 客户端请求头携带旧账号见过的 `session-id`、`thread-id`、`x-client-request-id`、`x-codex-turn-state`；
   - 请求体携带旧账号的 `prompt_cache_key`、`previous_response_id`，以及由**旧账号私钥/组织域签发的加密块**（`reasoning.encrypted_content`、`compaction`、函数加密参数、`tool_results` sidecar）和服务端对象 ID（`msg_...`、`fc_...`、`file_...`）；
   - 新账号收到后会触发 `input_transformations: reason = "organization_mismatch" | "end_user_mismatch"`、续接 404 错误或跨账号会话链关联。
2. **粗暴全删导致新账号 Prompt Cache 碎裂**：
   - 如果无脑在每一轮把所有 `reasoning` 块与会话 ID 全部随机化，换到新账号后的第 2、3、4… 轮不仅丢失工具调用思考链，还会打碎新账号的共享前缀缓存。

**本插件的核心目标**：**不修改网关宿主一行源码**，纯通过 `gateway-plugin-sdk` 插件机制，在账号未变时保持本代会话亲和与前缀稳定；一旦发生账号或凭据版本切换，**将旧对话在协议层彻底洗净并重构为新账号上的“全新首轮对话”**，且从新账号的第 2 轮起继续保持确定性前缀复用。

---

## 2. 系统全景架构图

### 2.1 全景模块与数据流图

![系统全景架构图](./docs/assets/architecture.svg)

<details>
<summary>展开查看 Mermaid 源码</summary>

```mermaid
flowchart TD
    subgraph Clients["下游客户端层"]
        C_HTTP["HTTP JSON / SSE 客户端 (POST /v1/responses)"]
        C_WS["WebSocket 客户端 (Full / Delta / Prewarm)"]
    end

    subgraph Plugin["codex-proxy-rs 宿主 + cpr.session-isolator 插件"]
        IN_HTTP["1a. middleware v5: http (入口边界检查 / 禁用独立 compact)"]
        IN_WS["1b. middleware v5: websocket (逐消息识别预热与控制帧)"]
        REQ["2. middleware v5: request (提取租户 Locator / 执行完整性门禁 PortabilityGate)"]
        SCHED["3. scheduler v3 (原号健康则 Pick 粘性锁死 / 耗尽且有备选号则切新号 / 单活无备选保留原号)"]
        ATT["4. middleware v5: attempt + retry_policy v2 (AdapterCoverageGate 防漏回原生 / 半截流中断强制 Stop)"]
        ADAPTER["5. upstream_adapter v3: execute (核验实租 account_id + cred_rev / 两阶段 CAS / 白名单正向重建报文)"]
        LEDGER["host.state: ledger (b00..bff 256 分桶槽 / 8 MiB 闭合配额 / 零明文落盘)"]
        OBS["异步旁路: observer v2 (request_completed 终态对账)"]
        MAINT["独立定时: maintenance v1 (轮询 b00..bff 回收过期已完成记录)"]
    end

    subgraph Upstream["上游 OpenAI 账号层"]
        U_A["账号 A ($500) - 独立连接与 UUID_E1"]
        U_B["账号 B ($500) - 独立连接与 UUID_E2"]
    end

    C_HTTP --> IN_HTTP
    C_WS --> IN_WS
    IN_HTTP --> REQ
    IN_WS --> REQ
    REQ --> SCHED
    SCHED --> ATT
    ATT --> ADAPTER
    REQ -.->|"读取上次归属"| LEDGER
    ADAPTER -->|"发前 Possible 预占 / 终态 Committed 提交"| LEDGER
    OBS -.->|"终态核对"| LEDGER
    MAINT -.->|"跳过在途项并回收过期项"| LEDGER
    ADAPTER -->|"同代续聊 (Now == Old)"| U_A
    ADAPTER -->|"换代新建对话 (Now != Old, epoch+1)"| U_B
```

</details>

### 2.2 五分支请求决策流程图

![五分支请求决策流程图](./docs/assets/decision-flow.svg)

<details>
<summary>展开查看 Mermaid 源码</summary>

```mermaid
flowchart TD
    S["收到受管请求"] --> G1{"是否为独立 compact 或未覆盖端点?"}
    G1 -->|"是"| R_DENY["直接拒绝 (0 次出站, 严防落回原生)"]
    G1 -->|"否"| G2{"是否为原连接有效 ConnectionLocal 续接?"}

    G2 -->|"是 (分支 B: 同号原连接续聊)"| CONT_WS["保持 epoch 与本代 UUID 不变 / 复用原连接继续对话"]
    G2 -->|"否 (首次 / 换号 / 断连重建)"| GATE{"PortabilityGate: 是否具备完整可移植历史?"}

    GATE -->|"否 (裸 delta / 旧 compact 密文 / 异源 file_id)"| R_409["返回 409 history_required 或 attachment_required (新号 0 次出站)"]
    GATE -->|"是"| OWN{"对比账本旧归属 Old 与实租 Now (account_id + cred_rev)"}

    OWN -->|"首次出现 (分支 A)"| NEW_E1["建 epoch=1 + 全新随机 UUID_E1 / 剥离外来密文与客户端环境头 / 发起纯净首轮"]
    OWN -->|"Now == Old (分支 C: 同号断连重建)"| REBUILD_SAME["保持 epoch 与 UUID_E 不变 / 保留本代白名单密文重连发送"]
    OWN -->|"Now != Old (分支 D: 轮转切号 / 拼车换新号 / A-B-A)"| ROLLOVER["推进 epoch+1 + 全新随机 UUID_New / 清空密文白名单 / 正向构造新账号首轮对话"]
```

</details>

### 2.3 终端直读版数据流与五分支决策树

```text
收到受管请求
  │
  ├─ 1. [入口边界检查] 独立 /responses/compact 或未知旁路端点 ──▶ 直接拒绝（0 次出站，防静默回退原生）
  │
  ├─ 2. [身份与完整性门禁 PortabilityGate]（首次、换号、断连重建均必过此门！）
  │     • 若为共享不可信 Key 模式且无独立认证子身份 ──▶ 降级为一次性自包含请求（不跨轮读旧状态）
  │     • 若非原连接有效续接，检查是否具备完整可移植历史（无裸 previous_response_id delta、
  │       无孤立旧 compact 密文、无异源 file_id / item_reference、工具调用成对闭合）：
  │       └─ 不满足 ──▶ 本地终止并返回 409 history_required / attachment_required（新号 0 次出站）
  │
  ├─ 3. [自适应选号 + 实租凭据核验] 对比账本 Old=(Acct_Old, Rev_Old) 与实选 Now=(Acct_Now, Rev_Now)
  │     │
  │     ├──▶ 【分支 A：首次出现】
  │     │      分配全新 incarnation_nonce 与随机 UUID_E1（epoch=1，白名单为空），
  │     │      发前 CAS 标 Possible，剥离首包一切外来密文与客户端本地指纹头，发起纯净首轮。
  │     │
  │     ├──▶ 【分支 B：同会话 + 同 (account_id, cred_rev) + 原连接续接有效】
  │     │      保持 epoch 与 UUID_E 不变，剔除历史旧代密文，保留本代白名单密文继续对话。
  │     │
  │     ├──▶ 【分支 C：同会话 + 同 (account_id, cred_rev)，但原上游连接已断开/淘汰】
  │     │      保持 epoch 与 UUID_E 不变，通过 PortabilityGate 后以含本代白名单密文的完整历史重连发送。
  │     │
  │     └──▶ 【分支 D：同会话，但 (account_id, cred_rev) 发生改变！（轮转切号 / 拼车换新号 / A→B→A）】
  │            推进 epoch = old + 1（哪怕切回老号 A 也绝不复用旧 epoch！），
  │            生成全新随机 UUID_E_New，清空密文白名单，不附带任何旧 continuation，
  │            将完整可见消息与闭合工具对按白名单正向构造为【新账号的第 1 轮全新对话】发出！
  │
  └─ 4. [流中异常门禁] 一旦进入 Possible / 已发出半截流后中断 ──▶ retry_policy 强制 Stop，绝不跨号拼流。
```

---

## 3. 报文清洗前后对比（换号瞬间发生了什么？）

```text
==================== 客户端发入的原始报文（带旧号 A 状态） ====================
Headers:
  session-id: 019ac000-aaaa-7000-...           <-- 账号 A 见过的会话 ID
  thread-id:  019ac000-aaaa-7000-...           <-- 账号 A 见过的线程 ID
  x-client-request-id: 019ac000-aaaa-7000-...  <-- 默认同 thread-id
  x-codex-turn-state: ts_from_acct_A           <-- 账号 A 签发的回合粘性令牌
  x-codex-installation-id: inst-local-001      <-- 客户端本机持久化安装 ID
  x-codex-window-id: win-01                    <-- 客户端窗口 ID
  x-codex-turn-metadata: {"session_id":...,"workspaces":{"git_url":...}}

Body JSON:
  {
    "model": "gpt-6.2-sol",
    "store": false,
    "prompt_cache_key": "019ac000-aaaa-7000-...",
    "previous_response_id": "resp_from_acct_A",
    "client_metadata": { "x-codex-turn-state": "...", "installation_id": "...", "thread_id": "..." },
    "tools": [ ... ],
    "input": [
      { "role": "developer", "content": "系统指令..." },
      { "id": "msg_A1", "role": "user", "content": "洛杉矶天气" },
      { "id": "rs_A1",  "type": "reasoning", "encrypted_content": "ENC_BY_A..." },
      { "id": "fc_A1",  "type": "function_call", "call_id": "call_1", "name": "weather", "arguments": "{...}" },
      { "type": "function_call_output", "call_id": "call_1", "output": "晴 22℃",
        "internal_chat_message_metadata_passthrough": { "tool_results": ... } },
      { "id": "msg_A2", "role": "assistant", "content": "今天洛杉矶晴，22℃。" },
      { "role": "user", "content": "明天呢？" }
    ]
  }

==================== 插件正向重构后发给【新账号 B】的报文 ====================
Headers:
  Authorization: Bearer <宿主注入的账号 B 凭据>
  session-id: 019ac999-bbbb-7000-...           <-- 全新随机 UUID_E2（与旧号零关联）
  thread-id:  019ac999-bbbb-7000-...           <-- 全新随机 UUID_E2
  x-client-request-id: 019ac999-bbbb-7000-...  <-- 同步更新
  (x-codex-turn-state / installation-id / window-id / turn-metadata 全部不转发)

Body JSON:
  {
    "model": "gpt-6.2-sol",
    "store": false,
    "prompt_cache_key": "019ac999-bbbb-7000-...",
    "tools": [ ... ],
    "input": [
      { "role": "developer", "content": "系统指令..." },
      { "role": "user", "content": "洛杉矶天气" },
      { "type": "function_call", "call_id": "call_1", "name": "weather", "arguments": "{...}" },
      { "type": "function_call_output", "call_id": "call_1", "output": "晴 22℃" },
      { "role": "assistant", "content": "今天洛杉矶晴，22℃。" },
      { "role": "user", "content": "明天呢？" }
    ]
  }
```

---

## 4. 仓库目录结构

- [`docs/architecture.md`](./docs/architecture.md)：完整工程实现规范（跨阶段关联契约、256 分桶两阶段 CAS 账本、双模自适应选号、白名单正向投影、流式编解码与验收矩阵）。
- [`docs/peer-review-log.md`](./docs/peer-review-log.md)：三轮双模型独立设计、交叉互审与源码契约查漏的完整修正台账。
- [`manifest/plugin.example.json`](./manifest/plugin.example.json)：符合 SDK `Manifest::from_author_slice` 配额与结构校验的作者清单模板。
