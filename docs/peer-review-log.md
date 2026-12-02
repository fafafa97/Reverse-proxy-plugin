# 双模型三轮对抗式设计与契约审计台账（Peer Review Log）

本插件架构历经三轮独立盲写与源码契约级交叉审查收敛而成：

## Round 1：独立盲写对比
- **模型 A（Carbon）** 与 **模型 B（GPT-6.2-Astra）** 基于同一份四行状态表草案与 OpenAI Codex 客户端 / CPR SDK 原始资料独立输出初版设计。
- **共同结论**：单靠简单的请求头替换无法实现干净新建对话，必须同时处理 `input[]` 中的加密状态、父子线程关系、流中断水位与下游增量 WebSocket 缺上下文问题。

## Round 2：“零改宿主源码”纯插件化重构与双向互审
在锁定“不修改 `codex-proxy-rs` 宿主源码，纯做 `.cpr-plugin` 插件”硬约束后，双方交叉审查发现并解决了第一批核心问题：
1. **`host.state` 配额与无遍历接口限制**：SDK 单命名空间硬限 `<= 10,000` 条、`<= 16 MiB` 且无 `state.list` 接口 → 收敛为 **`b00..bff` 256 个固定分桶槽**，`maintenance` 可按固定槽号轮询 GC。
2. **隐藏跨号密文与 Sidecar 补全**：除 `type="reasoning"` 与 `compaction` 外，补齐普通消息密文、`encrypted_function_args` 及绑定 `AuthOwner` 的 `tool_results` sidecar 剥离，密文白名单改为纯密文字节 HMAC（不依赖易变 `id`）。
3. **`A1 → B2 → A3` 回切连接物理隔离**：启用 `upstream_adapter` v3 作为受管生成终端，Fresh 首轮不返回 `UpstreamContinuation`，杜绝回切时复用旧代闲置连接。
4. **“轮转号池”与“拼车单活”双模统一**：`scheduler` v3 在原号可用时 `Pick` 强粘性锁死，原号耗尽时仅在存在其他可用候选号时切新号（防止单活拼车模式遇瞬时 429 把唯一账号排除自锁）。

## Round 3：终稿源码契约查漏审计（修复 5 项 P0 + 11 项 P1）
由 GPT-6.2-Astra 对合并终稿与可视化图谱做最终契约挑刺，悉数合入 `docs/architecture.md`：
- **[已修复 P0-1] 适配器未命中静默回退原生**：增加 `attempt` 阶段 `AdapterCoverageGate` 与全传输注册矩阵，禁止受保护请求未命中适配器时悄悄走回原生 Provider。
- **[已修复 P0-2] 独立 `/responses/compact` 选号竞态**：由于 `upstream_adapter` 不接管独立压缩端点且前置 `http` 钩子无最终租约证明，受管域默认显式拒绝独立 `/responses/compact`。
- **[已修复 P0-3] 共享明文 Key 租户归属边界**：明确“拼车推荐一人一独立 Client Key 绑同组”，并提供 `sharedUntrustedKeyMode` 将共用明文 Key 强制降级为自包含无状态请求，不靠首句摘要猜身份。
- **[已修复 P0-4] GC 删除后重算确定性 UUID 复活旧代 + 崩溃重放**：改为每次新建/换代分配不可预测 `Uuid::now_v7()` 与 `session_incarnation`，并在网络发送前先 CAS 落盘 `Possible` 水位。
- **[已修复 P0-5] 完整性门禁前置全覆盖**：将 `PortabilityGate` 从“仅换号分支”提升至“首次、换号、同号断连重建”三条新建连接路径共用。
- **[已修复 P1 汇总]**：修正跨阶段真实可用字段映射表、闭合 `256 × 32 KiB = 8 MiB` 容量算术、补入 `secretFields: ["hmac_key"]`、覆盖 WS `client_metadata["x-codex-turn-state"]` 与 `generate: false` 预热帧、规范 64 KiB 流式跨块 SSE 解码与并行工具乱序配对校验。
