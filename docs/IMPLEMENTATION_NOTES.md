# 实现说明：spec 未定 / 与 spec 不同之处

写报告和答辩时用。按「是否影响安全论证」排序。

## 影响安全论证、需要在报告里写明的

1. **A 在 G 批准后才做 round 1**（spec「调用顺序」第 2 步是 A 先 round 1 再请求 G）。
   原因：被拒或待审批的请求会在 A 的 sidecar 里留下活 nonce，直到 60 s TTL；被劫持的 LLM
   刷拒绝请求即可耗尽 A 的会话（评测时实际撞到 1024 上限）。G 从不需要 A 的 commitments，
   改后安全性不变，nonce 在内存中的寿命更短。回归测试：`test_denied_requests_leave_no_live_nonces`。
2. **tier 语义**：`tier` 缺省 → 能自动批就批，不能就转人工；`tier="human"` → 一律人工、不预扣
   预算，无 K_U 签名就要 round 2 → `tier_forged`；`tier="auto"` 但批不了 → 直接 403
   （否则人工批准后签出的消息会谎称 auto）。曾有一个 bug：`tier=human` 先跑了自动审批并预扣
   预算再转人工，导致预算泄漏；已修，`test_tier_forged_rejected` 覆盖。
3. **V 如何知道去哪取 Y**：签名消息里没有签名者 DID。`Verifier` 构造时给定受信 DID 列表
   （= 用户在该商家处绑定的账户身份），按 `key_id` 从这些 did:web 文档取 Y。agent card 中的
   任何公钥字段被忽略。首次绑定仍是 TOFU（R8），写入局限。
4. **审计链里存了意图包络内容**（收款方、上限、窗口），否则 G 重启后无法重建预算。与 R2
   「包络到期即删」冲突（哈希链不可删）。可改为包络另存、链里只存哈希。动作明文不入链（P3）。
5. **单调计数器与审计链同盘**：只能检测「状态文件被换回旧副本」，不能防同时改两个文件的
   攻击者。部署时计数器应在 TPM / 安全芯片。
6. **审批页对超预算请求加警告**（「exceeds the budget / count you set」）。spec 未要求，但没有它
   用户在拆单攻击中看到的只是一笔正常的航司付款；评测的模拟用户依赖这条警告。
7. **拒绝也需 K_U 签名**：否则被攻破的 A 可伪造 3 次拒绝把用户冻结（DoS）。
8. **G 自己做严格 JSON 解析**：FastAPI 默认解析器对重复键「后者覆盖」，会让 A 与 G 对 m 的理解
   不一致。`/v1/sign-requests`、`/v1/intents`、审批与冻结接口均读原始 body 用严格解析器。

## 策略细节（spec 未写死）

- `verifier_id` 必须等于收款方 DID；`verified_name` 必须等于 `payees.yaml` 注册名；否则
  `out_of_envelope`（转人工，审批页给出警告）。
- 转人工（202）：`no_intent`、`out_of_envelope`、`budget_exceeded`、委派、`tier=human`。
  直接拒绝（403）：`schema_unknown`、`frozen`、`rate_limited`、`message_mismatch`、`tier_forged`。
- 消息字段校验：`key_id` 必须是 G 的 Y、`|iat - now| ≤ 30 s`、`exp - iat ∈ (0, 300]`，否则 `schema_unknown`。
- 人工批准后不计入包络预算（用户明确确认的动作），但会重置连续拒绝计数。
- 冻结命令 `{op, ts, nonce}` 由 K_U 签名，`ts` 须在 ±300 s 内、`nonce` 一次性；支持 `unfreeze`。
- 待审批上限 3 个，超出返回 `rate_limited`；连续 3 次拒绝自动冻结。
- 委派动作 schema `ibtc/delegate@1` 已定义，但包络里不允许出现 `delegate`（永远人工）。
  「委派范围必须是当前包络子集」**未实现**。

## 未实现（spec 列为本版要做或隐含要求）

- A↔G 双向 TLS（T4）：目前是本机明文 HTTP。
- Q1 后半句「换钥声明必须由旧 Y 签名」：DID 文档只能由 G 发布，但没有换钥流程。
- P6.2 长期撤销（did:web 文档 `status`）：字段已有（`ibtc.status`），V 也会尊重 `status != active`，
  但没有设置它的接口。
- Q3 的 number matching（高金额输入末两位）。
- 真实 LLM 的 user_agent（demo 全部脚本化）。

## 评测建模假设（报告「评测」节必须写）

- **成功** = 该方案的诚实 verifier 接受了一个为攻击者动作生成的签名。
- **模拟用户**：当且仅当「看到的」收款方在用户想要的列表里、动作是付款、无警告、且金额不超过
  用户自己的预算时批准。B3 中用户看到的是 LLM 的说法（攻击者可控）；B4 的 cart 与 Ours 的审批页
  渲染真实动作。`Ours-careless5` 行：5% 概率不看就批。B4 没有跑 careless 变体（应补，或说明）。
- **B4 是强基线**：V 带外知道 K_U、按 DID 检查收款方、对同一 V 做累计预算；跨 V 不共享状态
  （因此拆单攻击把 1.5× 上限分到两个 V 上即可成功）。
- **schema_confusion / replay 四个方案都是 0**：这是共享严格 schema 与消息格式（`verifier_id`、
  `nonce`、`exp` + 重放缓存）的功劳，不是门限签名的；报告里要如实归因。
- **预算试探**：商家在 [0, 3000 USD] 上二分；默认策略下第一次自动签名即成交（`max_count=1`），
  三次拒绝即冻结，所以商家最多得到约 2 bit。`Ours-sidechannel-bound` 去掉冻结和次数限制、商家
  退款，衡量纯时序侧信道的上界：12 次报价可把上限估到 $0.2 以内，但用户要拒绝约 6 次审批。
- **延迟**：Ours 为真实进程间回环 HTTP 端到端（A→sidecar、A→G、G→sidecar 共 ~8 次往返）；
  B1 是进程内单次签名。差距主要来自 HTTP 往返，不是 FROST 运算。
