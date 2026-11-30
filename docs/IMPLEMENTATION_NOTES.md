# 实现说明：spec 未定 / 与 spec 不同之处

写报告和答辩时用。按「是否影响安全论证」排序。

## 第二赛道新增（生命周期与可问责）

- **frost-core 3.0.0 的 `refresh_share` 不更新 KeyPackage 里的 verifying_share**（只更新签名份额）。
  FROST 签名不受影响（聚合用公钥包里的值），但任何用到该字段的代码都会出错。sidecar 刷新/修复后
  用 s·B 重建 KeyPackage（`rebuild()`），Rust 单测覆盖。可以写进报告当作实现经验，或向上游报告。
- **刷新不能对付"仍在 A 里的攻击者"**：攻击者既有旧 s_A 又能看到刷新增量。所以 `rotate_agent`
  = 在全新 A 实例上 G+R 修复份额 → 三方刷新；日常主动轮换才只做刷新。
- **G 最后提交**：A、R 必须先用新份额对 `commit:<cid>` 做证明，G 才应用自己的刷新增量，避免把 A/R 搁浅。
- **份额即凭证**：A→G 每个请求都带用 s_A 签的头（`IBTC-Auth`），G 用公钥包里 A 的验证份额校验，
  60 s 时间窗 + nonce 防重放。刷新后旧份额连 G 都连不上。代价约 +1 ms/次签名（3 次证明）。
- **设备恢复需要 R + 时间锁**（默认 24 h），旧设备可在期间取消；用户设备不能单独把权限交给新设备。
- **吊销是终态**：K_U 或 R 都能吊销；之后 G 永不联签，DID 文档 `status=revoked`；verifier 的密钥缓存
  TTL 默认 60 s（之前的缺陷：缓存永不过期，撤销对 V 不生效）。
- **透明日志**：审计链条目同时是 RFC 6962 Merkle 树叶子；DID 文档发布 `{size, root, sig}`。
  `sig` 是 G 用 s_G 做的份额证明；DID 文档同时公开三个验证份额，任何人可用拉格朗日插值检查
  `Y = 2·V_A − V_G`、`2·Y = 3·V_A − V_R`，所以检查点签名绑定到身份，但 Y 本身从不签它。
  **一致性证明**：`/v1/transparency/consistency?first=&second=`（RFC 6962 §2.1.2 生成、RFC 9162
  §2.1.4.2 验证，对 1..40 的所有 (m,n) 穷举测过）。严格 verifier（`require_receipt`，或
  `check_consistency=True`）要求每个新检查点能接上它上次见过的；接不上（改前缀、同长不同根、
  回滚变短）→ 该 DID 永久不信任（`log_fork`），两份签名检查点留作证据；同长不同根时
  `checkpoint.is_fork` 可让第三方独立验证。**仍未实现见证者之间的 gossip**：只有「同一个 verifier
  前后看到不同历史」能被发现，两个 verifier 各看一份要靠交换检查点。
  刷新会改变验证份额，所以 DID 文档的 `shares` 字段会变（Y、verificationMethod 不变）。
- **严格回执模式会让 V 多一次往返**到 G（进程内 ~4–5 ms，含一致性证明），且 G 不可用时严格 V 会
  拒签（fail-closed）。
- **争议包**先记录 `disclosed` 再生成，保证包里的检查点等于当时 DID 文档发布的那个。
- 设备审批改为**从被签字节本地渲染**；与 G 显示不一致时直接拒绝。
- **A↔G 走双向 TLS 1.3**：G 一个进程两个监听（`guard/serve.py`）：8100 公共 HTTP（did:web、
  审批页、用户命令），8110 要求客户端证书（A、恢复工具）。配置 TLS 后 `/v1/sign-requests*` 和
  `/v1/lifecycle/*` 在明文端口一律 403 `tls_required`。TLS 只管机密性和钉住 G，**不授权 A**：
  A 仍要逐请求证明份额；demo 里攻击者拿着 A 主机上的 TLS 证书 + 被盗旧份额，照样 401。
  更换 A 时不轮换 TLS 证书，正是因为身份凭证是份额。本地 CA 由 `make keys` 生成，签发后删 CA 私钥。
  延迟 p50 从 15.6 ms（明文）到 16.1 ms。
- **身份有效期（过期/续期）**：设备注册即「签发」，审计日志 `device` 事件记 `valid_until`
  （默认 90 天，`lifecycle.identity_validity_seconds`）。到期后 G 拒签（`expired_identity`），
  DID 文档 `status=expired`；verifier 用缓存文档里的 `valid_until` **本地**判过期，不需要再取文档、
  不依赖 G 在线。只有 K_U 能续期（`/v1/lifecycle/renew`，上限 now+有效期，过期后也能续）；
  R 不能续，所以「R 被盗 + 设备丢失」最终以过期收场。吊销仍是终态。与吊销不同，verifier 不把
  过期永久记住（用户可能续期），缓存判过期时会重取一次文档。
- **双向认证（商家 → agent）**：商家在自己的 did:web 文档发布 Ed25519 `authentication` 密钥，
  每个 NLIP 回复附 `ibtc-counterparty-proof/1`（对 agent 的新鲜 challenge、子格式、内容哈希签名）。
  agent 按**它期望的 DID**（用户指定，或报价自称的 DID 且必须等于收款方）取密钥，失败的回复在进入
  LLM 前丢弃。订单结果带 `msg_h`，等于商家签名的收据（不可抵赖）。签名 0.02 ms、验证 0.04 ms
  （不含取文档），证明 329 B。本地用固定表把商家 DID 映射到端口，代替 DNS+TLS。
  **认证 ≠ 诚实**：恶意商家照样能通过认证，注入照样靠 G 拦（有测试）。

## 派生身份（pairwise identities）

- **构造**：对每个对手方 c，G 抽一条随机直线 g_c(z) = t_c + a_c·z（两个随机标量，连同注册事件写进
  主审计日志，重放即可恢复）。份额 i 平移 g_c(i)：s_i' = s_i + g_c(i)，仍在 0 处插值为 x + t_c，
  法定人数签出的是 Y_c = Y + t_c·B 下的普通 Ed25519 签名；验证份额为 V_i + g_c(i)·B。sidecar 的
  round2 / aggregate / prove / pubkey 接受可选 `tweak_hex` + `tweak_slope_hex`，现场算平移后的
  KeyPackage / PublicKeyPackage，不落盘。
- **为什么必须是直线而不是同一个常数（我们自己踩过的坑）**：最初实现给三份都加同一个 t_c，
  DID 文档里 V_i' − Y_c = V_i − Y 对同一用户的所有派生身份都相同——两个商家一减就能关联，100%。
  原测试只比较原始值，没发现。改成直线后 (t_c, a_c) 均匀 ⇒ 发布的 (Y_c, V_A', V_G', V_R') 是与基础
  密钥独立的均匀随机一致共享（信息论意义的不可关联；论文 Lemma 1 / Theorem 4）。测试与评测现在比较
  原始值 **以及所有发布点之间的差**。同理，派生 DID 文档不再带根身份的 `valid_until`（同一个精确
  时间戳也能关联）；过期仍由 G 对所有身份执行。
- **刷新后要换斜率（第二个坑，审计证明时发现）**：份额刷新加零共享 δ(z)=a·z，若派生身份的斜率不变，
  每个派生文档的验证份额都移动同一个 a·i·B（根文档也一样）——商家比对刷新前后的文档就能关联。
  现在每次刷新提交后 G 给所有派生身份换新斜率（主日志事件 `pseudonyms_resloped`），移动量变成
  (a + a_c' − a_c)·i·B，彼此独立。A 不再缓存斜率：G 在每个请求的批准响应里给出本请求用的 (t, a)，
  两边用同一份快照。测试做了变异检验（去掉换斜率 / 斜率置零时相应测试都会失败）。
- **安全证明依赖的两个代码不变量**（论文 Theorem "Multi-identity unforgeability"）：
  C1 每次签名会话用哪个身份，在 G 产生第一轮承诺之前就已确定（`guard/app.py` 选身份处有注释）；
  C2 G 只签、验证方只接受 JCS 编码的 JSON 对象（首字节 `{`，`signing_bytes` 有注释）。在这两点下，
  "门限 + 持久偏移"的跨身份不可伪造性与"G 额外的份额签名"都能紧归约到普通 FROST 不可伪造性
  （随机预言模型，域拆分）。改这两处代码前先看证明。
- **相关密钥安全**：Ed25519 的挑战 H(R, A, m) 包含实际签名密钥的公钥，正是 Morita 等（ePrint
  2015/1135, Thm 3）证明能抵抗敌手自选仿射偏移的修改（单签名者）；门限 + 持久保密偏移没有现成证明。
- **谁决定用哪个身份**：只有 G。A 通过 `POST /v1/sign-requests/identity`（mTLS + 份额认证）按
  verifier_id 取身份；G 对每个请求再查一遍：pairwise 身份只能对它绑定的那个 verifier 用
  （`pseudonym_mismatch`），pairwise 模式下根身份一律拒（`pairwise_required`）——被劫持的 LLM 或被
  攻陷的 A 都没法用同一身份把两个商家串起来。t_c 下发给 A：A 持有 s_A，本来就在用户一侧。
- **为什么每个身份要单独的日志**：共享 Merkle 根、共享哈希链 `prev`、共享序号都能让两个商家比对出
  同一用户。每个派生身份的日志是主日志的纯函数（`Registry.replay`，有测试保证重放一致），检查点
  用 s_G + g_c(2) 签，DID 文档发布平移后的验证份额 V_i + g_c(i)·B——仍然插值到 Y_c，所以
  `checkpoint.verified_checkpoint`、严格 verifier 的一致性检查原样可用。根来源 `/v1/receipts`
  对派生身份的签名返回 404（否则就确认了关联）。
- **关联证明**：`/v1/pseudonyms/link`（K_U 命令）返回 {root Y, Y_c, t_c, 派生 DID} 以及主日志里
  注册记录的包含证明。验证只需检查 Y_c − Y = t_c·B。含义：能以 Y_c 签名的恰好是控制 Y 的法定人数，
  所以 Y_c 下的签名可归责到 Y。注意任何人都能对任意 Y 造出 Y + t·B 和对应"证明"——但没有 Y 的
  法定人数就签不出 Y_c 下的签名，所以这不影响归责方向。争议包对派生签名额外带注册记录，
  `judge(..., root=(did, Y))` 验证关联。
- **生命周期一次覆盖全部**：刷新/修复只做在基础份额上，所有派生身份同时轮换（Y_c、DID 不变，
  发布的份额变）；根吊销 = 全部吊销；也可只吊销一个（`/v1/pseudonyms/revoke`）。过期继承根身份（由 G 执行，派生文档不公开时间戳）。
- **元数据仍会关联（未解决）**：所有派生 DID 都在 G 运营方的主机名下（did:web:<host>:p:<label>），
  匿名集是该运营方的全部用户；单用户 demo 里主机名就能关联。还有时间、IP、支付通道等侧信道。
  商家账户绑定派生 DID 是"首次接触即注册"（`Verifier.enroll`），密钥仍只取自该 DID 的 did:web 文档。
- **默认关闭**（`policy.identity.pairwise`），demo 场景 0–7 用根身份；场景 8 在同一组 live sidecar 上
  起一个 pairwise 模式的进程内 G。

- **按类别授权的包络项要用登记表判**：包络项写 `payee_class` 时，仲裁方必须用用户所依赖的收款方
  登记表确认类别（`judge(..., registry=...)`），否则判 `unauthorized`——以前会直接放行任意收款方。
  仲裁只判单笔是否落在某一项内，不复核累计预算（只有 G 记账）。
- **仲裁方钉住用户设备钥**：`judge(..., device=K_U)` 拒绝记录里设备钥与用户出示的不一致的证据包，
  这样恶意 G 往日志里写一个自己的"设备钥"也赢不了争议（论文 Theorem 3(iii) 依赖这一点）。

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

- 商家签名收据尚未接入仲裁者（`judge` 只看用户侧证据）。
- 仪式中转给 A、R 的材料未端到端加密到接收方（到 G 这一段已是 mTLS）。
- Q1 后半句「换钥声明必须由旧 Y 签名」：现在的设计是 Y 永不更换（只换份额），因此不需要；
  若要真正换 Y（例如曲线迁移），仍需此流程。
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
