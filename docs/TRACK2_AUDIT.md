# 面向第二赛道（Agent identity and authentication）的设计审计

2026-11-27。依据：赛道页面五条要求、现有实现（commit 8ef338f）、网上检索（来源见文末）。

## 0 结论先行

1. **定位要改**：从"防劫持的授权方案"改成"**意图绑定的 agent 身份**：一个跨组织可验证、
   生命周期完整、且由用户而非 agent 平台控制的 agent 身份"。防劫持是这个身份机制的安全收益。
2. **最近的先行工作 KITA（arXiv 2609.05901，2026-09）** 也做了"LLM agent 的门限签名、份额不在模型进程"。
   我们必须在报告里正面对比，差异点足够清楚（见 §2），但不能再声称"首个门限签名 agent"。
3. **最大缺口是凭证生命周期**（轮换、恢复、撤销）——赛道明文要求，而检索未发现任何工作做
   "agent 身份公钥不变、托管份额轮换"。这是我们最该补、也最有新意的部分。
4. 审计发现 **3 个实际缺陷**（§3），其中撤销不生效是硬伤，必须修。

## 1 对照赛道五条要求

| 赛道要求 | 现状 | 判断 |
|---|---|---|
| 用户/agent/服务间可互操作的身份与认证 | 标准 Ed25519 + did:web；V 零改动 | 强项（KITA 需 BLS 验证器，ASU 需 WebAuthn 检查） |
| 身份建立、发现、凭证、跨域信任 | Y 只来自 G 的 did:web；包络是用户签发的凭证 | **发现弱**：无 agent card；商家身份靠静态 YAML |
| 生命周期：签发/轮换/过期/撤销/恢复 | 签发、过期有；撤销仅冻结 | **缺**：轮换、恢复未实现；did:web 撤销对 V 不生效（缺陷 1） |
| 用户→agent、agent→agent 认证（多方） | 用户→agent 有；agent→商家单向 | **缺**：商家报价无签名；G 不认证 A（缺陷 3） |
| 隐私、可用性、部署、可问责的权衡 | 隐私与可用性有量化 | **可问责弱**：S1/S5 依赖"G 诚实"，无外部可验证机制 |

## 2 相关工作与差异（检索结果）

**最接近的三篇（已读原文）**

| | KITA 2609.05901 | ASU 2610.21063 | A-VIP 2609.11757 | 本方案 |
|---|---|---|---|---|
| 核心 | LLM 审查者委员会门限签名 | 审批绑定动作效果 + 可信渲染 | AP2 的 whisper 攻击与绑定防御 | 意图绑定的门限 agent 身份 |
| 签名/验证方改动 | BLS12-381，验证方必须改 | WebAuthn 断言 | AP2 mandate（P-256） | **标准 Ed25519，零改动** |
| agent 是否持份额 | 否 | 否（仅会话令牌） | — | 是（A 与 G 缺一不可） |
| 守卫是否用 LLM | 是（概率性误批） | 否 | 部分（内容扫描） | **否（确定性）** |
| 累计/跨 verifier 预算 | 否 | 未确认 | 否（仅单笔） | **是** |
| 身份发现 | 认证注册 | WebAuthn 注册 | 商家 DID | did:web（用户控制） |
| 公钥不变的轮换 | 否（每个 epoch 换新钥） | 否 | 否 | **是（待实现）** |
| 意图对对手保密 | 否 | 否 | 部分（隐藏用户 ID） | **是（量化了试探）** |
| 第三方可验证回执 | 有日志 | 有（P5） | 否 | 哈希链（待外部化） |
| 形式化 | — | Tamarin 53 引理 | TLC | 无 |

**需要从它们吸收的**
- ASU：设备必须**从被签字节本地渲染**，不能信别处渲染好的字段（我们恰好违反，缺陷 2）；
  审批轰炸在其模型下仍有 45–60% 成功率 → 我们的"3 个待审批 + 3 次拒绝冻结"值得在报告里对比。
- A-VIP：**Selection 攻击**（在预算和白名单内选了用户不想要的那个）是所有包络方案的残余风险，
  它们自己也只能提示不能阻止 → 写进局限，和我们的"包络内作恶"合并。
- KITA：其门限约束 f < t ≤ n−f 在 2-of-3 时正好在边界上；它的 epoch 换钥恰好反衬我们"身份不变"。

**标准/产业背景（报告 Problem 节用）**
- IETF：`draft-ietf-wimse-aims`（WIMSE 已采纳，agent 即 workload）、`draft-klrc-aiagent-auth`、
  `draft-pandey-agent-identity`。共识是 agent 身份 = workload 身份 + OAuth 委派；
  **都假设 agent 持有自己的密钥**——正是我们攻击的假设。
- OpenID Foundation《Identity Management for Agentic AI》：点名递归委派与跨域信任缺乏机制；未谈撤销。
- A2A 签名 agent card（JWS）：只证明完整性不证明身份（a2a Issue #1672 未解决），无撤销机制。
- Visa TAP / Mastercard Agent Pay：Web Bot Auth（RFC 9421）+ 中心化密钥目录；Mastercard + Google
  的 Verifiable Intent（2026-03）把意图做成选择性披露的凭证——意图仍交给对手方，与我们的 P1 相反。
- 透明日志：`draft-maintainer-1f916-agent-record`（agent 的 CT，要求 bind/rotate/revoke 入日志）、
  `draft-hood-agtp-log`（SCITT 回执）。**没有一个把透明日志和门限联签结合**。
- MPC agent 钱包（guardian-wallet、mpc-agent-wallet 等）：同样是"agent 份额 + 策略共签"，
  但链上专用、无用户意图包络、无身份/发现/生命周期设计 → 写进相关工作，避免被说"MPC 钱包早就有"。
- FROST 份额刷新本身是已知技术（proactive secret sharing、D-FROST、frost-core `refresh`/`repairable`），
  **新意在于把它用作 agent 身份的生命周期机制**，而不是刷新本身。

## 3 审计发现的缺陷（建议全部修）

1. **撤销不生效（硬伤）**：`verifier/lib.py` 只在遇到未知 `key_id` 时才重新拉 DID 文档，
   一旦缓存了 Y，DID 文档改成 `revoked` 后 V 仍然接受。需要缓存 TTL（如 60 s）或按状态强制刷新，
   并加测试"撤销后 N 秒内拒绝"。
2. **设备显示的是 G 算好的字段**：`user_device/flows.py` 用 `body["fields"]` 做决定，
   而不是从 `m` 本地渲染。按 ASU 的结论，信任点应该是设备。修法：设备本地 `render.fields(m)`，
   并与 G 页面不一致时报警。
3. **G 不认证 A**：任何能连到 G 的进程都能发起签名请求、消耗预算、触发审批（单靠它签不出来，
   但能 DoS 和刷审批）。修法见创新点 C。

## 4 创新点（按对第二赛道的贴合度排序）

**A. 托管轮换、身份不变（Stable identity, rotating custody）——核心，必做**
- 轮换：G+R 用 FROST 刷新给 A、G、R 重发份额，Y 和 DID 不变；旧 s_A 立即作废。
- 恢复：A 丢失份额 → G+R 用 `repairable` 修复；用户设备丢失 → **G+R 用群密钥 Y 签一条
  "K_U → K_U′"的换设备声明**（不需要 A，被攻破的 A 无法阻挠恢复，也无法单独换设备）。
- 撤销：分三级——冻结（G 拒签，即时）、轮换（份额作废，身份保留）、身份撤销
  （did:web `status=revoked`，由 A+G 或 G+R 用 Y 签名的撤销声明，防止有人伪造撤销）。
- 每个生命周期事件写入 G 的哈希链。
- 评测：旧份额在刷新前可签、刷新后不可签；verifier 全程无改动、无感知；恢复延迟。

**B. 联签透明日志（Co-signing transparency）——可问责，强烈推荐**
- G 把审计链头发布到 did:web 文档；每条签名在链里有 H(m) 条目。
- 关键性质：**有效签名必须有 G 的份额**，所以"存在一个链里没有的有效签名" ⇒ 要么 R 泄露（A+R 绕过 G），
  要么 G 的日志不完整。用户或监控方拿任意签名去查包含证明即可发现。
- V 可**选择性**要求包含证明（opt-in，不破坏零改动）。
- 把 S1/S5 的前提从"G 诚实"弱化为"G 可被发现作恶"，直接回应"G 是新的信任点"。
- 与 agent-record / AGTP-LOG 草案对齐（它们要求 bind/rotate/revoke 事件入日志）。

**C. 份额即凭证的信道认证（Share-bound channel authentication）——小而巧**
- A 向 G 请求时，用 s_A 对应的 FROST verifying share（公钥包里公开）做 Schnorr 证明，
  G 据此认证 A。不需要另发 mTLS 证书。
- 份额刷新时信道凭证自动随之轮换，生命周期只有一个；修掉缺陷 3。

**D. 双向 agent 认证（NLIP 上的 identity-bound offers）**
- 商家用自己的 did:web 密钥签 NLIP 报价；用户 agent 验证后，`verified_name` 由 did:web 的域名推出，
  YAML 注册表只作为信任根后备。
- A 发布只引用 DID 的 agent card（可选签名），补全"发现"。
- 顺带挡住 A-VIP 的 Vault/Branded 类攻击（收款方绑定到展示报价的那个商家）。

**E. NLIP 身份扩展草案**
- 把 `ibtc-signed-action/1`、签名报价、agent card、生命周期声明写成一页的 NLIP（ECMA-430）扩展草案，
  作为报告附录。赛道页说优秀设计会并入 NLIP 标准，这直接对应"可互操作"和 20% 的生态分。

**F.（stretch）按 verifier 的不可关联身份**：`frost-rerandomized` 已在依赖树中，
可实现 Y_v = Y + t_v·G 的成对 DID；但需要配套的匿名认证才有意义，建议只写设计。

**G.（stretch）形式化**：ASU 有 Tamarin 模型。时间不够，写成 future work。

## 5 建议的三天计划

| 时间 | 内容 |
|---|---|
| 今天剩余 | 修缺陷 1、2；A（轮换 + 恢复 + 撤销）+ 测试 |
| 周六上午 | B（透明日志 + 包含证明）+ C（份额认证） |
| 周六下午 | D（签名报价、agent card）；demo 加生命周期场景；eval 加生命周期与透明日志实验 |
| 周六 21:00 | 代码冻结；E 写成附录 |
| 周日 | 报告（按新定位重写）、视频、提交 |

## 来源

- 赛道页：https://safe-ose.github.io/hackathons.html
- KITA：https://arxiv.org/abs/2609.05901 · ASU：https://arxiv.org/abs/2610.21063 · A-VIP：https://arxiv.org/abs/2609.11757
- AIP（Invocation-Bound Capability Tokens）：https://arxiv.org/abs/2603.24775
- Authenticated Delegation and Authorized AI Agents：https://arxiv.org/pdf/2501.09674
- AI Identity 综述：https://arxiv.org/pdf/2604.23280
- OpenID《Identity Management for Agentic AI》：https://arxiv.org/abs/2510.25819
- IETF：https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-00 ·
  https://datatracker.ietf.org/doc/html/draft-klrc-aiagent-auth-03 ·
  https://datatracker.ietf.org/doc/draft-pandey-agent-identity/ ·
  https://datatracker.ietf.org/doc/html/draft-maintainer-1f916-agent-record-01 ·
  https://datatracker.ietf.org/doc/html/draft-hood-agtp-log-02
- A2A 签名 agent card 的局限：https://levelup.gitconnected.com/a2as-signed-agent-cards-prove-integrity-not-identity-2b1a017341ce
- Visa TAP / Web Bot Auth：https://blog.cloudflare.com/secure-agentic-commerce/ ·
  https://developer.visa.com/capabilities/trusted-agent-protocol/trusted-agent-protocol-specifications
- Mastercard Verifiable Intent：https://www.mastercard.com/global/en/news-and-trends/stories/2026/verifiable-intent.html
- MPC agent 钱包：https://github.com/AgentaOS/guardian-wallet · https://github.com/Kazopl/mpc-agent-wallet
- FROST 刷新：https://learningfrost.blockchaincommons.com/03_4_Refreshing_FROST_Shares/ · https://eprint.iacr.org/2024/896
- ECMA-434：https://ecma-international.org/publications-and-standards/standards/ecma-434/
