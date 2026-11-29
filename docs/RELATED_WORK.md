# 相关工作（按贡献点组织，写报告 Related Work 节用）

2026-11-29 检索并核对。✅ = 已核对出处（标题/作者/会议/ID）；⚠ = 只看了摘要或二手来源，引用前读原文。
BibTeX 见 `docs/refs.bib`。

## 0 一句话定位（报告里可直接用）

> Prior work either keeps lifecycle at the verifier (revocation lists, status documents,
> key event logs), or enforces policy at a co-signer without a stable, discoverable identity
> (MPC wallets, KITA), or gives unlinkable pseudonyms without a shared credential lifecycle
> (pairwise DIDs, BIP32). We put the whole lifecycle of a standard Ed25519 agent identity
> — and of every pairwise identity derived from it — at the signer.

## 1 签名方侧生命周期 / 中介联签（贡献 1）

| 工作 | 做了什么 | 我们的差异 |
|---|---|---|
| ✅ SEM / mediated RSA — Boneh, Ding, Tsudik, Wong, USENIX Security 2001 | 在线半可信中介持有 RSA 私钥的一半，拒绝参与即**即时撤销**，兼容旧验证方 | **最重要的先例，必须引用**。我们：FROST(Ed25519) 2-of-3，第三份 R 离线用于恢复；按意图策略联签而非只做撤销、份额刷新/修复/设备恢复、透明日志与争议。不能声称"首次用中介做即时撤销" |
| ✅ Boneh, Ding, Tsudik, "Fine-grained control of security capabilities", ACM TOIT 2004 | SEM 的期刊扩展 | 同上 |
| ✅ Nicolosi, Krohn, Dodis, Mazières, "Proactive Two-Party Signatures for User Authentication", NDSS 2003 | 客户端+服务器两方 Schnorr 签名，**周期性刷新份额**，用于 SFS 登录 | 与我们的"刷新换托管、身份不变"最接近的先例。我们：三方含离线恢复、修复（换掉被攻破的一方）、策略、did:web 发现 |
| ✅ Herzberg, Jarecki, Krawczyk, Yung, CRYPTO 1995 | 主动秘密共享：刷新份额、秘密不变 | 机制来源；新意在用于 agent 身份生命周期 |
| ✅ Laing & Stinson, J. Math. Cryptology 2018 | 可修复门限方案综述 | `repairable` 的理论来源 |
| ✅ RFC 9591 (FROST, 2024)；Komlo & Goldberg, SAC 2020 ⚠（会议信息仅来自 RFC 引用） | FROST 两轮门限 Schnorr | 我们用的协议 |
| ✅ Liu et al., IMC 2015 | Web PKI 撤销实测：浏览器常不查撤销 | E1 动机：验证方侧撤销不可靠 |
| ✅ Larisch et al., CRLite, IEEE S&P 2017 | 把全部撤销推给浏览器，fail-closed | 验证方侧方案的最好版本——仍需验证方改动和数据分发；我们零验证方改动 |
| ✅ KERI — Smith, arXiv 1907.02143（IETF 草案已过期） | 自认证标识符 + **预轮换**：标识符不变、密钥按事件日志轮换 | **"身份不变的轮换"的另一条路线，必须对比**：KERI 里验证方要跟随密钥事件日志（密钥会变）；我们的公钥 Y 本身不变，验证方什么都不用跟 |
| ✅ KITA — Zheng & Zhang, arXiv 2609.05901（v2 2026-10-23；NeurIPS 2026 列表中出现同名论文 ⚠） | LLM 审查者委员会，门限 BLS，份额不在 LLM 进程 | 无稳定身份/轮换（按 epoch 换钥）、验证方需 BLS、守卫用 LLM |
| ✅ Alqithami, "Autonomous Agents on Blockchains", arXiv 2601.04583 | 综述；§3.4 提到策略服务可作为签名法定人数中的必需方，并指出可用性代价 ⚠（引文来自摘要化读取，需核对原文） | 把"策略方作必需签名方"当作设计选项提及；我们给出完整身份与生命周期 |
| ⚠ MPC agent 钱包：mpc-agent-wallet、Coinbase Agentic Wallets（cb-mpc）、ETHGlobal "MCP MPC Wallet" | 2-of-3 门限 ECDSA + 策略引擎（额度、白名单） | 非同行评审；链上专用；无 did:web 身份、无生命周期仪式、无透明日志；有的用 LLM 判策略 |
| ✅ Sambrook & Sovio, arXiv 2608.06130 | 硬件密钥库 + 五层零信任，挡 MCP 工具上的混淆代理；预提交负载哈希比对，否则问人 | 与我们"包络内自动、否则设备审批"的结论一致；他们没有门限/生命周期/身份 |

## 2 默认隐私、争议可追责；透明日志（贡献 2）

| 工作 | 做了什么 | 我们的差异 |
|---|---|---|
| ✅ RFC 6962 / RFC 9162 | CT 日志、包含与一致性证明 | 直接使用 |
| ✅ Chuat, Szalachowski, Perrig, Laurie, Messeri, arXiv 1511.01514 (2015) | CT 检查点 gossip | 我们**未实现**跨验证方 gossip，写进局限并引用 |
| ✅ CONIKS — Melara et al., USENIX Security 2015 | 终端用户密钥透明，防不一致呈现 | 我们日志记录的是签名行为而非密钥绑定 |
| ✅ Sigstore — Newman, Meyers, Torres-Arias, CCS 2022 | 签名入透明日志（Rekor） | 最接近"签名必须入日志"；他们无门限、无意图 |
| ✅ RFC 9943 SCITT Architecture (2026)；RFC 9942 COSE receipts ⚠ | 透明服务的签名声明与回执 | 我们的回执可映射为 SCITT 回执（写进 NLIP 扩展/未来工作） |
| ✅ Boneh & Komlo, TAPS, CRYPTO 2022 (ePrint 2022/1636) | 门限签名：外部看不出谁签，持追踪密钥者可追 | 理念最接近"默认隐私、争议追责"；但签名格式非标准。我们靠日志+披露，签名保持 Ed25519 |
| ✅ Bellare & Fuchsbauer, Policy-Based Signatures, PKC 2014 | 只能签满足策略的消息、签名隐藏策略 | 密码学强制、验证方需专门算法；我们用中介+透明日志换取标准验证 |
| ✅ He, Shan, Luo, Wang, arXiv 2607.23207 (2026) | 中国国家 agent 身份层：主体对业务方匿名，需两个机构共同才能再识别（"split-knowledge binding"）；作者明言是**制度性而非密码学**分离；agent 标识符全局稳定，接受跨服务画像 | **同一问题的制度解**。我们给出密码学解：主体对商家匿名、只由用户（或争议）披露；且用派生身份消除他们接受的 agent 级跨服务画像 |
| ✅ Liu & Yu, arXiv 2608.30387 | 多 agent 输出与委派祖先的证明，共签 DAG | 证明委派边，不涉及撤销新鲜度与策略（作者自述） |

## 3 派生身份（贡献 2b）

| 工作 | 做了什么 | 我们的差异 |
|---|---|---|
| ✅ BIP32（非加固派生，Y + t·B） | 一个主钥派生多钥 | 无门限、无生命周期、子钥可关联性取决于链码保密 |
| ✅ Das et al., "BIP32-Compatible Threshold Wallets", ePrint 2023/312 | 门限钱包兼容 BIP32，加固派生需新方法（门限 VRF） | **门限 + 加法派生的直接先例**。我们：随机 t_c 由 G 保管（相当于加固但不需 MPC），加每身份独立日志/DID/检查点、按 verifier 强制绑定、关联证明、一次刷新覆盖全部 |
| ✅ Das et al., exact security of BIP32, CCS 2021 ⚠ | BIP32 形式化分析 | 安全论证可借鉴 |
| ✅ Groth & Shoup, Eurocrypt 2022 | ECDSA + 加法密钥派生 + 预签名的安全性 | 加法派生安全性的相关结果（ECDSA，非 Schnorr） |
| ✅ Morita, Schuldt, Matsuda, Hanaoka, Iwata, ICISC 2015 (ePrint 2015/1135) | Schnorr/DSA 在标准 RKA 下不安全，小改动后完全 RKA 安全 | **必须引用并说清**：我们的相关密钥函数是 x ↦ x + t（线性）、且 t 对攻击者保密、Ed25519 挑战含公钥。⚠ 他们的修补是否就是 key-prefixing 要读原文确认，不要在报告里直接断言 |
| ✅ Bernstein, "Multi-user Schnorr security, revisited"（ed25519.cr.yp.to multischnorr-20151012）⚠ | key-prefixing 与多钥安全 | 引用来支撑"Ed25519 哈希公钥"的意义 |
| ✅ did:peer（DIF 草案 v1.0） | 成对/小群 DID | 每段关系独立密钥 → N 套生命周期；我们一套 |
| ✅ BISON (arXiv 2406.01518)、OrionLink (arXiv 2610.41323) | 按服务的盲/不经意化名（OPRF） | 登录化名，不是签名身份，无生命周期 |
| ✅ arXiv 2506.02027 | 立场：每个服务一个不可关联标识符 | 支撑动机 |
| ✅ Dangol, arXiv 2606.07150 (2026) | A2A/MCP 通信图元数据泄露任务类别（6× 随机），新鲜标识符不够 | **引用为我们的局限**：派生身份只解决密钥/日志层关联，不解决元数据 |

## 3b 标准与产业背景（问题节用；2026-11-27 检索，未逐篇重读）

- IETF：`draft-ietf-wimse-aims`（WIMSE 已采纳，agent 即 workload）、`draft-klrc-aiagent-auth`、
  `draft-pandey-agent-identity`、`draft-singla-agent-identity-protocol`。共识是 agent 身份 =
  workload 身份 + OAuth 委派，**都假设 agent 持有自己的密钥**——正是我们挑战的假设。
- OpenID Foundation《Identity Management for Agentic AI》（arXiv 2510.25819）：点名递归委派与跨域信任
  缺乏机制；未谈撤销。
- A2A 签名 agent card（JWS）：只证明完整性不证明身份，无撤销机制。
- Visa Trusted Agent Protocol / Mastercard Agent Pay：Web Bot Auth（RFC 9421）+ 中心化密钥目录；
  Mastercard Verifiable Intent（2026-03）把意图做成选择性披露凭证——意图仍交给对手方。
- 透明日志草案：`draft-maintainer-1f916-agent-record`（agent 的 bind/rotate/revoke 入日志）、
  `draft-hood-agtp-log`（SCITT 回执）。没有一个与门限联签结合。
- 来源链接：https://datatracker.ietf.org/doc/html/draft-ietf-wimse-aims-00 ·
  https://datatracker.ietf.org/doc/html/draft-klrc-aiagent-auth-03 ·
  https://datatracker.ietf.org/doc/draft-pandey-agent-identity/ · https://arxiv.org/abs/2510.25819 ·
  https://developer.visa.com/capabilities/trusted-agent-protocol/trusted-agent-protocol-specifications ·
  https://www.mastercard.com/global/en/news-and-trends/stories/2026/verifiable-intent.html ·
  https://datatracker.ietf.org/doc/html/draft-maintainer-1f916-agent-record-01 ·
  https://datatracker.ietf.org/doc/html/draft-hood-agtp-log-02

## 4 LLM agent 安全背景（问题节）

- ✅ AgentDojo — Debenedetti et al., NeurIPS 2024 D&B（arXiv 2406.13352）
- ✅ CaMeL — Debenedetti et al., arXiv 2503.18813（2025）：能力/数据流策略在解释器层强制；与我们互补（我们在签名层强制，且对 LLM 框架无要求）
- ✅ ASU — Kodathala, Pollishetty, Cargill, arXiv 2610.21063（摘要写的是 passkey，不是 WebAuthn——报告里改用 "passkey"）
- ✅ A-VIP — Louck, Dvir, Stulman, arXiv 2609.11757（摘要里没有 "selection" 一词，第三种攻击是"诱导换成更贵的商品"——引用时用他们的说法）

## 4b 全文精读笔记（2026-11-29）

读过全文或主要章节的：SEM、Nicolosi 2003、KITA（正文 §1–5；附录只看到摘要化内容）、KERI 草案
（约 55%）、He 等 2607.23207（§1–3.1）、Morita RKA（全文）、TAPS（§1–3）、Das BIP32 门限钱包（§1–3）；另查了
`frost-rerandomized` 3.0.0 源码（我们的依赖树里就有）。

**SEM（Boneh 等 2001）**
- 用户半钥 + SEM 半钥（mRSA），SEM 查撤销表后对**任意哈希**出部分签名；验证方完全不改。撤销即时。
- 密钥由 CA 生成整钥再拆分（论文自认是密钥托管）；**没有**刷新、恢复、不换公钥地替换用户、过期、
  审计日志；SEM 不看消息内容，无策略。作者明言不适用于全网（"not designed for the global Internet"）。
- "Fine-grained control of security capabilities" 是**另一篇**期刊论文的标题，不在这篇里。
- 报告写法：即时撤销与验证方零改动是 SEM 的贡献；我们加的是内容感知的意图策略、托管轮换
  （刷新/修复，公钥不变）、离线恢复份额、第三方可验证的日志与争议。

**Nicolosi, Krohn, Dodis, Mazières（NDSS 2003）——比预想更近，必须在引言就承认**
- 2Schnorr：客户端 + 服务器两方 Schnorr，验证方看到普通 Schnorr 签名；服务器 "simply wants to log or
  approve all signed messages"，并保留完整审计轨迹。
- 主动刷新：客户端发随机 δ，x_c' = x_c − δ、x_s' = x_s + δ，公钥不变；证明了移动敌手下的安全
  （两次攻破之间有一次诚实刷新）。
- 原话（§2.3）："Involving the server on each signature also allows for immediate recovery from a
  compromised password, without the need to notify all verifiers"；同一公钥登记在多个管理域。
  → **"签名方侧生命周期、验证方不用通知"这个核心思想 2003 年已有**。
- 它没有的：第三份离线恢复份额 / 份额修复（换掉被攻破的一方而不依赖它）；服务器只认两类消息
  （登录、改钥），无用户签名的意图包络与累计预算；审计日志只给用户自己看，不可被第三方验证、
  无检查点/一致性/分叉检测；无过期；同一公钥跨域 = 可关联（正好是派生身份要解决的）。
  它的挑战是 e = H(m, r)，不含公钥。
- 报告写法：把我们的贡献 1 表述为"把 Nicolosi 等的 server-assisted 生命周期推广到三方（含离线恢复与
  修复）、加上意图策略和第三方可验证日志，用于 LLM agent 身份"，而不是"首次签名方侧生命周期"。

**KITA（Zheng & Zhang，arXiv 2609.05901 v2）**
- 角色：用户 U、提议者 P（agent）、n 个审查域（各含 LLM + 隔离签名器）、验证/执行方 V；门限 BLS，
  原型 2-of-3；**提议者不持份额**；审查是 LLM 语义判断 + 对价格/收款方的确定性检查。
- 轮换 = 换新钥、在 V 处注销旧钥（新身份）；无主动刷新（作者说需另行分析）；失去法定人数即暂停，
  无恢复份额；预算是按策略/按请求，未见跨请求累计；审查者看到完整动作；审计靠各域日志与执行回执，
  无公共透明日志。〔附录内容来自摘要化读取〕
- 我们要在报告里**主动澄清**：我们的 A 是签名协调进程，LLM 进程不持任何份额（硬约束），
  这与 KITA "keys out of LLM processes" 一致；差异在于 A 本身持份额，所以 A 被攻破时靠 G 的策略 +
  rotate_agent 兜底。

**KERI（draft-ssmith-keri-00，已过期的个人草案）**
- 稳定的是标识符（AID），签名公钥随轮换改变；验证方必须拿到并验证完整的密钥事件日志（KEL）到签名时刻；
  预轮换防止当前密钥泄露后的接管（"first seen wins"）；可"轮换到空集"放弃标识符；支持加权门限。
- 对比：我们的 Y 本身不变，验证方只做 Ed25519；代价是——**若整个法定人数被盗，宽松验证方没有任何
  信号**（KERI 的验证方能从 KEL 看到轮换）。我们的回答是严格验证方的回执 + 一致性检查
  （日志外的签名被拒，E3：0/100）。这条要写进 Limitations。

**He, Shan, Luo, Wang（arXiv 2607.23207，中国国家 agent 身份层，v1 发布前版本）**
- 每个 agent 一对本地密钥 + 一个**全国统一、全局稳定**的人类可记标识符（CNNIC）；主体→化名映射在公安部
  （MPS），化名→agent 公钥在国家信息中心（SIC），两家都被强制才可再识别；作者明言分离是
  "institutional rather than cryptographic"，且"do not claim cryptographic novelty"。
- §2.3 "accountability surface"：按会话/按调用/按消息留痕，越细越可关联——"within any one service,
  the same agent identifier links all of that agent's VP-carrying calls"；撤销在下一次按调用验证时生效。
- §2.4 把架构分成 user-sovereign（eIDAS 钱包）、state-escrow（本文）、cryptographic-threshold 三类，
  并指出 user-sovereign 的问题："the user can choose to disclose nothing, which makes accountability
  voluntary"。
- 对比与**需要正面回应的批评**：我们属于"用户主权 + 密码学"一类。关联信息（t_c、注册记录）在用户自己的
  G 里——用户不配合时，商家手里只有派生身份下的签名。我们的回答：(1) G 是第三方可审计的（检查点、
  分叉检测），G 的运营方可以被依法强制，且被强制的披露会进入日志、留下痕迹；(2) 证据包可被仲裁方独立
  验证，不依赖 G 的诚实。这一点要写进讨论，不能回避。
- 他们的 agent 标识符全局稳定，接受 agent 级跨服务画像；我们的派生身份消除这一点——可直接引用作对比。

**Morita, Schuldt, Matsuda, Hanaoka, Iwata（ePrint 2015/1135，ICISC 2015 全文版）——派生身份安全论证的依据**
- 模型（§2.4）：Φ-EUF-CM-RKA。敌手**自适应地**选 (m_i, φ_i) 拿到 Sign(m_i, φ_i(sk))；Φ 可以是线性
  x+Δ、仿射、d 次多项式。获胜条件：对**原始**公钥伪造一个从未在原始密钥下签过的消息
  （在派生密钥下签过的消息也算新的——很强）。
- 对普通 Schnorr 的攻击（§4.1）：查询 φ(x)=x−b 得到 (h', s')，输出 (h', s'+b·h') 就是原始密钥下的有效签名。
  能成立正是因为挑战 h = H(m‖r) **不含公钥**。
- 修补（§5.1）：挑战改为 h = H(m‖r‖ψ)，其中 ψ = g^x 由**实际使用的签名密钥重新计算**（不能直接用存储的 y）。
  Theorem 3：在 ROM 与 d-SDL 下 Φ^poly(d)-EUF-CM-RKA 安全；推论：对仿射函数在**标准 DL** 下安全。
  §1.3 原话："EdDSA … resemble our schemes … in the sense that one of the inputs to the hash function is
  the verification key"（但未在 RKA 下分析 EdDSA）。
- **对我们的含义**：我们在 Y_c 下签名时，FROST/Ed25519 的挑战用的就是由 x+t_c 对应的公钥 Y_c，
  形状与 §5.1 一致；他们的敌手可以自选偏移，比我们（偏移随机且保密）更强。对单签名者 Schnorr，
  "看到基钥与多个派生钥下的签名，仍不能在任何一个钥下伪造"可由 Theorem 3 推出（把目标钥当原始钥、
  其余钥是它的已知偏移；按目标下标猜测损失 1/(N+1)）。
- **没覆盖的**：(1) 门限（FROST）签名协议，Morita 只分析单签名者；(2) Ed25519 的具体编码与
  SHA-512、clamping（FROST-Ed25519 不 clamp，按标量处理）；(3) 证明是 ROM、损失不紧。

**Re-Randomized FROST（Gouvea & Komlo，ePrint 2024/436；`frost-rerandomized` crate）——门限上最近的先例**
- 给 FROST 加上对群公钥与份额的重随机化（份额 + α、公钥 + α·G），在 ROM + AOMDL 下证明安全（与 FROST
  本身相同假设）；用于 Zcash 让每笔支出签名不可关联。
- 但它的用法是**每次签名一个新的随机数**：3.0.0 的 API 由协调者种子与本轮承诺哈希出 α，文档写明
  "You MUST NOT reuse the randomized key package for more than one signing"。
- **我们是持久的 α（每个对手方一个，跨多次签名复用）**——这超出了它的证明场景。报告里如实写：
  单签名者情形由 Morita Theorem 3 覆盖，门限情形下"每次新鲜 α"由 Re-Randomized FROST 覆盖，
  "门限 + 持久保密 α"没有现成证明，列为 future work。（实现上我们自己写了平移而没用该 crate，
  正是因为它的 API 强制每轮派生 α。）

**Das, Erwig, Faust, Lehwalder, Loss, Qu, Riahi（ePrint 2023/312）**
- 提出原语 "threshold signature schemes with rerandomizable keys"：各方**非交互地**把份额重随机化，
  结果仍是完整密钥的有效共享；基于 GG18 门限 ECDSA；安全概念沿用 Das 等 CCS'21 的 uf-cma-hrk1
  （诚实重随机化）。BIP32 的不可关联性在"链码保密"下成立。主要技术贡献是用门限 VRF 做加固派生。
- 明确说所选 GG18 "does not include advanced features like offline signing or proactive/adaptive
  security"——**没有份额刷新**；也没有撤销、修复、过期、日志。
- 对我们：门限 + 加法重随机化 + 不可关联 = 他们已有（ECDSA）。我们的新增在于：Schnorr/FROST；
  派生身份作为 did:web 身份（各自文档、日志、检查点）；G 按对手方强制绑定；一次刷新覆盖全部；
  单个撤销；用户可选择性地证明一条关联。另须引用 Fleischhacker 等 PKC 2016（"signatures with
  re-randomizable keys" 原语，指出 Schnorr 满足其安全概念）和 Groth–Shoup Eurocrypt 2022。

**TAPS（Boneh & Komlo，CRYPTO 2022，ePrint 2022/1636）**
- 追踪的是"哪 t 个签名者参与了"（法定人数），不是"这笔签名是否获授权"；追踪钥 sk_t 由可信方持有。
- 签名不是标准 Schnorr：Sigma 版签名 n+4 个群元素 + 2n+5 个标量；作者指出 TAPS 签名必须编码法定人数，
  因此"至少 n 比特"——即**私有可追责性无法塞进标准签名里**。
- 对我们：这正好支撑我们的取舍——签名保持标准 Ed25519，可追责性放到日志 + 选择性披露；追的是授权
  （意图包络 / 设备批准），不是法定人数（我们的法定人数几乎总是 A+G）。

## 需要你提供的 PDF（已收到 3 篇，已读）

放进 `~/hack/ibtc/papers/`（已加入 .gitignore，不会提交）告诉我即可：
1. ~~Morita 等 RKA（2015/1135）~~ 已读　2. ~~Das 等（2023/312）~~ 已读　3. ~~TAPS（2022/1636）~~ 已读
4. （可选，仍未读）Policy-Based Signatures：https://eprint.iacr.org/2013/413 ——只作一句对比，不读也行

## 5 写报告时的措辞约束

1. 不说"首次即时撤销 / 首次中介签名"（SEM 2001）；不说"首次签名方侧生命周期 / 验证方无需通知"（Nicolosi 2003 已明确提出）。
2. 不说"首次门限派生/重随机化密钥"（Das 2023 是 ECDSA，Re-Randomized FROST 是 FROST）；说"首次把派生身份与共享生命周期、按身份透明日志结合"——检索未发现反例，但措辞用 "to our knowledge"。
3. 派生身份的安全性这样写：
   "Ed25519 hashes the signing key's public key into the challenge, exactly the modification Morita
   et al. prove sufficient for Schnorr to resist adversarially chosen affine related-key attacks under
   DL in the ROM [Morita15, Thm. 3]; our offsets are random and secret, a weaker adversary.
   Re-Randomized FROST [GK24] proves the threshold analogue for per-signature randomizers; a proof for
   FROST with persistent secret randomizers is future work."
   不要说"proven secure"。
4. TAPS、策略签名作为"密码学替代路线"，说明我们为标准验证方兼容性做的取舍。
