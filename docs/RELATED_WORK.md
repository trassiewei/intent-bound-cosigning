# 相关工作（按贡献点组织，写报告 Related Work 节用）

2026-11-29 检索并核对。✅ = 已核对出处（标题/作者/会议/ID）；⚠ = 只看了摘要或二手来源，引用前读原文。
BibTeX 见 `docs/refs.bib`。`docs/TRACK2_AUDIT.md` 里的产业/标准背景（WIMSE、A2A、Visa TAP、
Verifiable Intent 等）仍有效，这里不重复。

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

## 4 LLM agent 安全背景（问题节）

- ✅ AgentDojo — Debenedetti et al., NeurIPS 2024 D&B（arXiv 2406.13352）
- ✅ CaMeL — Debenedetti et al., arXiv 2503.18813（2025）：能力/数据流策略在解释器层强制；与我们互补（我们在签名层强制，且对 LLM 框架无要求）
- ✅ ASU — Kodathala, Pollishetty, Cargill, arXiv 2610.21063（摘要写的是 passkey，不是 WebAuthn——报告里改用 "passkey"）
- ✅ A-VIP — Louck, Dvir, Stulman, arXiv 2609.11757（摘要里没有 "selection" 一词，第三种攻击是"诱导换成更贵的商品"——引用时用他们的说法）

## 5 写报告时的措辞约束

1. 不说"首次即时撤销 / 首次中介签名"（SEM 2001）；不说"首次刷新份额做用户认证"（Nicolosi 2003）。
2. 不说"首次门限派生钱包"（Das 2023）；说"首次把派生身份与共享生命周期、按身份透明日志结合"——检索未发现反例，但措辞用 "to our knowledge"。
3. RKA 安全只说"Ed25519 hashes the public key into the challenge, the property under which
   additively related keys are considered safe [Morita15; Bernstein15]"，并在 Limitations 说未给形式证明。
4. TAPS、策略签名作为"密码学替代路线"，说明我们为标准验证方兼容性做的取舍。
