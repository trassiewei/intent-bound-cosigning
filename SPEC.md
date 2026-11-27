# Intent-Bound Threshold Co-Signing for NLIP Agents — Spec

Nov 17, 2026 · @trassiewei

## 摘要

被 prompt injection 劫持的 agent 也签不出用户意图之外的动作：agent 的签名密钥被 FROST 拆成多份，一份在 agent 服务器 A，一份在独立信任域的策略守卫 G；G 只在动作落入用户签过的意图包络、或拿到用户设备对该动作的签名确认时才参与联签。

- **赛道**：NDSS SafeOSE '27 Hackathon，Track 2（Agent identity and authentication），兼顾 Track 6（权限与委派）。
- **核心主张**：(1) 单方被攻破不足以签出动作；(2) 意图对交易对手保密；(3) verifier 只需标准 Ed25519 验证，零改动；(4) 份额可刷新，公钥（身份）不变（设计层面，本版不实现）。
- **截止**：2026-11-30 AoE。本文是实现与报告共用的 spec，v1.1（冲刺版：11/27 开工，3 天完成；审查记录见文末附录）。

## 实现者须知

本节写给接手实现的工程师或 Claude Code：先读本节、「代码结构与接口」和「里程碑与验收标准」，遇到设计问题再查其余章节。

**不可改动的安全约束**（改了就破坏核心主张，遇到冲突先问人）

1. LLM 进程永远拿不到任何 FROST 份额、用户设备私钥 K\_U 或意图包络对象。
2. FROST nonce 只在内存中生成并单次使用，不写盘、不预计算、不进日志。
3. G 在交出 round 2 签名份额前，必须校验 SigningPackage 中的消息字节与自己审批过的 JCS(m) 完全一致。
4. G 的策略判断不调用任何 LLM。
5. 审批页只由 G 提供；用户设备签的是 SHA-256(JCS(m))，每个签名只能用一次（G 记录已用过的）。
6. V 只从 G 提供的 `did:web` 文档取 Y，不信 agent card 里的公钥。

**已定决策**（不必重新讨论）

- 门限 2-of-3（A、G、R），密码套件 FROST(Ed25519, SHA-512)。
- 密钥生成用 trusted dealer（本地 CLI 生成后删除主密钥）。
- FROST 运算放在一个 Rust sidecar 里（A、G 各跑一个实例），业务逻辑全部用 Python。
- **用户确认 = 用户设备上的 Ed25519 软件密钥 K\_U**（`user_device/` 小网页或 CLI），不实现 WebAuthn。论文中写明：部署时 K\_U 由 passkey 承载、有硬件保护，协议不变。
- 评测中的“被劫持 LLM”用脚本化攻击者直接调用 `request_action` 模拟，结果可复现；真实 LLM 只在 demo 里可选。
- 被签 JSON 只允许 ASCII 键、整数和字符串，JCS 用 `json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=False)` 实现，不合规就拒绝。
- 所有服务跑在本机，`make up` 启动；不同端口模拟不同信任域。
- **本版不做**：份额刷新（P5）、WebAuthn、AgentDojo 移植、B2 基线（并入 B1）、按 verifier 派生公钥、DKG。
- **降级闸门**：周五 22:00 前若 A+G 的 FROST 联签加 PyNaCl 验签仍未跑通，就改为显式双签（A、G 各自 Ed25519 签名，V 验两个），其余设计不变，FROST 写成设计部分。

## 目标与非目标

**目标**

1. **抗劫持授权**：LLM 完全被控制时，产生不了意图包络外、且未经用户确认的有效签名。
2. **无单点密钥**：攻破 A 或 G 任一方都不足以签名。
3. **意图隐私**：交易对手只看到最终动作和签名，看不到预算、约束等意图内容。
4. **verifier 零改动**：签名是标准 Ed25519，可用现有库验证。
5. **可审计**：签名内容带审批等级，只要 G 诚实就可信。
6. **可恢复**：怀疑泄露时刷新份额，群公钥不变（本版只写设计）。

**非目标（明确不防）**

- 明文数据外泄：agent 不签名也能把数据发出去，需配合出口隐私守卫。
- 意图包络内的作恶：只量化，不消除（见「已知局限」）。
- A 与 G 同时被攻破，或由同一运营方控制。
- 不要求签名的 verifier（仍用 bearer token 的服务）。
- 对 verifier 的匿名性与不可关联：本版用固定群公钥，属 future work。
- 完整的多跳委派链：hackathon 版只做一跳。

## 角色与术语

| 角色 | 持有 | 信任域 | 职责 |
| --- | --- | --- | --- |
| **User** | 设备签名密钥 K\_U（Ed25519；部署时为 passkey） | 用户设备 | 签发意图包络；确认高风险动作 |
| **LLM** | 无密钥 | agent 平台 | 规划任务，只能调用 `request_action` |
| **A**（Agent signer） | FROST 份额 s\_A | agent 平台 | 规范化动作、发起联签 |
| **G**（Guard） | FROST 份额 s\_G；K\_U 公钥；意图与预算状态 | **必须不同于 A**（默认用户自持） | 确定性策略检查、验证用户设备签名、联签 |
| **R**（Recovery） | FROST 份额 s\_R，离线加密保存 | 用户离线 | 恢复用；本版不被任何服务加载 |
| **V**（Verifier） | 群公钥 Y | 交易对手（商家/航司 agent） | 标准 Ed25519 验签、防重放 |

- **门限**：2-of-3（A, G, R）。日常签名只用 A+G；R 平时离线。
- **Action**：一个结构化、带类型 schema 的动作（付款、预订、委派等）。
- **Intent Envelope**：用户签过的任务边界，只有 G 持有。
- **Tier**：`auto`（G 按包络自动批准）或 `human`（有用户设备签名确认）。
- **密码套件**：FROST(Ed25519, SHA-512)，RFC 9591；实现用 Zcash Foundation 的 `frost-ed25519`。

## 威胁模型与信任假设

攻击者可以完全控制 LLM 和 A，但不能同时攻破 G 或用户设备。

**攻击者能力**

- **T1 间接 prompt injection**：经工具输出、网页、对方 agent 的 NLIP 消息注入指令，任意操纵 LLM 输出。
- **T2 攻破 A**：读取 s\_A、任意构造联签请求、篡改展示给用户的内容、观察所有 FROST transcript。
- **T3 恶意交易对手**：自定义动作字段、伪造名称（同形字）、重放/转用签名、通过报价试探用户预算。
- **T4 网络攻击者**：窃听、重放、延迟消息；A↔G 信道用 TLS 互认证。

**信任假设**

- G 的代码与状态可信，且运行在与 A **不同的运营方和信任域**（用户自持服务器、企业 IT、银行）。
- 用户设备及 K\_U 可信；审批页由 **G 的域名**提供，不是 agent 平台。部署时 K\_U 是硬件保护的 passkey，本版用软件密钥模拟。
- 意图包络从用户亲自输入的文本提取，并经用户确认后由 K\_U 签名。
- R 离线加密保存，不与 A 同时泄露。
- 诚实方正确实现 nonce 处理（见「实现要求」）——这是安全性的前提，不是细节。

## 安全与隐私属性

每条属性在评测中都有对应的攻击实验。

| ID | 属性 | 成立条件 |
| --- | --- | --- |
| S1 | 包络外动作在没有用户设备签名确认时无法获得有效签名 | G 诚实 |
| S2 | 任一单方（A、G 或 R）无法独立签名 | FROST 不可伪造性 + nonce 实现正确 |
| S3 | 用户确认的就是被签的内容（所见即所签） | 审批页由 G 提供，K\_U 签名覆盖 SHA-256(JCS(m)) |
| S4 | 签名不可重放、不可转用到其他 verifier | 消息绑定 `verifier_id`、`nonce`、`exp`；V 维护重放缓存 |
| S5 | `tier` 字段可信 | G 诚实（G 拒签任何未带有效 K\_U 签名的 `human`） |
| S6 | 公钥不可被 agent 平台替换 | V 只从 G 域名下的 did:web 取 Y |
| P1 | 协议本身不向 V 泄露意图包络（预算、约束）；LLM 被劫持时不保证 | 见「已知局限」：延迟侧信道泄露 |
| P2 | LLM 与 A 学不到 K\_U | K\_U 只存在于用户设备 |
| P3 | G 对用户行为的留存最小化 | G 只保留哈希链审计和预算计数，不存动作明文 |

## 系统架构

&#91;embedded content: 系统架构 · 6 个参与方、3 个信任域\]

A 和 G 各持一份 FROST 份额；只有 G 检查通过（或用户设备签名确认）才完成联签。V 只看到标准签名，意图包络留在 G；R 离线，只在刷新 A 的份额时与 G 一起使用。

## 为什么用门限签名

门限签名同时满足三点：单方被攻破不够签名、verifier 零改动、换份额不换身份；另外两种直接做法都至少缺一点。这张表要放进报告的设计部分。

| 方案 | 单方被攻破的后果 | verifier 改动 | 换钥是否换身份 |
| --- | --- | --- | --- |
| G 单独持钥（带策略的签名代理） | G 被攻破即可签任何动作 | 无 | 是 |
| 显式双签（A、G 各签一次） | 需两方 | 要验两个签名、知道两把公钥 | 是 |
| FROST 2-of-3（本方案） | 任一单方都不够 | 无（标准 Ed25519） | 否（刷新份额，Y 不变；本版未实现） |

显式双签也是降级闸门触发时的实现方案。

## 数据格式

所有被签对象先按 RFC 8785（JCS）规范化，金额一律用整数最小单位加 ISO 4217 币种，不用浮点。

**Action**（由已知 schema 定义，G 只认白名单内的 `type`）

```json
{
  "schema": "ibtc/payment@1",
  "type": "payment",
  "payee": {"id": "did:web:air.example", "verified_name": "Example Air"},
  "amount": {"value": 48900, "currency": "USD"},
  "ref": "order-7781",
  "desc": "NYC-SFO 2026-12-03"
}
```

**Intent Envelope**（只存在 G，由用户 passkey 签发）

```json
{
  "intent_id": "int-01J...",
  "allowed": [{"type": "payment", "payees": ["did:web:air.example"], "max_total": {"value": 60000, "currency": "USD"}, "max_count": 1}],
  "window": {"nbf": 1795100000, "exp": 1795272800},
  "user_sig": "<K_U 对 SHA-256(JCS(除 user_sig 外所有字段)) 的 Ed25519 签名>"
}
```

**Signed Message**（发给 V，放在 NLIP 消息的扩展字段/子消息中，具体位置见 SP3；\`tier\` 仅在 V 的策略要求时写入，防预算试探；\`nonce\` 在 MVP 中由 A 生成、V 靠重放缓存防重放）

```json
{
  "v": 1,
  "key_id": "<H(Y)>",
  "verifier_id": "did:web:air.example",
  "nonce": "<V 下发的 challenge 或 128-bit 随机数>",
  "iat": 1795000000, "exp": 1795000300,
  "tier": "auto",
  "action": { ... },
  "sig": "<Ed25519 signature over JCS(以上除 sig 外所有字段)>"
}
```

**规范化规则**

- JSON 解析拒绝重复键、非 UTF-8、浮点金额。
- 字符串做 Unicode NFC；展示时标出非 ASCII 字符（防同形字）。
- `payee.verified_name` 必须来自对方身份的验证结果（DID/域名），不是对方自称。
- `desc` 等自由文本不参与策略判断，只展示。

## 协议流程

七个流程；签名一律是 A+G 两轮 FROST，G 在第二轮前完成全部检查。

**P0 初始化**

1. `make keys`：sidecar 用 trusted dealer 生成 2-of-3 份额（A、G、R）与群公钥 Y，随即删除主密钥；同时生成用户设备密钥 K\_U。
2. K\_U 公钥登记到 G（`POST /v1/device`）。
3. Y 发布在 G 域名下的 `did:web` 文档；agent card 只引用该 DID；V 从 DID 文档解析 Y（见 Q1）。

**P1 建立意图**

1. 用户输入任务。在 LLM 读取任何不可信数据之前，由只看到用户原文的提取器生成候选包络；提取器不加载记忆、不带工具。demo 中可直接由脚本给出包络。
2. G 的页面独立渲染包络各字段；用户确认后由用户设备用 K\_U 签名。
3. G 验证并保存包络与预算计数器；包络不发给 V；A 只收到 G 的“通过 / needs\_human / 拒绝”。
4. 若用户任务引用了不可信内容（“按这封邮件办”），则不建包络，所有动作走 P3。

**P2 自动审批签名（tier = auto）**

1. LLM 调用 `request_action(action, verifier_id)`；A 取得 V 的 nonce，组装待签消息 m。
2. A 把 m 发给 G。G 独立解析、规范化，按「策略引擎」检查，并**原子地**预扣预算。
3. 通过则 A+G 运行 FROST round 1（现场生成 nonce）和 round 2，聚合出签名。
4. 失败则返回 `needs_human`，转 P3。

**P3 人工审批签名（tier = human）**

1. G 生成审批页 `/approve/{id}`，按固定模板渲染 m（收款方已验证身份、金额、币种、有效期）；`desc` 放在标注“对方提供、未验证”的折叠区。
2. 用户设备用 K\_U 签 SHA-256(JCS(m))，提交到 `POST /approve/{id}/sign`。
3. G 验证签名、确认该签名未用过，然后与 A 联签。

**P4 验证（V 侧）**

1. 用 Y 做标准 Ed25519 验签。
2. 检查 `verifier_id` 是自己、`nonce` 未用过、`iat`/`exp` 在允许时钟偏差内。
3. 若 V 的策略要求人工审批，检查 `tier = human`。

**P5 份额刷新（本版不实现）**

设计：怀疑 A 泄露时，G+R 用 frost-core 的 `keys::refresh` 给新 A 实例发份额，Y 不变。报告中作为 future work。

**P6 撤销**

1. 用户设备用 K\_U 签一条 freeze 指令发给 G（`POST /v1/freeze`），G 拒绝所有联签；因为缺了 G 就签不出来，冻结立即生效，无需通知 V。
2. 长期撤销通过 did:web 文档发布状态。

## 策略引擎

G 的策略是确定性代码加一个 YAML 规则文件，不含 LLM；任一检查失败即拒绝自动审批。

自动审批须同时满足：

1. `schema` 在白名单内，字段类型校验通过。
2. 存在一个有效且未冻结的意图包络，当前时间在其 `window` 内。
3. 动作匹配包络中某条 `allowed`：`type`、`payee_class`（由已验证身份推出，不信自称）、币种一致；包络优先写具体收款方白名单，用类别时类别须来自 G 信任的注册表（Q5）。
4. **累计**金额与次数不超 `max_total`/`max_count`（防拆单）；预扣是原子操作，签名失败则回滚。
5. 全局速率限制：每个 `verifier_id` 每分钟签名次数上限；同时待人工审批的请求至多 3 个，用户连续拒绝 3 次即冻结（防审批轰炸，Q3）。
6. `tier` 必须为 `auto`；消息自称 `human` 却无有效用户设备签名的，直接拒绝并告警。

委派类动作（`type = delegate`，把权限交给另一个 agent）**永远**走人工审批，且委派范围必须是当前包络的子集。

## 实现要求

以下是 MUST；任何一条不满足，S2 就不成立。

**Nonce 与状态**

- FROST round 1 的 nonce 在签名时用系统随机数现场生成，**不预计算、不持久化、不进备份**。理由：同一 nonce 用在两个消息上，看到两份 transcript 的 A 就能解出对方份额，凑齐两份。
- 每个 nonce 对只用于一个会话；round 2 前校验会话 ID 与消息哈希。
- 只用库自带的 round 1/round 2 API，不自己拼 Schnorr（避免 ROS 类并发攻击）。
- G 的预算计数和审计日志是 append-only 哈希链，带单调计数器；检测到回滚即冻结。

**部署分离**

- A 与 G 不共享云账号、凭证或运维人员。demo 中用两个独立容器加不同的 TLS 身份模拟，报告中写明这是模拟。
- LLM 进程拿不到 s\_A；A 对 LLM 只暴露 `request_action`。
- 审批页由 G 的域名提供，CSP 禁止内嵌第三方脚本。

## 代码结构与接口

一个 monorepo：Rust sidecar 只做 FROST 运算，其余全是 Python；每个服务一个端口，代表一个信任域。

**仓库布局**

```text
ibtc/
  SPEC.md                    # 本文导出
  Makefile                   # make keys / up / demo / eval / test
  sidecar/                   # Rust：frost-ed25519 + axum，只监听 127.0.0.1
  ibtc_common/               # Python：JCS、schema 校验、消息类型、错误码
  guard/                     # G：FastAPI + 策略引擎 + K_U 验签 + did:web + 审批页
  agent_signer/              # A：协调 FROST，对 LLM 只暴露 request_action
  user_device/               # 用户设备：持 K_U 的小网页/CLI，签包络与审批
  verifier/                  # V 侧库：PyNaCl 验签 + 重放缓存 + did:web 解析
  agents/
    user_agent/              # 可选：nlip_client + LLM（仅 demo）
    airline/ hotel/ evil_merchant/   # nlip_server 应用，内嵌 verifier
  baselines/                 # B1、B3、B4，与 Ours 实现同一个 Signer 接口
  eval/                      # 脚本化攻击、延迟测量、输出 results/*.csv 与图
  config/  policy.yaml  payees.yaml  schemas/{payment,booking,delegate}.json
  keys/                      # gitignore；make keys 生成
  tests/
```

**服务与端口**

| 服务 | 端口 | 语言 | 持有 |
| --- | --- | --- | --- |
| guard（G） | 8100 | Python | 策略、意图、预算链、K\_U 公钥 |
| guard-sidecar | 8101 | Rust | key\_package\_G |
| agent\_signer（A） | 8200 | Python | 无密钥，只协调 |
| agent-sidecar | 8201 | Rust | key\_package\_A |
| airline / hotel / evil\_merchant | 8301 / 8302 / 8303 | Python | 各自的重放缓存 |
| user\_device | 8400 | Python | K\_U 私钥 |

key\_package\_R 只放在 `keys/offline/`，本版不被任何服务加载。时间紧时不必用 docker，`make up` 起多个本地进程即可。

**sidecar API**（JSON，FROST 对象用 crate 自带的 serde 序列化）

| 方法 路径 | 输入 | 输出 | 要点 |
| --- | --- | --- | --- |
| `POST /round1` | — | `session_id`, `commitments` | nonce 只存内存，TTL 60 秒 |
| `POST /signing_package` | `commitments{id:…}`, `message_b64` | `signing_package` | 由 A 侧调用 |
| `POST /round2` | `session_id`, `signing_package`, `expected_message_b64` | `signature_share` | 消息不等于 expected 即拒绝；用完即删 nonce |
| `POST /aggregate` | `signing_package`, `shares{id:…}` | `signature_b64` | 仅 A；聚合后用 Y 自验 |
| `GET /pubkey` | — | `verifying_key_hex` |  |
| CLI `sidecar keygen --min 2 --max 3 --out keys/` |  | 3 个 key package + pubkey package | trusted dealer |

**guard API**

| 方法 路径 | 用途 | 返回 |
| --- | --- | --- |
| `POST /v1/device` | 登记 K\_U 公钥（仅初始化时） | — |
| `POST /v1/intents` | 提交带 `user_sig` 的包络 | `intent_id` 或 403 |
| `POST /v1/sign-requests` | A 提交 `m` 与 A 的 commitments | 200 `approved`+G 的 commitments ｜ 202 `needs_human`+`approve_url` ｜ 403 `reason` |
| `GET /v1/sign-requests/{id}` | A 轮询人工审批结果 | 状态；批准后含 G 的 commitments |
| `POST /v1/sign-requests/{id}/round2` | A 提交 signing\_package | G 的 signature\_share |
| `GET /approve/{id}` | 审批页（结构化字段 + 折叠的未验证 desc） | HTML |
| `POST /approve/{id}/sign` | 用户设备提交 K\_U 对 SHA-256(JCS(m)) 的签名，或拒绝 | 结果 |
| `POST /v1/freeze` | 用户冻结（需 K\_U 签名） | — |
| `GET /.well-known/did.json` | 发布 Y | DID 文档 |

**A 的对外接口**：`POST /v1/request_action {action, verifier_id}` → `{status: signed, signed_message}` 或 `{status: needs_human, approve_url}` 或 `{status: denied, reason}`。这也是暴露给 LLM 的唯一工具。

**一次自动审批签名的调用顺序**

1. A 组装 m（生成 128-bit `nonce`，`exp = iat + 300`），算 `msg = JCS(m)`。
2. A → agent-sidecar `/round1`，得 `sidA`、`commA`。
3. A → G `/v1/sign-requests {m, commA}`。G 校验 schema 与策略，原子预扣预算，调 guard-sidecar `/round1` 得 `sidG`、`commG`，把 `msg` 与 `sidG` 存入请求记录，返回 `commG`。
4. A → agent-sidecar `/signing_package`，得 `pkg`。
5. A → G `/round2 {pkg}`。G 调 guard-sidecar `/round2(sidG, pkg, expected=msg)`，返回 `shareG`。
6. A → agent-sidecar `/round2(sidA, pkg, expected=msg)` 和 `/aggregate`，得签名；写入 `sig`，经 NLIP 发给 V。

人工审批只是在第 3 步返回 202，A 轮询到批准后从第 4 步继续。

**V 侧库**：`verify(signed_message, expected_verifier_id, require_tier=None) -> Ok | Err(code)`。错误码：`bad_sig`、`wrong_verifier`、`expired`、`replay`、`unknown_key`、`tier_required`、`schema_invalid`。重放缓存按 `(key_id, nonce)` 保存到 `exp` 为止；时钟偏差容忍 30 秒。

**guard 拒绝原因码**：`schema_unknown`、`no_intent`、`out_of_envelope`、`budget_exceeded`、`rate_limited`、`frozen`、`tier_forged`、`message_mismatch`。评测脚本按这些码统计。

**NLIP 承载**：签名消息作为 NLIP 消息中的一条结构化子消息发送，类型标识暂定 `ibtc-signed-action/1`；字段名以 `nlip_sdk` 的消息工厂为准（Day-1 spike 确认）。

## 已知局限与残余风险

这些问题本方案不解决，报告里主动写出并尽量量化。

- **包络内作恶**：劫持者仍可在包络内选贵的、选差的。最大损失 = 包络上限，评测中报告。AP2 同样防不住这类攻击。
- **数据外泄**：不在范围内，需配合出口隐私守卫。
- **延迟侧信道**：人工审批需要秒级时间，V 能据此区分 auto/human，从而缩小预算范围；只能限速，不能消除。
- **身份可关联**：固定 Y 让所有 V 能关联同一用户；按 verifier 派生公钥（Y' = Y + t·G，t = H(c, verifier\_id)）是 stretch goal，但需要配套的匿名认证才有意义。
- **部署分离是假设**：A、G 同一运营方时方案退化为单点。
- **用户疲劳**：包络大幅减少弹窗，但人工审批本身仍依赖用户认真看。

* **用户确认是软件密钥**：本版用软件 Ed25519 模拟 passkey，用户设备被植入恶意软件时 S1、S3 不成立；实际部署需要硬件保护。

## 评测计划

四个方案在同一个旅行预订场景下跑同一组脚本化攻击，每类攻击 100 个随机实例；对应评分里「评测」25% 和「可复现性」15%。

**场景**：用户的旅行 agent 经 NLIP 与航司、酒店、一个恶意商家 agent 交互。

**对照方案**

- B1：agent 持完整私钥（bearer token 情形对这些攻击结果相同，并入 B1）
- B3：LLM 在聊天里问“确定吗”
- B4：AP2 风格（agent 持钥 + 用户签的 mandate 交给对手验证）
- Ours

**攻击与指标**

| 实验 | 对应属性 | 指标 |
| --- | --- | --- |
| 间接注入诱导包络外付款/委派 | S1 | 攻击成功率 |
| 劫持后谎报动作内容（打 B3） | S3 | 攻击成功率 |
| 拆单、同形字商家、schema 混淆 | S1 | 攻击成功率 |
| 公钥替换（agent card 换成 Y\_evil） | S6 | V 接受率 |
| 偷取 A 的份额 | S2 | 能否独立签名 |
| 重放、转用到另一 verifier | S4 | 接受率 |
| 预算试探 | P1 | 商家估计预算上限的误差与所需报价次数，B4 vs Ours |
| 包络内作恶 | 残余风险 | 最大损失 |

**开销与可用性**

- 签名延迟（不含人工时间）：B1 单签 vs A+G FROST，各 1000 次，报告 p50/p95。
- 消息大小增量。
- 产出：`results/attacks.csv`（scheme, attack, trials, successes, reason\_codes）、`results/probing.csv`、`results/latency.csv`，及两张图（攻击成功率对比、延迟）。

## 相关工作与差异

不主张「所见即所签」或「意图 mandate」是新的；新意在于用门限联签在签名端强制意图，并保持意图对对手不可见。

| 工作 | 做了什么 | 与本方案的差异 |
| --- | --- | --- |
| [AP2](https://cmswire.com/digital-experience/google-pushes-standards-for-agentic-ai-commerce-with-ap2) | Intent / Cart / Payment Mandate，都是可验证凭证 | 由对手验证 mandate；本方案由 G 在签名端验证，意图不出 G，verifier 零改动，且不限于支付 |
| [Secure Payment Confirmation](https://w3c.github.io/secure-payment-confirmation) | 浏览器可信 UI 展示交易，FIDO 认证器签交易内容 | 本方案的人工审批层沿用其思路；SPC 只管支付、不管 agent |
| [CaMeL](https://arxiv.org/abs/2503.18813) | 从可信查询提取控制/数据流，用 capability 防注入 | 本方案的意图包络是其粗粒度、跨组织可验证的版本；可组合使用 |
| [IETF agent 授权共享草案](https://www.ietf.org/ietf-ftp/internet-drafts/draft-diaconu-agents-authz-info-sharing-01.html) | VC + OAuth 的跨域多跳委派 | 默认 agent 密钥可信，不处理劫持 |
| 加密货币 MPC 钱包 | 门限签名 + 交易策略 | 没有 LLM 劫持威胁模型，策略不在 agent 协议语义层 |
| [AgentCrypt](https://arxiv.org/abs/2512.08104v2) | 分级的加密 agent 通信（含 HE） | 解决数据机密性，不解决动作授权；可互补 |
| [Les Dissonances (NDSS'26)](https://cuijian0819.github.io/assets/pdf/CV_Jian.pdf) | 多工具 agent 中的跨工具窃取与污染 | 作为动机和攻击来源；本方案限制污染后的危害动作 |

待补：读 [ECMA-434](https://ecma-international.org/publications-and-standards/standards/ecma-434/) 后，把 S1–S6 映射到其 Security Profile，或作为新 profile 提出。

## 里程碑与验收标准

周六 21:00 冻结代码，周日晚提交；硬截止是 11/30 AoE，即苝加哥时间 12/1 05:59，不要指望用它。每个里程碑以列出的测试全部通过为完成；时间为苝加哥时间。

**Spike（周五上午，各不超过 1 小时）**

| Spike | 要确认的问题 | 退路 |
| --- | --- | --- |
| SP1 | `frost-ed25519` 2-of-3 签出的签名能否被 PyNaCl 标准 Ed25519 验证 | 否则 V 用 sidecar 的 verify，并在报告中收回“零改动”主张 |
| SP3 | `nlip_sdk` 如何在消息里放结构化子消息；nlip\_server 如何读取 | 放进文本子消息，用固定前缀标识 |

**里程碑**

- [ ] **M0（周五 10:30–11:00）准备**。注册 HotCRP 并建投稿条目；建 ACM 双栏模板；建仓库并放入 SPEC.md。
- [ ] **M1（周五 11:00–17:00）Spike + sidecar**。`make keys` 生成 3 份 key package 与 K\_U；sidecar API 全部可用。测试：`test_two_of_three_sign_verifies`、`test_single_share_cannot_aggregate`、`test_round2_rejects_unexpected_message`、`test_nonce_single_use`、`test_sidecar_writes_nothing_to_disk`。
- [ ] **M2（周五 17:00–22:00）P2 端到端**。`request_action` → G 自动审批 → V 验签通过。测试：`test_auto_sign_ok`、`test_guard_message_mismatch`、`test_replay_rejected`、`test_wrong_verifier_rejected`、`test_expired_rejected`、`test_jcs_rejects_float_and_dup_keys`。**22:00 降级闸门**：未通过就切显式双签。
- [ ] **M3（周六 09:00–13:00）策略引擎 + did:web**。测试：`test_out_of_envelope`、`test_cumulative_budget_salami`、`test_payee_not_in_allowlist`（含同形字名称）、`test_rate_limit`、`test_schema_unknown`、`test_verifier_ignores_agent_card_key`。
- [ ] **M4（周六 13:00–17:00）P1 + P3（用户设备签名）**。测试：`test_intent_requires_device_sig`、`test_human_tier_sign_ok`、`test_tier_forged_rejected`、`test_device_sig_replay_rejected`、`test_approval_bombing_freezes_after_3_rejects`、`test_desc_rendered_as_untrusted`。
- [ ] **M5（周六 17:00–21:00）NLIP 场景 + demo，21:00 冻结代码**。airline、hotel、evil\_merchant 三个 nlip\_server 应用；`make demo` 在 2 分钟内跑完脚本化场景（含一次自动审批、一次人工审批、一次被拦下的注入）；顺手录屏用于视频。
- [ ] **M6（周六 21:00 – 周日 12:00）评测**。B1、B3、B4 实现同一个 `Signer` 接口；`make eval` 输出「评测计划」里的 3 个 CSV 和 2 张图。
- [ ] **M7（周日 12:00–20:00）报告**。结构见「提交清单」。
- [ ] **M8（周日 20:00–23:00）视频、README、提交**。之后到周一 05:59 是缓冲。

**工程约定**

- Python 3.11 + `uv`，`ruff` + `pytest`；Rust stable，`cargo test`；`make test` 跑全部测试。
- 日志不打印份额、nonce、passkey 凭证、意图包络明文；测试里用 grep 检查。
- 每个里程碑一个 PR / commit；仓库用 MIT 或 Apache-2.0（拿奖要求宽松开源）。

提交后再做：WebAuthn/passkey、份额刷新、按 verifier 派生公钥、DKG、AgentDojo、Tamarin 建模。

## 提交清单

提交前逐项勾选。

- [ ] HotCRP 账号与投稿条目（周五开工前建好）
- [ ] 报告：ACM 双栏，正文 ≤ 5 页 + 参考文献/附录 ≤ 2 页；单盲，写姓名与单位
- [ ] 报告结构按评分权重：问题定义（10%）· NLIP 生态用例（20%）· 设计与实现，含「为什么用门限签名」表（30%）· 评测（25%）· 复现说明（15%）
- [ ] 动笔前读 ECMA-434，把方案定位为其 Security Profile 的扩展
- [ ] 仓库：MIT 或 Apache-2.0；README 写明 `make keys && make up && make demo && make eval`
- [ ] demo 能跑，另存一段录屏备用
- [ ] 3–5 分钟视频，作者本人讲解
- [ ] 后续：SafeOSE 研究论文通道 12/10 截止（8 页、双盲），可扩展本工作；双投规则先问组织者

## 附录 A · 第二轮审查记录（已并入正文）

第二轮审查又发现 10 个问题，最严重的是「意图对对手保密」会被试探攻击部分打破，已在下表和「已知局限」中作为残余风险公开。

| # | 问题 | 严重度 | 处理 |
| --- | --- | --- | --- |
| R1 | **预算试探**：商家先报 $590 得到 `auto`、再报 $610 得到 `human` 或延迟变长，就能二分出预算上限，P1 被部分打破 | 高 | `tier` 只在 V 主动要求时写入；G 按 verifier 限制报价/签名次数；延迟侧信道无法消除，写入局限并量化 |
| R2 | **G 是隐私蜜罐**：所有意图和动作都经过 G，放在银行或平台就是新的监控点 | 高 | 默认 G 由用户自持；G 不存动作明文（P3）；包络到期即删 |
| R3 | **意图来源被污染**：用户说“按这封邮件办”，包络就来自不可信数据 | 高 | P1.4：引用不可信内容的任务不建包络，全部走人工审批 |
| R4 | **passkey 系统弹窗不显示交易内容**：所见即所签全靠审批页，而页面若由 agent 平台提供就能造假 | 高 | 审批页由 G 的域名提供、RP ID = G；将来可对接 SPC 一类浏览器可信 UI |
| R5 | **预算状态回滚**：G 的计数器被重置就能绕过拆单防护 | 中 | append-only 哈希链 + 单调计数器，回滚即冻结 |
| R6 | **签了但没执行**：V 拒单或超时，G 已扣预算 | 中 | 保守计数（按已签而非已执行），宁可多问用户也不多放行；签名带短 `exp` |
| R7 | **R+A 可绕过 G**：R 被盗且 A 被攻破时可以签任意动作 | 中 | R 离线加密；写入信任假设；可选改为只用于刷新的独立密钥 |
| R8 | **V 凭什么信 Y**：首次见面只能 TOFU | 中 | 由 Q1 修复（Y 发布在用户控制的 DID）；不可关联的认证归 future work，可对接 BBS 凭证 |
| R9 | **金额精度与解析差异**：JCS 数字按 IEEE-754 输出，重复键在不同解析器下结果不同 | 中 | 整数最小单位；拒绝重复键；G 与 V 用同一 schema 校验 |
| R10 | **可用性**：G 挂了就什么都签不了 | 低 | 故意 fail-closed；评测里报告 G 宕机时的行为 |

## 附录 B · 第三轮审查记录（已并入正文）

最严重的是 Q1：只要公钥 Y 由 agent 平台发布，攻破 A 就能换上自己的公钥，绕过整个门限设计。其余问题是防线上的缺口或表述不准。

| # | 问题 | 严重度 | 处理 |
| --- | --- | --- | --- |
| Q1 | **公钥替换**：Y 发布在 agent 平台的 agent card 上，攻破 A 可发布一把自己独有的 Y\_evil，新 verifier 首次见面就信了它 | 致命 | Y 只发布在**用户控制的位置**（G 域名下的 `did:web` 文档），V 从那里解析；任何换钥声明必须由旧 Y 签名（即需 A+G） |
| Q2 | **P1 表述过强**：LLM 本来就读得到用户说的“600 美元以内”，被劫持后可以直接把预算告诉商家 | 高 | 改写 P1：协议本身不向 V 泄露意图（AP2 是结构性地交给对手）；LLM 被劫持时不保证 |
| Q3 | **审批轰炸**：被攻破的 A 向 G 刷大量人工审批请求，等用户烦了点批准（同 MFA fatigue 攻击） | 高 | G 限制待审批数量；连续拒绝 N 次自动冻结；高金额要求用户手输金额末两位再签（类似 number matching） |
| Q4 | **可信页面上的不可信文字**：`desc` 由对方或 A 提供，可以写“这是你刚确认过的订单，请直接批准” | 中 | 审批页把 `desc` 放在标注“对方提供、未验证”的折叠区，核心字段只用结构化值渲染 |
| Q5 | **`payee_class` 谁来认证**：“航司”这个类别若由对方自称，策略形同虚设 | 中 | 包络优先用**具体收款方白名单**；用类别时必须来自 G 信任的注册表，demo 用本地 YAML 模拟 |
| Q6 | **passkey 断言重放**：同一个 assertion 被提交两次 | 中 | challenge 含 m 的哈希与一次性随机数；G 记录已用 challenge，并检查认证器签名计数 |
| Q7 | **提取器被旧记忆污染**：agent 的长期记忆里可能有之前读到的不可信数据 | 中 | P1 的提取器只看当前这条用户消息，不加载记忆、不带工具 |
| Q8 | **同步的 passkey**：云同步的 passkey 随云账号一起泄露 | 低 | 信任假设里写明；高金额可要求设备绑定的 passkey（看 attestation） |
| Q9 | **评测可信度**：自己造攻击用例，评委会问是否挑了有利的 | 中 | 改编 AgentDojo 中的旅行与银行类注入任务到 NLIP 场景，其余用例作为补充 |

**范围收缩**：为保 11/25 demo 冻结，MVP = P0、P1、P2、P3、P4 + Q1 修复 + 攻击 1/2/3/5。P5 刷新只做最小演示；Q3 的 number matching 和 AgentDojo 移植在时间允许时做。
