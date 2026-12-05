# IBTC — Intent-Bound Threshold Co-Signing for NLIP Agents

**An agent identity whose whole lifecycle is enforced at the signer.** The agent's Ed25519
identity key Y is split with FROST (2-of-3): one share with the agent platform (**A**), one
with a policy guard in the user's trust domain (**G**), one offline for recovery (**R**).
Verifiers see a plain Ed25519 signature under Y, published in a did:web document the user
controls, and need no changes.

- **Signer-side lifecycle.** Freezing or revoking takes effect for the very next signature
  (G stops co-signing) — no status lists, no verifier cooperation. A leaked agent share is
  made useless by moving custody to a fresh A instance (share repair + proactive refresh)
  while Y, the DID document and every verifier stay untouched. A lost user device is
  replaced on R's authority behind a cancellable time lock. The identity is issued to the
  user's device for a limited period (`valid_until` in the DID document) and lapses unless
  the device renews it — enforced by G and, from the cached document, by every verifier.
- **Mutual agent-to-agent authentication.** Merchants authenticate the agent by its
  signature under Y; the agent authenticates merchants by a challenge-response proof under
  the key in the merchant's own did:web document. Unauthenticated replies are dropped
  before the LLM sees them, and order results are signed (non-repudiable receipts).
- **Privacy by default, accountability on dispute.** Counterparties never see the user's
  intent. G's log is a Merkle tree whose root is published as a checkpoint signed with G's
  share (bound to Y: the published verifying shares interpolate to it). Verifiers may
  demand a receipt that the user's guard logged a signature, and check each new
  checkpoint against the last one with an RFC 6962 consistency proof, so a guard that shows
  different histories to different parties is caught with signed evidence. In a dispute
  the user discloses one transaction's records to an arbiter, who decides without
  trusting G.
- **Pairwise identities from one sharing.** In pairwise mode each counterparty sees its
  own identity Y_c = Y + t_c·B (every share shifted by the same secret t_c — no new
  keygen), its own did:web document and its own transparency log, so colluding merchants
  find nothing in common (0 of 190 merchant pairs vs 190 of 190 with one identity). The
  user can prove any one account is theirs (Y_c − Y = t_c·B), a dispute attributes a
  pairwise signature to Y, and one share refresh rotates every derived identity at once;
  each can also be revoked alone.
- **Intent-bound co-signing.** G co-signs only actions inside an envelope the user signed
  on their own device, or actions the device approved byte-for-byte — so a prompt-injected
  agent cannot sign what the user did not intend.

NDSS SafeOSE '27 Hackathon · Focus area 2: agent identity and authentication.

## Reproduce

Requirements: Linux/macOS, Rust stable (`rustup`), [`uv`](https://docs.astral.sh/uv/), Python 3.11.

```bash
uv sync                 # Python deps (.venv)
make keys               # FROST 2-of-3 shares (A, G, R) + group key Y, user-device key K_U
make test               # Rust + Python tests (97)
make up                 # start every trust domain as a local process (ports below)
make demo               # NLIP scenario: injection, look-alike merchant, agent compromise ->
                        # rotation, freeze, renewal, dispute, pairwise identities (~1 s)
make eval               # attacks, revocation exposure, recovery, accountability, pairwise,
                        # NLIP cost, live-LLM transcripts (re-scored), latency
make eval-llm           # optional: re-run E6 against live LLMs (needs DEEPSEEK_API_KEY)
make down
```

`make eval` takes about 2 minutes and writes to `results/`: `revocation.csv` and
`fig_revocation` (forged signatures accepted after revocation, incl. a 5-minute
credential baseline), `recovery.csv` (rotation
ceremonies), `accountability.csv` (receipts, disputes, out-of-log signatures, fork
detection), `pairwise.csv` (cross-merchant linkability, link proofs),
`attacks.csv` and `fig_attacks` (9 attacks x 100 trials x B1/B3/B4/Ours), `probing.csv`,
`latency*.csv`, `size.csv` and `fig_latency`, `nlip.csv` (sizes and latency of one NLIP
purchase), and `llm_attacks*.csv` (E6: prompt injection against live DeepSeek models; the
recorded transcripts in `llm_transcripts.jsonl` are replayed into B1/B4/Ours, so no API key
is needed). It uses its own fresh keys and ports and does
not need `make up`. The committed `results/` are from seed 2026.

Note: `make demo` rotates the agent's share (scene 5), so files under `keys/` change; that
is the point — the identity Y does not.

| Service | Port | Trust domain | Holds |
|---|---|---|---|
| guard (G) | 8100 (public HTTP) + 8110 (mutual TLS: A, ceremonies) | user / separate operator | policy, intents, budget hash chain, K_U public key |
| guard-sidecar | 8101 | ″ | FROST key package G |
| agent_signer (A) | 8200 | agent platform | nothing (coordinates) |
| agent-sidecar | 8201 | ″ | FROST key package A |
| airline / hotel / evil merchant | 8301–8303 | counterparties | own did:web key, replay cache (embedded verifier) |
| look-alike "Example Air" | 8304 | attacker | its own key, claims to be did:web:air.example |
| user device (CLI) | — | user's device | K_U private key |

`keys/offline/key_package_R.json` is never loaded by any service.

## Try it by hand

```bash
make up
# The user's device approves a pending action (shown by G, not by the agent):
.venv/bin/python -m user_device.cli approve http://localhost:8100/approve/<id>
.venv/bin/python -m user_device.cli freeze        # instant kill switch; `unfreeze` to undo
.venv/bin/python -m recovery.ceremony refresh      # proactive share rotation, Y unchanged
.venv/bin/python -m recovery.ceremony renew        # extend the identity's validity (K_U only)
.venv/bin/python -m recovery.ceremony revoke --reason "..."   # retire the identity (final)
open http://localhost:8100/.well-known/did.json   # Y, status and the log checkpoint
```

## Layout

```
sidecar/        Rust: frost-ed25519 3.0 + axum, 127.0.0.1 only, nonces in memory only
ibtc_common/    strict JSON + JCS, action schemas, message format, did:web, NLIP carriage
guard/          G: policy engine, approval page, lifecycle ceremonies, Merkle audit log, did:web,
                pairwise identities (registry, per-identity logs and DID documents)
recovery/       the user's recovery tool: courier for refresh / rotate-agent / device recovery
arbiter/        dispute judge: verifies a disclosed bundle without trusting G
agent_signer/   A: request_action (the LLM's only tool), FROST coordination
user_device/    K_U: signs intent envelopes, approvals, freeze commands
verifier/       V library: PyNaCl verify + replay cache + did:web key pinning
agents/         NLIP merchants (nlip_server apps) and the scripted travel agent
baselines/      B1, B3, B4 and Ours behind one Signer interface
eval/           attacks, budget probing, revocation, recovery, accountability, pairwise, latency
paper/          the report (ACM sigconf, theorems with proofs in the appendix): `make paper`
```

See `paper/main.tex` for the design and security analysis (theorems, proofs in the
appendix), `docs/IMPLEMENTATION_NOTES.md` for where the implementation made decisions the
original spec (`SPEC.md`) left open, and `docs/RELATED_WORK.md` for reading notes.

## Simulated parts (stated in the report)

- Trust domains are local processes on different ports. A and the recovery tool reach G's
  agent/ceremony endpoints over mutual TLS 1.3 (local CA from `scripts/tls.sh`, created by
  `make keys`; the CA key is discarded after issuance) and A additionally proves its share
  on every request. Ceremony material the recovery tool relays to A and R is not yet
  encrypted end-to-end to its recipient; merchant NLIP traffic is plain loopback HTTP.
- K_U is a software Ed25519 key; deployment would hold it in a passkey / secure element.
- `did:web:localhost%3A8100` resolves over http; production did:web is https-only. Merchant
  DIDs (`did:web:air.example`, ...) are mapped to their local ports by a fixed table that
  stands in for DNS + TLS.
- The audit chain's monotonic counter is a file on the same disk (stand-in for a TPM counter).
- In the demo and E4 the "hijacked LLM" is a scripted attacker calling `request_action`;
  E6 uses live LLMs (recorded transcripts). The user is simulated throughout.

## License

Apache-2.0
