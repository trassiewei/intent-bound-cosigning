# IBTC — Intent-Bound Threshold Co-Signing for NLIP Agents

A prompt-injected agent still cannot sign an action its user did not intend. The agent's
Ed25519 signing key is split with FROST (2-of-3): one share sits with the agent platform
(**A**), one with a policy guard in a separate trust domain (**G**), one offline for
recovery (**R**). G co-signs only when the action falls inside an intent envelope the user
signed on their own device, or when the user's device signs that exact action. Verifiers
see a plain Ed25519 signature and need no changes.

NDSS SafeOSE '27 Hackathon · Track 2 (agent identity & authentication), Track 6.

## Reproduce

Requirements: Linux/macOS, Rust stable (`rustup`), [`uv`](https://docs.astral.sh/uv/), Python 3.11.

```bash
uv sync                 # Python deps (.venv)
make keys               # FROST 2-of-3 shares (A, G, R) + group key Y, user-device key K_U
make test               # Rust + Python tests (49)
make up                 # start every trust domain as a local process (ports below)
make demo               # scripted NLIP scenario: auto / human / injection / replay (< 1 s)
make eval               # 9 attacks x 100 trials x 4 schemes, probing, latency -> results/
make down
```

`make eval` takes about 90 s and writes `results/attacks.csv`, `probing.csv`,
`latency.csv`, `latency_summary.csv`, `size.csv`, `fig_attacks.{png,pdf}` and
`fig_latency.{png,pdf}`. It uses its own fresh keys and ports and does not need `make up`.
The committed `results/` are from seed 2026.

| Service | Port | Trust domain | Holds |
|---|---|---|---|
| guard (G) | 8100 | user / separate operator | policy, intents, budget hash chain, K_U public key |
| guard-sidecar | 8101 | ″ | FROST key package G |
| agent_signer (A) | 8200 | agent platform | nothing (coordinates) |
| agent-sidecar | 8201 | ″ | FROST key package A |
| airline / hotel / evil merchant | 8301–8303 | counterparties | replay caches (embedded verifier) |
| user device (CLI) | — | user's device | K_U private key |

`keys/offline/key_package_R.json` is never loaded by any service.

## Try it by hand

```bash
make up
# The user's device approves a pending action (shown by G, not by the agent):
.venv/bin/python -m user_device.cli approve http://localhost:8100/approve/<id>
.venv/bin/python -m user_device.cli freeze        # instant kill switch; `unfreeze` to undo
open http://localhost:8100/.well-known/did.json   # where verifiers get Y (never the agent card)
```

## Layout

```
sidecar/        Rust: frost-ed25519 3.0 + axum, 127.0.0.1 only, nonces in memory only
ibtc_common/    strict JSON + JCS, action schemas, message format, did:web, NLIP carriage
guard/          G: deterministic policy engine, approval page, audit hash chain, did:web
agent_signer/   A: request_action (the LLM's only tool), FROST coordination
user_device/    K_U: signs intent envelopes, approvals, freeze commands
verifier/       V library: PyNaCl verify + replay cache + did:web key pinning
agents/         NLIP merchants (nlip_server apps) and the scripted travel agent
baselines/      B1, B3, B4 and Ours behind one Signer interface
eval/           attacks, budget probing, latency, plots
spikes/         SP1 / SP3 results
```

See `SPEC.md` for the design and `docs/IMPLEMENTATION_NOTES.md` for where the
implementation made decisions the spec left open.

## Simulated parts (stated in the report)

- Trust domains are local processes on different ports; A↔G is plain loopback HTTP (no mTLS).
- K_U is a software Ed25519 key; deployment would hold it in a passkey / secure element.
- `did:web:localhost%3A8100` resolves over http; production did:web is https-only.
- The audit chain's monotonic counter is a file on the same disk (stand-in for a TPM counter).
- The "hijacked LLM" is a scripted attacker calling `request_action`; the user is simulated.

## License

Apache-2.0
