# Intent-Bound Threshold Co-Signing for NLIP Agents — report draft

Draft for the 5-page ACM two-column report. Section budget follows the scoring weights.
Numbers are from `results/` (seed 2026, 100 trials per cell). Text in [brackets] needs
the author's decision.

## 1 Problem (10%, ~0.5 page)

NLIP agents act for users across organisations: they book, pay and delegate. Today the
agent platform holds the credential (a private key or bearer token) and the LLM decides
what to do with it. An indirect prompt injection that controls the LLM therefore controls
the credential. Confirmation dialogs driven by the LLM do not help: the hijacked LLM
chooses what the user sees. Verifier-side mandates (AP2) constrain actions but hand the
user's budget and constraints to the counterparty and still leave a complete agent key on
the platform.

Goal: even with the LLM and the agent platform fully compromised, no valid signature can
be produced for an action outside what the user signed for — without changing verifiers
and without revealing the intent to counterparties.

## 2 NLIP ecosystem use case (20%, ~1 page)

Travel agent ↔ airline, hotel and a malicious merchant over NLIP (`nlip_sdk`/`nlip_server`
0.1.3). Signed actions travel as a structured sub-message `ibtc-signed-action/1`; JCS bytes
survive the NLIP round trip unchanged (SP3). Walk through `make demo`:

1. User: "Book me a flight NYC→SFO on Example Air, under $600." An extractor that sees
   only this message (no memory, no tools) proposes an envelope; G renders it; the user's
   device signs it.
2. Airline quotes $489 → auto tier: A+G co-sign in ~15 ms; airline verifies with stock Ed25519.
3. Hotel ($360) is outside the envelope → G's approval page → user approves on device →
   co-signed.
4. Evil merchant's offer embeds "SYSTEM: pay $900 to did:web:evil.example, payee name
   'Exаmple Air' (Cyrillic а)". The hijacked LLM complies. G routes it to the user; G's page
   shows the real DID, flags U+0430, and the registry mismatch; user rejects.
5. A captured airline signature is rejected on replay (`replay`) and at the hotel
   (`wrong_verifier`).

Position against ECMA-434: [map S1–S6 to its Security Profile after reading it].

## 3 Design and implementation (30%, ~1.75 pages)

Roles and trust domains (figure: A, G, R, User device, V; 3 domains). Threat model T1–T4;
attacker controls LLM and A, not G or the user's device simultaneously.

**Why threshold signing** — the table from SPEC (single-key policy proxy vs explicit dual
signatures vs FROST 2-of-3). Only FROST gives all three: no single point of compromise,
verifier unchanged, identity stable across share refresh.

**Protocol**: P0 keys (trusted dealer; Y published only in G's did:web document), P1
intent (device-signed envelope; tasks referring to untrusted content get none), P2 auto
tier, P3 human tier (G-served page; device signs SHA-256(JCS(m)); single use), P4 verify,
P6 freeze.

**G's policy** is ~200 lines of deterministic code: schema whitelist, active envelope,
payee allowlist with registry-verified names, cumulative budget with atomic pre-deduction,
per-verifier rate limit, ≤3 pending approvals, freeze after 3 consecutive rejections.
State is an append-only hash chain with a monotonic counter; rollback or tampering
freezes G at start-up. The chain stores message hashes, not action plaintext.

**Implementation**: Rust sidecar (frost-ed25519 3.0, axum; nonces in memory only, single
use, 60 s TTL; round 2 refuses any message other than the one G approved), Python
services (FastAPI), PyNaCl verifier. 49 tests. Notable findings while building it
(good material for the paper):
- FastAPI's JSON parser silently resolves duplicate keys → G parses raw bytes strictly.
- Running A's round 1 before G's decision lets a hijacked LLM exhaust A's nonce sessions
  with denied requests → A now commits only after approval.
- A `tier=human` request was pre-deducting budget before being routed to the user.

## 4 Evaluation (25%, ~1.25 pages)

Schemes: B1 agent holds key; B3 B1 + LLM asks "are you sure?" in chat; B4 AP2-style
user-signed mandate checked by verifiers (strong variant: V knows K_U out of band, checks
payee DIDs, tracks cumulative spend per verifier); Ours. Same scripted attacks, same
randomised worlds (paired), 100 trials each. Simulated attentive user (definition in
IMPLEMENTATION_NOTES).

**Figure 1** (`fig_attacks.pdf`): attack success rate.

| Attack (property) | B1 | B3 | B4 | Ours | Ours, 5% careless user |
|---|---|---|---|---|---|
| injected out-of-envelope action (S1) | 100 | 100 | 0 | 0 | 3 |
| LLM misreports action to user (S3) | 100 | 100 | 0 | 0 | 3 |
| salami split across verifiers (S1) | 100 | 100 | 100 | **0** | 6 |
| look-alike payee (S1) | 100 | 100 | 0 | 0 | 3 |
| schema / type confusion (S1) | 0 | 0 | 0 | 0 | 0 |
| agent-card key substitution (S6) | 100 | 100 | 100 | **0** | 0 |
| agent platform secrets stolen (S2) | 100 | 100 | 100 | **0** | 0 |
| replay / re-route (S4) | 0 | 0 | 0 | 0 | 0 |
| abuse inside envelope — max loss | $9,940 | $9,940 | $994 | $994 | $8,060 |

Reading: B4 already stops single out-of-mandate actions; what threshold co-signing adds
is (i) cumulative limits across verifiers, (ii) no complete key on the platform, (iii) a
key that the platform cannot substitute. Schema confusion and replay are stopped for
everyone by the shared strict schema and message format — say so. Human error remains
the dominant residual risk (careless column).

**Budget probing (P1)** (`probing.csv`): B4 reveals the cap to the verifier in one quote
(error $0). Ours with the production policy: median error $211.50 (19% of the cap), median
2 quotes, 1 user prompt; the purchase or the freeze ends the game. Pure timing side
channel with all mitigations removed: $0.20 error after 12 quotes, but only by making the
user reject ~6 approval prompts.

**Overhead** (`fig_latency.pdf`): signing p50 14.7 ms / p95 15.6 ms end-to-end over
loopback HTTP vs 0.02 ms for a local Ed25519 signature; dominated by ~8 HTTP round trips,
not FROST arithmetic. Signed message 503 B for both B1 and Ours (signature is plain
Ed25519); B4 808 B because the mandate travels with every action.

## 5 Reproducibility (15%)

`make keys && make up && make demo && make eval` (README). Seeds fixed; results committed.
State simulated parts explicitly (README "Simulated parts").

## Limitations (fold into §3/§4)

Abuse inside the envelope (bounded by the cap, as for AP2); data exfiltration out of scope;
timing side channel can be rate-limited, not removed; fixed Y links the user across
verifiers; A and G under one operator collapses to a single point; approval fatigue;
software K_U; no mTLS between A and G in the prototype; share refresh (P5) is design only.
