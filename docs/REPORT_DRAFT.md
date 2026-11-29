# Signer-Side Lifecycle for Intent-Bound Agent Identities — report draft

Focus area 2 (agent identity and authentication). 5-page ACM two-column report; section
budget follows the judging weights. Numbers from `results/` (seed 2026). [Brackets] = the
author's decision. Related work and sources: `docs/RELATED_WORK.md`, BibTeX in `docs/refs.bib`.

## Contributions (put in the introduction)

1. **Signer-side credential lifecycle for agent identities.** An agent identity (Ed25519
   key Y, did:web) whose freeze, revocation, rotation and recovery are enforced by a
   co-signer in the user's trust domain. Revocation needs no verifier cooperation and takes
   effect for the very next signature; a leaked agent credential is neutralised by moving
   custody to a fresh instance while Y, the DID document and every verifier stay unchanged.
2. **Privacy by default, accountability on dispute.** Counterparties never see the user's
   intent; the co-signer's log is a Merkle tree with a published root; verifiers can demand
   receipts; one transaction can be disclosed to an arbiter who decides without trusting
   the co-signer. Strict verifiers also reject signatures produced outside the user's log,
   closing the "recovery share + agent compromised" bypass.
   Completes the lifecycle: issuance binds the identity to the user's device with an
   expiry (`valid_until`) that G enforces and verifiers check from cached documents;
   only the device can renew.
2b. **Pairwise agent identities with one shared lifecycle.** From one FROST sharing, the
   quorum signs under a different identity per counterparty, Y_c = Y + t_c·B, by shifting
   every share by t_c — no keygen, plain Ed25519 for verifiers. Each identity has its own
   did:web document and transparency log, so colluding counterparties find no common
   identifier; the user (or a dispute) links one identity to Y with a proof checkable as
   Y_c − Y = t_c·B. Refresh, repair, expiry and revocation of Y apply to every derived
   identity at once; each can also be revoked alone. [Position against: threshold
   rerandomizable keys (Das et al. 2023, ECDSA; Re-Randomized FROST, Gouvea–Komlo 2024, per-signature
   randomizers) — they give the key math but no per-identity lifecycle, transparency or
   counterparty binding; pairwise DIDs (independent keys, N lifecycles); TAPS (private
   accountability needs non-standard signatures). Security wording: see RELATED_WORK.md §5.3.]
3. **Mutual agent-to-agent authentication over NLIP**: verifiers authenticate the agent
   by Y; the agent authenticates counterparties by challenge-response under their did:web
   keys before any reply reaches the LLM; order results become signed receipts.
4. **Intent-bound co-signing** that keeps verifiers unchanged (plain Ed25519), with an
   evaluation against B1/B3/AP2-style baselines on NLIP.

Do not claim: first threshold signing for LLM agents (KITA, arXiv 2609.05901), trusted
approval rendering (ASU, 2610.21063), intent mandates (AP2, Verifiable Intent).

## 1 Problem (10%)

Agent identity today = a key the agent platform holds (WIMSE/OAuth drafts, A2A signed agent
cards, Visa TAP / Web Bot Auth key directories). Three consequences:
(i) whoever controls the platform — including a prompt-injected LLM — controls the
identity; (ii) lifecycle depends on verifiers: revocation works only if every verifier
checks status (soft-fail, cache TTLs of hours), rotation changes the identity verifiers
know; (iii) authorisation evidence is either handed to counterparties up front (AP2,
Verifiable Intent) or absent, so disputes cannot be settled. Requirements (track 2): an
interoperable agent identity with discovery, a full credential lifecycle, user-to-agent
and agent-to-agent authentication, and explicit privacy/accountability trade-offs.

## 2 NLIP ecosystem use case (20%)

Travel agent ↔ airline / hotel / malicious merchant over NLIP (`nlip_server` apps;
signed actions as structured sub-message `ibtc-signed-action/1`, JCS-stable across NLIP). `make demo` walks through: user-signed intent → auto-tier purchase → device-approved
booking → injected payment blocked → **look-alike "Example Air" fails mutual
authentication** → replay rejected → **A's share leaks: new A instance,
same identity, stolen share refused by G** → **freeze takes effect at the signer; device renews the identity** →
**airline requires a receipt; the user discloses one purchase to an arbiter** →
**pairwise mode: airline and hotel see unrelated identities; the user links one; one is
retired alone**.
[Optional: one paragraph proposing `ibtc-*` sub-message types as an NLIP/ECMA-430 extension.]

## 3 Design and implementation (30%)

Roles: A (agent platform), G (guard, user's domain), R (offline recovery), user device
(K_U), verifiers V. Identity = group key Y, published only in G's did:web document.

- **Co-signing**: FROST(Ed25519) 2-of-3; G co-signs only inside a device-signed envelope
  or for an action the device approved byte-for-byte (rendered on the device from the
  signed bytes). Deterministic policy (~200 LoC), cumulative budgets across verifiers.
- **Lifecycle** (table, maps 1:1 to the track's list): issuance (keygen + device
  registration with `valid_until`), rotation (refresh; rotate-agent = repair + refresh),
  expiration (G refuses, V checks cached `valid_until`; K_U renews, R cannot), revocation
  (K_U or R; final; DID status), recovery (device: R + 24 h cancellable time lock;
  agent: rotate-agent); plus freeze.
  Key insight: because every signature needs G's share, lifecycle state lives at the
  signer; verifiers only need the stable Y.
- **Share-bound channel authentication**: each party proves possession of its share
  (Ed25519 under its public verifying share); refreshing shares rotates these credentials
  for free — no separate certificates to manage.
- **Mutual authentication** (user↔agent: K_U envelopes/approvals; agent→G: share-bound;
  agent→merchant: Y signatures; merchant→agent: did:web challenge-response proofs, 329 B,
  verify 0.04 ms). Authentication ≠ honesty: the evil merchant authenticates; G stops it.
- **Transparency and disputes**: Merkle log; checkpoint in the DID doc signed with s_G
  and bound to Y by share interpolation (Y = 2V_A − V_G); RFC 6962 consistency proofs, so a
  strict verifier detects a forked or rewound log and keeps two signed checkpoints as
  transferable evidence; receipts, dispute bundles, arbiter.
- **Pairwise identities**: G alone picks the identity from the verifier id (enforced per
  request: `pseudonym_mismatch`, `pairwise_required`); sidecar ops take a tweak; per-identity
  logs are pure functions of the main log, checkpoints signed with s_G + t_c and bound to
  Y_c by the shifted verifying shares; the root origin refuses receipts for pairwise
  signatures; link proofs and dispute bundles carry the registration record with an
  inclusion proof in the root log. Security rests on DDH (unlinkability) and the
  related-key security of key-prefixed Schnorr (Ed25519 hashes the public key).
- **Transport**: A and the recovery courier reach G over mutual TLS 1.3; TLS is not the
  credential (stolen TLS cert + stolen old share → 401).
- **Why threshold signing** (table from SPEC).
- Implementation: Rust sidecar (frost-ed25519 3.0) for all share operations incl. offline
  R; Python services; 95 tests. Implementation lessons: frost-core 3.0.0 `refresh_share`
  leaves `KeyPackage.verifying_share` stale; FastAPI's JSON parser resolves duplicate keys;
  running A's round 1 before G decides lets an attacker exhaust nonce sessions; a
  `tier=human` request pre-deducted budget; verifier key caches made revocation silently
  ineffective.

## 4 Evaluation (25%)

**E1 revocation exposure** (`fig_revocation`, `revocation.csv`). Attacker holding the
agent's signing material tries one new signature per second for 2 h after revocation.

| Scheme / verifier policy | forged signatures accepted | exposure |
|---|---|---|
| key on platform, DID-doc TTL 60 s | 30 | 30 s |
| key on platform, TTL 1 h | 1,800 | 30 min |
| key on platform, TTL 24 h | 7,200 | ≥ 2 h |
| key on platform, soft-fail (status fetch blocked) | 7,200 | unbounded |
| **Ours (any verifier policy)** | **0** | **0 s** (already-issued signatures expire ≤ 300 s) |

**E2 compromise recovery** (`recovery.csv`): proactive refresh p50 42 ms; replacing a
compromised A (repair + refresh) p50 75 ms; identity unchanged; verifier actions 0; the
stolen share cannot authenticate to G afterwards. Re-keying a platform-held key changes
the key verifiers must fetch and leaves the old key usable until each refreshes (E1).

**E3 accountability** (`accountability.csv`): strict verifiers accept 100/100 signatures in
the user's log and 0/100 produced outside it (lenient: 100/100); a forked history shown to
a strict verifier that saw the other one is detected 20/20 (both directions); consistency
proof 373 B; strict verification incl. receipt + consistency check p50 4.7 ms (in-process);
receipt 696 B; dispute bundle 3.8 KB (4 records); arbiter 0.13 ms; counterparty-visible
artefacts contain no intent data.

**E4 intent-bound co-signing** (`fig_attacks`): 9 attacks × 100 trials; Ours 0% on all
except in-envelope abuse (bounded by the cap, $994 vs $9,940 for B1/B3); AP2-style B4 fails
on cross-verifier salami, key substitution and stolen platform secrets. Budget probing:
B4 reveals the cap in 1 quote; Ours median error $211.50 (2 quotes).

**E4b pairwise identities** (`pairwise.csv`, 20 merchants, in-process G): merchant pairs
sharing any identifier they observe (key, DID, verifying shares, checkpoint root/sig):
root identity 190/190, pairwise 0/190. Co-signing p50 6.7 ms vs 6.6 ms (first contact
8.7 vs 8.4 ms: one extra identity call); DID document 1,086 vs 980 B; strict verification
on the pairwise log p50 5.0 ms; link proof 1.5 KB, verify 77 µs; dispute on a pairwise
signature → authorized_by_intent; 20 identities, 1 refresh ceremony.

**E5 overhead**: co-signing p50 16.1 ms end-to-end with A↔G over mutual TLS 1.3 (incl.
share-bound auth) vs 0.02 ms local; signed message 503 B
(unchanged); merchant reply proof 329 B, verify 0.04 ms.

## 5 Reproducibility (15%)

`make keys && make up && make demo && make eval` (README). Fixed seeds; results committed;
simulated parts listed in the README.

## Limitations

Lifecycle relies on G's availability (fail-closed) and honesty for co-signing decisions;
fork detection covers what one verifier sees over time; cross-verifier gossip of
checkpoints is not implemented; A and G under one operator collapses to a single point; R + compromised A
can still sign for lenient verifiers; in-envelope selection attacks (A-VIP) remain;
software K_U; ceremony material not end-to-end encrypted to A/R (G leg is mTLS); trusted-dealer issuance (DKG = future work);
merchant DIDs resolved via a fixed local table (stands in for DNS+TLS); device recovery time lock trades availability for
safety; pairwise identities hide nothing at the network/metadata level (all live under
the guard operator's host: anonymity set = its users; timing, IP, payment rails).
