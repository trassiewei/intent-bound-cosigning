# Spike results (2026-11-27)

## SP1 — FROST(Ed25519) output verifies under PyNaCl: PASS
`frost-ed25519` 3.0.0, 2-of-3 trusted dealer, A+G co-sign → 64-byte signature that
`nacl.signing.VerifyKey(Y).verify(msg, sig)` accepts (see `tests/test_sidecar.py::test_two_of_three_sign_verifies`).
"Verifier zero-change" claim holds; no fallback needed.

## SP3 — NLIP carriage: PASS
`nlip_sdk` 0.1.3 / `nlip_server` 0.1.3. Signed message is sent as
`NLIP_SubMessage(format="structured", subformat="ibtc-signed-action/1", content=<dict>, label="ibtc")`.
On the server, `NLIP_Session.execute(msg)` reads it from `msg.submessages`. JCS bytes are
identical after the round-trip (ints and non-ASCII strings preserved). See `spikes/sp3_nlip_roundtrip.py`.
Note: `NLIP_Message.add_json()` hard-codes subformat "JSON", so we build the sub-message directly.
