"""P2 smoke test against the real processes started by `make up`."""
import time

import httpx

from ibtc_common.didweb import DidWebResolver
from user_device.device import UserDevice
from verifier.lib import Verifier

AIR = "did:web:air.example"
dev = UserDevice.load()
now = int(time.time())
iid = f"int-smoke-{now}"
env = dev.sign_envelope({
    "intent_id": iid,
    "allowed": [{"type": "payment", "payees": [AIR],
                 "max_total": {"value": 60000, "currency": "USD"}, "max_count": 1}],
    "window": {"nbf": now - 10, "exp": now + 3600}})
r = httpx.post("http://127.0.0.1:8100/v1/intents", json=env)
print("intent:", r.status_code, r.json())
action = {"schema": "ibtc/payment@1", "type": "payment",
          "payee": {"id": AIR, "verified_name": "Example Air"},
          "amount": {"value": 48900, "currency": "USD"}, "ref": f"order-{now}",
          "desc": "NYC-SFO 2026-12-03"}
t0 = time.perf_counter()
r = httpx.post("http://127.0.0.1:8200/v1/request_action", json={"action": action, "verifier_id": AIR})
dt = (time.perf_counter() - t0) * 1000
out = r.json()
print(f"request_action: {r.status_code} {out['status']} ({dt:.1f} ms)")
v = Verifier(AIR, ["did:web:localhost%3A8100"], resolver=DidWebResolver())
res = v.verify(out["signed_message"], AIR)
print("V verify:", res)
print("V replay:", v.verify(out["signed_message"], AIR))
r = httpx.post("http://127.0.0.1:8200/v1/request_action", json={"action": action, "verifier_id": AIR})
print("2nd payment (max_count=1):", r.status_code, r.json().get("status"), r.json().get("reason"))
assert res.ok
