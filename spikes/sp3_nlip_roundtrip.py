"""SP3: can a structured sub-message survive an nlip_server round-trip byte-exactly (after JCS)?"""
import json

from fastapi.testclient import TestClient
from nlip_sdk.nlip import AllowedFormats, NLIP_Factory, NLIP_Message, NLIP_SubMessage
from nlip_server.server import NLIP_Session, SafeApplication, setup_server

SUBFORMAT = "ibtc-signed-action/1"


def jcs(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


signed = {"v": 1, "nonce": "abc", "iat": 1795000000, "exp": 1795000300, "tier": "auto",
          "action": {"amount": {"value": 48900, "currency": "USD"}, "desc": "NYC–SFO ✈"},
          "sig": "AAAA"}
seen = {}


class S(NLIP_Session):
    def execute(self, msg: NLIP_Message) -> NLIP_Message:
        got = [s.content for s in (msg.submessages or [])
               if s.format == AllowedFormats.structured and s.subformat == SUBFORMAT]
        seen["got"] = got
        return NLIP_Factory.create_text("ok")


class App(SafeApplication):
    def create_session(self):
        return S()


with TestClient(setup_server(App())) as c:
    m = NLIP_Factory.create_text("please book", language="english")
    m.add_submessage(NLIP_SubMessage(format=AllowedFormats.structured, subformat=SUBFORMAT,
                                     content=signed, label="ibtc"))
    r = c.post("/nlip/", content=m.to_json(), headers={"content-type": "application/json"})
    assert r.status_code == 200, r.text
assert len(seen["got"]) == 1 and jcs(seen["got"][0]) == jcs(signed), seen
print("SP3 OK: structured submessage round-trips; JCS bytes identical")
print("wire:", m.to_json()[:200])
