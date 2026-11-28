"""uvicorn entry point: `uvicorn guard.main:app --port 8100`.

State lives under $IBTC_RUN_DIR (default run/): the hash-chained audit log and the
monotonic counter file (in the demo both sit on the same disk; in deployment the counter
is a TPM/SE counter). Env overrides exist so the evaluation can run a second stack.
"""
import os
from pathlib import Path

from .app import GuardConfig, create_app, load_yaml

ROOT = Path(__file__).resolve().parent.parent
RUN = Path(os.environ.get("IBTC_RUN_DIR", ROOT / "run"))
RUN.mkdir(exist_ok=True)
port = os.environ.get("IBTC_GUARD_PORT", "8100")
cfg = GuardConfig(
    did=f"did:web:localhost%3A{port}",
    public_base_url=f"http://localhost:{port}",
    sidecar_url=os.environ.get("IBTC_GUARD_SIDECAR", "http://127.0.0.1:8101"),
    audit_path=RUN / "guard-audit.jsonl",
    counter_path=RUN / "guard-counter",
    tls_required=bool(os.environ.get("IBTC_TLS_DIR")),
)
if "IBTC_POLICY" in os.environ:
    cfg.policy = load_yaml(Path(os.environ["IBTC_POLICY"]))
app = create_app(cfg)
