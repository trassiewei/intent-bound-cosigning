"""uvicorn entry point: `uvicorn agent_signer.main:app --port 8200`."""
import os

from .app import AgentConfig, create_app

app = create_app(AgentConfig(
    sidecar_url=os.environ.get("IBTC_AGENT_SIDECAR", "http://127.0.0.1:8201"),
    guard_url=os.environ.get("IBTC_GUARD_URL", "http://127.0.0.1:8100"),
    tls_dir=os.environ.get("IBTC_TLS_DIR"),
))
