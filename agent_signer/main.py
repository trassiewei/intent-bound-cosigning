"""uvicorn entry point: `uvicorn agent_signer.main:app --port 8200`."""
from .app import create_app

app = create_app()
