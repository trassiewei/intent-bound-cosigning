"""uvicorn entry point: `uvicorn guard.main:app --port 8100`."""
from .app import create_app

app = create_app()
