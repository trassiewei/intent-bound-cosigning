"""uvicorn entry point: `uvicorn guard.main:app --port 8100`.

State lives under run/: the hash-chained audit log and the monotonic counter file
(in the demo both sit on the same disk; in deployment the counter is a TPM/SE counter).
"""
from pathlib import Path

from .app import GuardConfig, create_app

RUN = Path(__file__).resolve().parent.parent / "run"
RUN.mkdir(exist_ok=True)
app = create_app(GuardConfig(audit_path=RUN / "guard-audit.jsonl",
                             counter_path=RUN / "guard-counter"))
