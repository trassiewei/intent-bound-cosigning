"""Run G with both listeners in one process (shared state):

  public HTTP   $IBTC_GUARD_PORT (8100): did:web document, receipts, approval pages
  mutual TLS    $IBTC_GUARD_AGENT_PORT (8110): agent + ceremony endpoints, client
                certificate required, TLS 1.3 only (enabled when $IBTC_TLS_DIR is set)

  python -m guard.serve
"""
import asyncio
import os
import ssl
from pathlib import Path

import uvicorn

from .main import app, port


def main() -> None:
    servers = [uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=int(port),
                                             log_level="warning", timeout_graceful_shutdown=2))]
    tls = os.environ.get("IBTC_TLS_DIR")
    if tls:
        d = Path(tls)
        servers.append(uvicorn.Server(uvicorn.Config(
            app, host="127.0.0.1", port=int(os.environ.get("IBTC_GUARD_AGENT_PORT", "8110")),
            log_level="warning", timeout_graceful_shutdown=2, ssl_certfile=str(d / "guard.pem"),
            ssl_keyfile=str(d / "guard.key"), ssl_ca_certs=str(d / "ca.pem"),
            ssl_cert_reqs=ssl.CERT_REQUIRED, ssl_version=ssl.PROTOCOL_TLS_SERVER)))

    async def run() -> None:
        # Only one server receives SIGTERM/SIGINT; when it stops, stop the other too.
        tasks = [asyncio.create_task(s.serve()) for s in servers]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for s in servers:
            s.should_exit = True
        await asyncio.gather(*tasks, return_exceptions=True)
    asyncio.run(run())


if __name__ == "__main__":
    main()
