"""Streamable-HTTP transport for fridamcp, with bearer auth.

Wraps FastMCP's streamable-http ASGI app in the pure-ASGI bearer middleware and
serves it with uvicorn. MCP endpoint: ``POST http://<host>:<port>/mcp``.

Security defaults (like gdbmcp): with no token the server warns and is forced
onto loopback; to expose remotely you MUST set ``--auth-token`` / ``FRIDAMCP_TOKEN``.
"""

from __future__ import annotations

import sys

from .auth import BearerAuth, BearerMiddleware

_LOOPBACK = ("127.0.0.1", "localhost", "::1")


def serve(server, cfg) -> None:
    import uvicorn

    auth = BearerAuth(cfg.auth_token)
    host = cfg.host

    if not auth.enabled:
        if host not in _LOOPBACK:
            print(
                "[fridamcp] WARNING: no --auth-token and host is not loopback; "
                "forcing 127.0.0.1. Set --auth-token to expose remotely.",
                file=sys.stderr, flush=True,
            )
            host = "127.0.0.1"
        print("[fridamcp] WARNING: HTTP transport is UNAUTHENTICATED (loopback).",
              file=sys.stderr, flush=True)

    app = server.streamable_http_app()
    app = BearerMiddleware(app, auth)

    print(
        f"[fridamcp] HTTP transport on http://{host}:{cfg.port}/mcp "
        f"(auth={'on' if auth.enabled else 'OFF'})",
        file=sys.stderr, flush=True,
    )
    uvicorn.run(app, host=host, port=cfg.port, log_level="warning")
