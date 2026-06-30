"""Shared-secret bearer-token authentication for the HTTP transport.

Pure-ASGI middleware (no Starlette dependency) so it is stable regardless of the
mcp SDK's auth API churn. Constant-time compare via ``hmac.compare_digest``.

Mirrors gdbmcp: a token set via ``--auth-token`` / ``FRIDAMCP_TOKEN`` gates every
HTTP request with ``Authorization: Bearer <token>``; without a token the server
warns and should bind to loopback only (enforced by the HTTP transport).
"""

from __future__ import annotations

import hmac
from typing import Optional


class BearerAuth:
    def __init__(self, token: Optional[str]):
        self.token = token.encode("utf-8") if token else None

    @property
    def enabled(self) -> bool:
        return self.token is not None

    def accepts(self, header_value: str) -> bool:
        if self.token is None:
            return True  # unauthenticated mode (caller must bind loopback)
        if not header_value:
            return False
        parts = header_value.split(None, 1)
        # Require the "Bearer" scheme — a bare token is not accepted.
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return False
        presented = parts[1].strip().encode("utf-8")
        return hmac.compare_digest(presented, self.token)


class BearerMiddleware:
    """ASGI middleware: reject HTTP requests without a valid bearer token."""

    def __init__(self, app, auth: BearerAuth):
        self.app = app
        self.auth = auth

    async def __call__(self, scope, receive, send):
        # Only HTTP requests are gated; lifespan/websocket pass through.
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = dict(scope.get("headers") or ())
        authz = headers.get(b"authorization", b"").decode("latin-1")
        if not self.auth.accepts(authz):
            await _unauthorized(send)
            return
        await self.app(scope, receive, send)


async def _unauthorized(send) -> None:
    body = b'{"error":"unauthorized"}'
    await send({
        "type": "http.response.start",
        "status": 401,
        "headers": [
            (b"content-type", b"application/json"),
            (b"www-authenticate", b'Bearer realm="fridamcp"'),
        ],
    })
    await send({"type": "http.response.body", "body": body})
