"""Unit tests for the bearer auth + ASGI middleware (no network)."""

import asyncio
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from fridamcp.auth import BearerAuth, BearerMiddleware


def test_bearer_auth():
    a = BearerAuth("s3cret")
    assert a.enabled
    assert a.accepts("Bearer s3cret")
    assert not a.accepts("Bearer wrong")
    assert not a.accepts("Bearer s3cretX")   # different length, still rejected
    assert not a.accepts("")                   # missing
    assert not a.accepts("s3cret")             # raw token, no scheme

    none = BearerAuth(None)
    assert not none.enabled
    assert none.accepts("") and none.accepts("anything")
    print("  [ok] BearerAuth accepts/rejects")


async def _drive(auth, headers, scope_type="http"):
    downstream = {"called": False, "status": None}

    async def app(scope, receive, send):
        downstream["called"] = True
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    sends = []

    async def send(msg):
        sends.append(msg)

    raw_headers = [(k.encode(), v.encode()) for k, v in headers.items()]
    scope = {"type": scope_type, "headers": raw_headers}
    await BearerMiddleware(app, auth)(scope, None, send)
    return downstream, sends


def test_middleware_gates_http():
    auth = BearerAuth("tok")

    cap, sends = asyncio.run(_drive(auth, {}))
    assert not cap["called"] and sends[0]["status"] == 401, "no header -> 401"

    cap, sends = asyncio.run(_drive(auth, {"authorization": "Bearer tok"}))
    assert cap["called"] and sends[0]["status"] == 200, "good token -> pass"

    cap, sends = asyncio.run(_drive(auth, {"authorization": "Bearer nope"}))
    assert sends[0]["status"] == 401 and not cap["called"], "bad token -> 401"

    # Non-HTTP scopes (lifespan etc.) always pass through.
    cap, sends = asyncio.run(_drive(auth, {}, scope_type="lifespan"))
    assert cap["called"], "lifespan passes through"

    # Unauthenticated mode lets everything through.
    cap, sends = asyncio.run(_drive(BearerAuth(None), {}))
    assert cap["called"] and sends[0]["status"] == 200
    print("  [ok] BearerMiddleware gates HTTP, passes non-http")


def main():
    test_bearer_auth()
    test_middleware_gates_http()
    print("\nAUTH TESTS PASSED")


if __name__ == "__main__":
    main()
