"""End-to-end HTTP transport test.

Launches `python -m fridamcp --transport http --auth-token s3cret` on a free
port, then:

  1. POST initialize with NO auth -> 401.
  2. POST initialize with a valid bearer -> 200 + MCP serverInfo.

This proves the HTTP transport boots, bearer auth gates requests, and the MCP
handshake works over streamable-http.

Run:  python tests/test_http.py
"""

import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = "s3cret"


def free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def post(port, headers, body):
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/mcp",
        data=body.encode("utf-8"), headers=headers, method="POST",
    )
    try:
        resp = urllib.request.urlopen(req, timeout=5)
        return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")


def parse_payload(text):
    """Initialize may come back as plain JSON or as an SSE `data:`/`event:` frame."""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            return json.loads(line[len("data:"):].strip())
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        raise AssertionError(f"unparseable response: {text[:300]!r}")


def main():
    port = free_port()

    proc = subprocess.Popen(
        [sys.executable, "-m", "fridamcp", "--pid", "0",
         "--no-frida", "--no-symbol-cache",
         "--transport", "http", "--port", str(port), "--auth-token", TOKEN],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )

    init_body = json.dumps({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                   "clientInfo": {"name": "t", "version": "1"}},
    })
    hdrs = {"Content-Type": "application/json",
            "Accept": "application/json, text/event-stream"}

    try:
        # Wait for boot: the unauthenticated POST should start returning 401.
        deadline = time.time() + 20
        up = False
        while time.time() < deadline:
            try:
                st, _ = post(port, hdrs, init_body)
                if st == 401:
                    up = True
                    break
            except urllib.error.URLError:
                time.sleep(0.3)
        assert up, "server did not come up (no 401 within 20s)"

        print("  [ok] HTTP up; unauthenticated -> 401")

        # Authenticated initialize -> 200 + serverInfo.
        authed = dict(hdrs)
        authed["Authorization"] = f"Bearer {TOKEN}"
        st, text = post(port, authed, init_body)
        assert st == 200, f"expected 200, got {st}: {text[:300]!r}"
        result = parse_payload(text)
        assert "result" in result and result["result"].get("serverInfo"), result
        print("  [ok] authenticated initialize ->", result["result"]["serverInfo"])

        # Bad token -> 401.
        bad = dict(hdrs)
        bad["Authorization"] = "Bearer wrong"
        st, _ = post(port, bad, init_body)
        assert st == 401, f"bad token should be 401, got {st}"
        print("  [ok] bad token -> 401")

        print("\nHTTP TESTS PASSED")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
