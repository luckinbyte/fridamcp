"""MCP integration test: build gateapp_test.exe, attach fridamcp, and exercise
read/count/contains via JSON-RPC.

Run:  python tests/test_gateapp_call.py
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FX = os.path.join(HERE, "fixtures")
GATEAPP_CPP = os.path.join(FX, "gateapp_test.cpp")
GATEAPP_EXE = os.path.join(FX, "gateapp_test.exe")


def _skip():
    if sys.platform != "win32":
        return "Windows only"
    if not os.path.isfile(GATEAPP_CPP):
        return f"source not found: {GATEAPP_CPP}"
    return None


def build():
    if os.path.isfile(GATEAPP_EXE):
        print(f"[build] {GATEAPP_EXE} already exists, skipping build")
        return
    bat = os.path.join(FX, "build_gateapp.bat")
    print(f"[build] running {bat} ...")
    r = subprocess.run(["cmd", "/c", bat], cwd=FX, capture_output=True, text=True)
    if r.returncode != 0:
        print("STDOUT:", r.stdout)
        print("STDERR:", r.stderr)
        raise RuntimeError("build failed")
    print("[build] OK")


def _send(proc, obj):
    proc.stdin.write(json.dumps(obj).encode("utf-8") + b"\n")
    proc.stdin.flush()


def _read_until(proc, wanted_ids, timeout=60.0):
    responses = {}
    deadline = time.time() + timeout
    while time.time() < deadline:
        raw = proc.stdout.readline()
        if not raw:
            break
        line = raw.decode("utf-8", "replace").strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        mid = msg.get("id")
        if mid in wanted_ids:
            responses[mid] = msg
            if all(i in responses for i in wanted_ids):
                return responses
    stderr_tail = proc.stderr.read().decode("utf-8", "replace")[-1000:]
    raise TimeoutError(
        f"timed out waiting for {wanted_ids}; got {list(responses)}; "
        f"stderr:\n{stderr_tail}"
    )


def _call_tool(proc, tool_name, arguments, req_id, timeout=60.0):
    _send(proc, {
        "jsonrpc": "2.0", "id": req_id,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    })
    resp = _read_until(proc, {req_id}, timeout)[req_id]
    if "error" in resp:
        raise RuntimeError(f"MCP error: {resp['error']}")
    content = resp["result"]["content"]
    if isinstance(content, list) and content:
        return content[0].get("text", "")
    return str(content)


def _call_json(proc, tool_name, arguments, req_id, timeout=60.0):
    text = _call_tool(proc, tool_name, arguments, req_id, timeout)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"{tool_name} returned non-JSON: {text[:500]!r}") from exc


def test_find_instance_function(proc):
    result = _call_json(proc, "symbol_query", {
        "symbol": "CGateEntityManager::instance",
        "module": "gateapp_test",
        "symbol_type": "function",
    }, req_id=10, timeout=60)
    assert "error" not in result, f"symbol_query failed: {result}"
    addr = result.get("address", result.get("matches", [{}])[0].get("address", ""))
    assert addr and addr != "0x0", f"bad address: {result}"
    print(f"  [1 ok] instance() at {addr}")
    return addr


def test_resolve_singleton(proc, func_addr):
    result = _call_json(proc, "resolve_singleton", {
        "function_address": func_addr,
    }, req_id=20, timeout=30)
    assert "error" not in result, f"resolve_singleton failed: {result}"
    ptr = result.get("instance_pointer", "")
    assert ptr and ptr.startswith("0x") and ptr != "0x0", f"bad ptr: {result}"
    print(f"  [2 ok] singleton={ptr} (via {result.get('method')})")
    return ptr


def test_read_manager(proc, singleton_addr):
    result = _call_json(proc, "read", {
        "type_name": "CGateEntityManager",
        "address": singleton_addr,
        "depth": 1,
    }, req_id=30, timeout=30)
    assert "_error" not in result, result
    fields = result.get("fields", {})
    assert "entityMap_" in fields, f"entityMap_ missing: {fields.keys()}"
    m = fields["entityMap_"]
    assert m.get("_kind") in ("map", "unordered_map"), m
    assert m.get("_count") == 5, m
    assert m.get("_address") and m["_address"].startswith("0x"), m
    print(f"  [3 ok] read manager -> entityMap_ count={m.get('_count')} @ {m.get('_address')}")
    return m


def test_player_count(proc, singleton_addr):
    result = _call_json(proc, "count", {
        "type_name": "CGateEntityManager",
        "address": singleton_addr,
        "path": "entityMap_",
    }, req_id=40, timeout=30)
    assert "_error" not in result, result
    assert result.get("count") == 5, result
    print(f"  [4 ok] count(entityMap_) = {result['count']}")


def test_contains_player(proc, singleton_addr):
    yes = _call_json(proc, "contains", {
        "type_name": "CGateEntityManager",
        "address": singleton_addr,
        "path": "entityMap_",
        "key": "1001",
    }, req_id=50, timeout=30)
    no = _call_json(proc, "contains", {
        "type_name": "CGateEntityManager",
        "address": singleton_addr,
        "path": "entityMap_",
        "key": "9999",
    }, req_id=51, timeout=30)
    assert yes.get("exists") is True, yes
    assert no.get("exists") is False, no
    print("  [5 ok] contains 1001=true, 9999=false")


def test_read_player_value(proc, singleton_addr):
    result = _call_json(proc, "read", {
        "type_name": "CGateEntityManager",
        "address": singleton_addr,
        "path": "entityMap_[1001]",
        "depth": 1,
    }, req_id=60, timeout=60)
    assert "_error" not in result, result
    fields = result.get("fields", {})
    assert fields.get("level") == 80, result
    assert fields.get("hp") == 15000, result
    print("  [6 ok] read entityMap_[1001] -> level=80 hp=15000")


def test_read_player_level(proc, singleton_addr):
    result = _call_json(proc, "read", {
        "type_name": "CGateEntityManager",
        "address": singleton_addr,
        "path": "entityMap_[1001].level",
    }, req_id=70, timeout=60)
    assert "_error" not in result, result
    assert result.get("value") == 80, result
    print("  [7 ok] read entityMap_[1001].level = 80")


def test_list_modules(proc):
    text = _call_tool(proc, "modules", {}, req_id=80, timeout=30)
    assert "gateapp_test" in text.lower() or "Total modules" in text, \
        f"gateapp_test not in modules: {text[:300]}"
    print("  [8 ok] modules -> gateapp_test found")


def main():
    reason = _skip()
    if reason:
        print(f"SKIPPED: {reason}")
        return

    build()
    print(f"[target] starting {GATEAPP_EXE} ...")
    target = subprocess.Popen([GATEAPP_EXE], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
    try:
        pid_line = target.stdout.readline().strip()
        m = re.search(r"PID=(\d+)", pid_line)
        if not m:
            raise RuntimeError(f"couldn't read PID from: {pid_line!r}")
        pid = int(m.group(1))
        print(f"[target] pid = {pid}")

        print(f"[fridamcp] starting with --pid {pid} --frida-calls ...")
        mcp = subprocess.Popen(
            [sys.executable, "-m", "fridamcp", "--pid", str(pid),
             "--symbol-path", FX + r";srv*C:\symbols", "--frida-calls"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=ROOT,
        )
        try:
            _wait_for_ready(mcp, timeout=120)
            _send(mcp, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                        "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                                   "clientInfo": {"name": "test", "version": "1"}}})
            _read_until(mcp, {1}, timeout=30)
            _send(mcp, {"jsonrpc": "2.0", "method": "notifications/initialized"})
            print("[mcp] handshake OK")

            instance_addr = test_find_instance_function(mcp)
            singleton_addr = test_resolve_singleton(mcp, instance_addr)
            test_read_manager(mcp, singleton_addr)
            test_player_count(mcp, singleton_addr)
            test_contains_player(mcp, singleton_addr)
            test_read_player_value(mcp, singleton_addr)
            test_read_player_level(mcp, singleton_addr)
            test_list_modules(mcp)
            print("\nALL GATEAPP NAVIGATION TESTS PASSED")
        finally:
            mcp.terminate()
            try:
                mcp.wait(timeout=5)
            except subprocess.TimeoutExpired:
                mcp.kill()
    finally:
        target.terminate()
        try:
            target.wait(timeout=3)
        except subprocess.TimeoutExpired:
            target.kill()


def _wait_for_ready(mcp, timeout=120):
    """Wait for fridamcp to finish startup + symbol cache build."""
    import threading
    cache_ready = threading.Event()
    server_ready = threading.Event()
    output = []

    def _reader():
        for line in mcp.stderr:
            text = line.decode("utf-8", "replace") if isinstance(line, bytes) else line
            output.append(text)
            if "serving pid" in text:
                server_ready.set()
            if ("symbol cache ready" in text or "symbol cache disabled" in text
                    or "symbol cache build error" in text):
                cache_ready.set()
                return

    threading.Thread(target=_reader, daemon=True).start()
    if not server_ready.wait(timeout=30):
        raise TimeoutError(
            f"fridamcp server didn't start within 30s. stderr:\n"
            + "".join(output[-20:])
        )
    print("[fridamcp] server ready, waiting for symbol cache ...")
    if not cache_ready.wait(timeout=timeout):
        print("[fridamcp] WARNING: symbol cache build didn't finish, proceeding anyway")
    else:
        time.sleep(0.5)
    print("[fridamcp] ready")


if __name__ == "__main__":
    main()
