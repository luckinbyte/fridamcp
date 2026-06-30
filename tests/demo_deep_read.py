"""Demo: deep reading of nested containers (std::map, structs with strings).

Uses gateapp_test.exe which has:
  - CGateEntityManager singleton (via instance())
  - std::map<int, PlayerEntity> entityMap_
  - PlayerEntity { name: string, level, playerClass, hp, maxHp }

Workflow:
  1. symbol_query → find instance() function address
  2. resolve_singleton → get the CGateEntityManager pointer
  3. symbol_query → find entityMap_ field offset
  4. read → read CGateEntityManager fields
  5. read_memory → raw bytes from map internal nodes
  6. count → count players (O(1) via MSVC layout read)

Run:  python tests/demo_deep_read.py
"""

import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FX = os.path.join(HERE, "fixtures")


def main():
    exe = os.path.join(FX, "gateapp_test.exe")
    if not os.path.isfile(exe):
        print(f"[demo] not found: {exe}")
        return

    target = subprocess.Popen(
        [exe], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    pid_line = target.stdout.readline()
    m = re.search(r"PID=(\d+)", pid_line)
    if not m:
        print(f"[demo] no PID: {pid_line!r}")
        target.terminate()
        return
    pid = int(m.group(1))
    print(f"[demo] gateapp_test pid = {pid}\n")

    proc = subprocess.Popen(
        [sys.executable, "-m", "fridamcp", "--pid", str(pid),
         "--symbol-path", FX, "--frida-calls", "--transport", "stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )

    responses = {}

    def send(obj):
        proc.stdin.write(json.dumps(obj).encode() + b"\n")
        proc.stdin.flush()

    def call_until(wanted, timeout=60.0):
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
            if msg.get("id") in wanted:
                responses[msg["id"]] = msg
                if all(i in responses for i in wanted):
                    return

    def ask(tool, args, desc, qid=None):
        if qid is None:
            qid = len(responses) + 1
        print("=" * 72)
        print(f"Q: {desc}")
        send({"jsonrpc": "2.0", "id": qid, "method": "tools/call",
              "params": {"name": tool, "arguments": args}})
        call_until({qid})
        if qid in responses:
            result = responses[qid].get("result", {})
            content = result.get("content", [{}])
            text = content[0].get("text", "") if content else ""
            shown = text if len(text) <= 1000 else text[:1000] + " …"
            print(f"A:\n{shown}\n")
            return text
        print("A: (no response)\n")
        return None

    try:
        # MCP handshake
        send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
              "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                         "clientInfo": {"name": "demo", "version": "1"}}})
        call_until({0})
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        time.sleep(3)  # let symbol cache build

        # List tools
        send({"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}})
        call_until({99})
        if 99 in responses:
            tools = [t["name"] for t in responses[99]["result"]["tools"]]
            print(f"[demo] tools: {tools}\n")

        instance_ptr = None
        func_addr = None

        # ---- Step 1: Search all CGateEntityManager symbols ----
        r = ask("symbol_query",
                {"symbol": "*CGateEntityManager*", "module": "gateapp_test"},
                "Find all CGateEntityManager symbols (wildcard)")

        # Parse: look for instance function
        if r:
            try:
                d = json.loads(r)
                matches = d.get("matches", [d])
                for m in matches:
                    name = m.get("name", "")
                    if "instance" in name.lower() and m.get("type") == "func":
                        func_addr = m.get("address")
                        break
                # If no func match, try any
                if not func_addr and matches:
                    func_addr = matches[0].get("address")
            except (json.JSONDecodeError, AttributeError):
                pass

        # ---- Step 2: Resolve the singleton pointer ----
        if func_addr:
            r = ask("resolve_singleton",
                    {"function_address": func_addr},
                    "Resolve CGateEntityManager singleton pointer")
            if r:
                try:
                    d = json.loads(r)
                    instance_ptr = d.get("instance_pointer")
                except (json.JSONDecodeError, AttributeError):
                    pass

        # ---- Step 3: Read the struct ----
        if instance_ptr:
            ask("read",
                {"type_name": "CGateEntityManager", "address": instance_ptr,
                 "format": "json", "depth": 0},
                "Read CGateEntityManager fields (flat)")

            ask("read",
                {"type_name": "CGateEntityManager", "address": instance_ptr,
                 "format": "json", "depth": 1},
                "Read CGateEntityManager depth=1 (expand nested)")

        # ---- Step 4: Search for entityMap_ data ----
        ask("symbol_query",
            {"symbol": "*entityMap*", "module": "gateapp_test",
             "symbol_type": "data"},
            "Find entityMap_ data symbols")

        # ---- Step 5: Search for PlayerEntity ----
        ask("symbol_query",
            {"symbol": "*PlayerEntity*", "module": "gateapp_test"},
            "Find PlayerEntity symbols")

        # ---- Step 6: Read raw memory from the singleton ----
        if instance_ptr:
            ask("read_memory",
                {"address": instance_ptr, "size": 64, "format": "hex"},
                "Read first 64 bytes of CGateEntityManager (raw hex)")

        # ---- Step 7: count ----
        if instance_ptr:
            ask("count",
                {"type_name": "CGateEntityManager", "address": instance_ptr,
                 "path": "entityMap_"},
                "Get entityMap_ size")

        # ---- Step 8: List modules ----
        ask("modules", {}, "List loaded modules")

        print("=" * 72)
        print("[demo] deep-read demo complete")
        print(f"[demo] fixture alive: {target.poll() is None}")

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
        target.terminate()
        try:
            target.wait(timeout=3)
        except subprocess.TimeoutExpired:
            target.kill()


if __name__ == "__main__":
    main()
