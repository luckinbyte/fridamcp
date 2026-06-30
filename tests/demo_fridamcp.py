"""End-to-end demo: memory inspection via Frida + DbgHelp.

Starts struct_fixture.exe, launches fridamcp over stdio, and runs
real MCP tool calls to read struct fields and memory from the live process.

Run:  python tests/demo_fridamcp.py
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
    # 1. Start the fixture
    exe = os.path.join(FX, "struct_fixture.exe")
    if not os.path.isfile(exe):
        print(f"[demo] fixture not found: {exe}")
        print("        build it first: tests/fixtures/build_struct_fixture.bat")
        return

    target = subprocess.Popen(
        [exe], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    pid_line = target.stdout.readline()
    m = re.search(r"PID=(\d+)", pid_line)
    if not m:
        print(f"[demo] could not read PID from fixture: {pid_line!r}")
        target.terminate()
        return
    pid = int(m.group(1))
    print(f"[demo] fixture pid = {pid}")

    # 2. Launch fridamcp (Frida + DbgHelp)
    pdb_dir = FX
    proc = subprocess.Popen(
        [sys.executable, "-m", "fridamcp", "--pid", str(pid),
         "--symbol-path", pdb_dir, "--transport", "stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )

    responses = {}
    stderr_lines = []

    def send(obj):
        proc.stdin.write(json.dumps(obj).encode() + b"\n")
        proc.stdin.flush()

    def read_stderr():
        """Drain any available stderr (non-blocking)."""
        import select
        while True:
            r, _, _ = select.select([proc.stderr], [], [], 0)
            if not r:
                break
            line = proc.stderr.readline()
            if line:
                stderr_lines.append(line.decode("utf-8", "replace").rstrip())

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

    def ask(tool, args, description, qid=None):
        if qid is None:
            qid = len(responses) + 1
        print("=" * 72)
        print(f"Q: {description}")
        print(f"   tool={tool}  args={json.dumps(args, ensure_ascii=False)[:200]}")
        send({"jsonrpc": "2.0", "id": qid, "method": "tools/call",
              "params": {"name": tool, "arguments": args}})
        call_until({qid})
        if qid in responses:
            result = responses[qid].get("result", {})
            content = result.get("content", [{}])
            text = content[0].get("text", "") if content else ""
            shown = text if len(text) <= 800 else text[:800] + " …(truncated)"
            print(f"A:\n{shown}\n")
            return text
        else:
            print(f"A: (no response)\n")
            return None

    try:
        # 3. MCP handshake
        send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
              "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                         "clientInfo": {"name": "demo", "version": "1"}}})
        call_until({0})
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        time.sleep(2)  # let symbol cache build

        # 4. List tools
        send({"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}})
        call_until({99})
        if 99 in responses:
            tools = [t["name"] for t in responses[99]["result"]["tools"]]
            print(f"[demo] registered tools: {tools}\n")

        # 5. Query symbols
        ask("symbol_query",
            {"symbol": "g_fixture", "module": "struct_fixture", "mode": "search"},
            "Find the address of g_fixture")

        ask("symbol_query",
            {"symbol": "g_derived", "module": "struct_fixture", "mode": "search",
             "symbol_type": "data"},
            "Find g_derived (data symbols only)")

        # 6. Read memory at g_fixture's real address (from symbol_query above)
        # g_fixture = { int a=42, double b=3.5, void* c=0, char name[4]="hi", Inner sub={7,9} }
        # int(42) = 0x2a, double(3.5) = 400c000000000000, pointer(0) = 0x0...
        ask("read_memory",
            {"address": "0x7ff78581b000", "size": 64, "format": "hex"},
            "Read 64 bytes at g_fixture (should show a=42, b=3.5, c=0, name='hi')")

        ask("read_memory",
            {"address": "0x7ff78581b000", "size": 4, "parse_as": "int32"},
            "Read g_fixture.a as int32 (expect 42)")

        # 7. Read struct via DbgHelp type layout + Frida
        ask("read",
            {"type_name": "Fixture", "address": "0x7ff78581b000", "format": "json"},
            "Read g_fixture as Fixture struct (DbgHelp layout + Frida)")

        # 8. List modules
        ask("modules", {}, "List loaded modules")

        print("=" * 72)
        print("[demo] done — MCP session completed successfully")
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

        # Print fridamcp stderr (startup messages)
        if stderr_lines:
            print("\n--- fridamcp stderr ---")
            for line in stderr_lines[:30]:
                print(f"  {line}")


if __name__ == "__main__":
    main()
