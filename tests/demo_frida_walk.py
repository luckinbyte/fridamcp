"""Walk MSVC std::map via Frida NativeFunction — one-shot, no MCP overhead.

Uses frida-tools directly to inject a JS script that reads the red-black tree
nodes in-process.  Much faster than per-node MCP read_memory calls.

Verified node layout (x64 MSVC 14.x):
  +0x00  _Left   (ptr)
  +0x08  _Parent (ptr)
  +0x10  _Right  (ptr)
  +0x18  _Multi  (byte)
  +0x19  _Isnil  (byte, 1=sentinel/nil)
  +0x20  key     (int, 4 bytes)
  +0x28  PlayerEntity (inline struct)
           +0x00  std::string name (32 bytes SSO)
           +0x20  int level
           +0x24  int playerClass
           +0x28  int hp
           +0x2C  int maxHp

Run:  python tests/demo_frida_walk.py
"""

import json
import os
import re
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures")


def main():
    exe = os.path.join(FX, "gateapp_test.exe")
    if not os.path.isfile(exe):
        print(f"not found: {exe}")
        return

    # Start fixture
    target = subprocess.Popen(
        [exe], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    pid = int(re.search(r"PID=(\d+)", target.stdout.readline()).group(1))
    print(f"pid = {pid}")

    # Start fridamcp (for symbol_query + resolve_singleton)
    proc = subprocess.Popen(
        [sys.executable, "-m", "fridamcp", "--pid", str(pid),
         "--symbol-path", FX, "--frida-calls", "--transport", "stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    responses = {}
    _qid = 0

    def send(obj):
        proc.stdin.write(json.dumps(obj).encode() + b"\n")
        proc.stdin.flush()

    def wait(qid, t=30):
        dl = time.time() + t
        while time.time() < dl:
            raw = proc.stdout.readline()
            if not raw:
                break
            try:
                msg = json.loads(raw.decode())
            except Exception:
                continue
            if msg.get("id") == qid:
                responses[qid] = msg
                return msg
        return None

    def call(tool, args):
        nonlocal _qid
        _qid += 1
        send({"jsonrpc": "2.0", "id": _qid, "method": "tools/call",
              "params": {"name": tool, "arguments": args}})
        return wait(_qid)

    def txt(r):
        c = r.get("result", {}).get("content", [{}])
        return c[0].get("text", "") if c else ""

    # Handshake
    send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
          "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                     "clientInfo": {"name": "d", "version": "1"}}})
    wait(0)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    time.sleep(3)

    # Find instance() via symbol_query
    r = call("symbol_query",
             {"symbol": "*CGateEntityManager*instance*", "module": "gateapp_test",
              "symbol_type": "function"})
    d = json.loads(txt(r))
    func_addr = d["matches"][0]["address"]
    print(f"instance() @ {func_addr}")

    # Resolve singleton
    r = call("resolve_singleton", {"function_address": func_addr})
    d = json.loads(txt(r))
    inst = int(d["instance_pointer"], 16)
    print(f"instance   @ 0x{inst:x}")

    # Get map metadata via read
    r = call("read",
             {"type_name": "CGateEntityManager", "address": hex(inst),
              "format": "json", "depth": 1})
    d = json.loads(txt(r))
    tv = d["fields"]["entityMap_"]["_Mypair"]["_Myval2"]["_Myval2"]
    myhead = int(tv["_Myhead"], 16)
    mysz = tv["_Mysize"]
    print(f"_Myhead    = 0x{myhead:x}")
    print(f"_Mysize    = {mysz}")

    # Now use Frida directly for the tree walk
    # Import frida (already installed as fridamcp dependency)
    try:
        import frida
    except ImportError:
        print("frida not installed — skipping tree walk")
        proc.terminate()
        target.terminate()
        return

    session = frida.attach(pid)

    print(f"\n{'Key':>6}  {'Name':<14} {'Lv':>4} {'Class':>8} {'HP':>6} {'MaxHP':>6}")
    print("-" * 60)

    # Frida JS script: walk the tree in-process, send results back
    js_walk = f"""
    'use strict';
    const myhead = ptr('0x{myhead:x}');

    function readMsvcString(addr) {{
        const sz = addr.add(16).readU64().toNumber();
        if (sz === 0) return '';
        if (sz <= 16) return addr.readUtf8String(sz);
        return addr.readPointer().readUtf8String(sz);
    }}

    const results = [];
    const root = myhead.add(8).readPointer();
    const stack = [];
    let node = root;

    for (let i = 0; i < 100; i++) {{
        if (!node.isNull() && !node.equals(myhead) && node.add(0x19).readU8() === 0) {{
            stack.push(node);
            node = node.readPointer();  // _Left
            continue;
        }}
        if (stack.length === 0) break;
        node = stack.pop();

        const key = node.add(0x20).readS32();
        const pe = node.add(0x28);
        const name = readMsvcString(pe);
        const level = pe.add(0x20).readS32();
        const pclass = pe.add(0x24).readS32();
        const hp = pe.add(0x28).readS32();
        const maxhp = pe.add(0x2C).readS32();

        results.push(key + '|' + name + '|' + level + '|' + pclass + '|' + hp + '|' + maxhp);

        node = node.add(0x10).readPointer();  // _Right
    }}

    send(results);
    """

    collected = []

    def on_message(msg, data):
        if msg.get("type") == "send":
            collected.append(msg.get("payload"))

    script2 = session.create_script(js_walk)
    script2.on("message", on_message)
    script2.load()
    time.sleep(1)
    script2.unload()

    if collected:
        for entry in collected[0] if isinstance(collected[0], list) else [collected[0]]:
            parts = entry.split("|")
            if len(parts) == 6:
                key, name, level, pclass, hp, maxhp = parts
                cls = {"1": "Warrior", "2": "Mage", "3": "Archer"}.get(pclass, pclass)
                print(f"{int(key):>6}  {name:<14} {int(level):>4} {cls:>8} {int(hp):>6} {int(maxhp):>6}")
        print(f"\nwalked {len(collected[0])} / {mysz} entries")
    else:
        print("no results from Frida script")

    session.detach()
    proc.terminate()
    target.terminate()
    print(f"fixture alive: {target.poll() is None}")


if __name__ == "__main__":
    main()
