"""Quick debug: dump std::map node bytes to find the correct field layout.

Run:  python tests/demo_dump_nodes.py
"""

import json, os, re, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
FX = os.path.join(HERE, "fixtures")


def main():
    exe = os.path.join(FX, "gateapp_test.exe")
    target = subprocess.Popen(
        [exe], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    pid = int(re.search(r"PID=(\d+)", target.stdout.readline()).group(1))
    print(f"pid = {pid}")

    proc = subprocess.Popen(
        [sys.executable, "-m", "fridamcp", "--pid", str(pid),
         "--symbol-path", FX, "--frida-calls", "--transport", "stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    responses = {}

    def send(obj):
        proc.stdin.write(json.dumps(obj).encode() + b"\n")
        proc.stdin.flush()

    def wait(qid, timeout=30):
        deadline = time.time() + timeout
        while time.time() < deadline:
            raw = proc.stdout.readline()
            if not raw: break
            try:
                msg = json.loads(raw.decode())
            except: continue
            if msg.get("id") == qid:
                responses[qid] = msg
                return msg

    def call(tool, args, qid):
        send({"jsonrpc": "2.0", "id": qid, "method": "tools/call",
              "params": {"name": tool, "arguments": args}})
        return wait(qid)

    def text(result):
        c = result.get("result", {}).get("content", [{}])
        return c[0].get("text", "") if c else ""

    def hexdump(addr, size, qid):
        r = call("read_memory", {"address": hex(addr), "size": size, "format": "hex"}, qid)
        if not r: return None
        d = json.loads(text(r))
        return d.get("data", "").split()

    # Handshake
    send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
          "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                     "clientInfo": {"name": "d", "version": "1"}}})
    wait(0)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    time.sleep(3)

    # Find instance
    r = call("symbol_query",
             {"symbol": "*CGateEntityManager*instance*", "module": "gateapp_test",
              "symbol_type": "function"}, 1)
    d = json.loads(text(r))
    func_addr = d["matches"][0]["address"]
    print(f"instance() @ {func_addr}")

    # Resolve singleton
    r = call("resolve_singleton", {"function_address": func_addr}, 2)
    d = json.loads(text(r))
    inst = int(d["instance_pointer"], 16)
    print(f"instance   @ 0x{inst:x}")

    # Read struct to get _Myhead and _Mysize
    r = call("read", {"type_name": "CGateEntityManager",
             "address": hex(inst), "format": "json", "depth": 1}, 3)
    d = json.loads(text(r))
    tree_val = d["fields"]["entityMap_"]["_Mypair"]["_Myval2"]["_Myval2"]
    myhead = int(tree_val["_Myhead"], 16)
    mysz = tree_val["_Mysize"]
    print(f"_Myhead    = 0x{myhead:x}")
    print(f"_Mysize    = {mysz}")

    # Read _Myhead node (sentinel) - 96 bytes
    hx = hexdump(myhead, 96, 4)
    if hx:
        print(f"\n--- _Myhead (sentinel) @ 0x{myhead:x} ---")
        for off in range(0, 96, 16):
            chunk = " ".join(hx[off:off+16])
            print(f"  +0x{off:02x}: {chunk}")

    # Read _Myhead->_Left (leftmost)
    leftmost_data = hexdump(myhead, 8, 5)
    leftmost = int.from_bytes(bytes.fromhex("".join(leftmost_data[:8])), "little")
    print(f"\n_Myhead->_Left = 0x{leftmost:x}")

    # Read leftmost node - 160 bytes (enough for the value)
    hx = hexdump(leftmost, 160, 6)
    if hx:
        print(f"\n--- leftmost node @ 0x{leftmost:x} ---")
        for off in range(0, min(len(hx), 160), 16):
            chunk = " ".join(hx[off:off+16])
            print(f"  +0x{off:02x}: {chunk}")

    # Scan for int value 1001 (0xE9 0x03 0x00 0x00 in little-endian)
    if hx:
        full = "".join(hx)
        raw = bytes.fromhex(full)
        target_bytes = (1001).to_bytes(4, "little")
        pos = raw.find(target_bytes)
        if pos >= 0:
            print(f"\n  >>> Found key=1001 at byte offset 0x{pos:02x}")
        else:
            print(f"\n  >>> Key 1001 not found in first 160 bytes")
            # Try 1002 and 1003
            for k in (1002, 1003, 1004, 1005):
                tb = k.to_bytes(4, "little")
                p = raw.find(tb)
                if p >= 0:
                    print(f"  >>> Found key={k} at byte offset 0x{p:02x}")

    # Read root node too
    root_data = hexdump(myhead + 8, 8, 7)  # _Myhead->_Parent
    root = int.from_bytes(bytes.fromhex("".join(root_data[:8])), "little")
    print(f"\n_Myhead->_Parent (root) = 0x{root:x}")

    hx = hexdump(root, 160, 8)
    if hx:
        print(f"\n--- root node @ 0x{root:x} ---")
        for off in range(0, min(len(hx), 160), 16):
            chunk = " ".join(hx[off:off+16])
            print(f"  +0x{off:02x}: {chunk}")

        full = "".join(hx)
        raw = bytes.fromhex(full)
        for k in (1001, 1002, 1003, 1004, 1005):
            tb = k.to_bytes(4, "little")
            p = raw.find(tb)
            if p >= 0:
                print(f"  >>> Found key={k} at byte offset 0x{p:02x}")

    proc.terminate()
    target.terminate()
    print("\ndone")


if __name__ == "__main__":
    main()
