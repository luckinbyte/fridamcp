"""Walk MSVC std::map<int, PlayerEntity> red-black tree via Frida.

Verified node layout (x64 MSVC 14.x):
  +0x00  _Left   (ptr)
  +0x08  _Parent (ptr)
  +0x10  _Right  (ptr)
  +0x18  _Multi  (byte, always 1)
  +0x19  _Isnil  (byte, 1=sentinel/nil, 0=real node)
  +0x20  key     (int, 4 bytes)
  +0x28  PlayerEntity (inline struct)
           +0x00  std::string name (32 bytes SSO)
           +0x20  int level
           +0x24  int playerClass
           +0x28  int hp
           +0x2C  int maxHp

Run:  python tests/demo_tree_walk.py
"""

import json, os, re, struct, subprocess, sys, time

HERE = os.path.dirname(os.path.abspath(__file__))
FX = os.path.join(HERE, "fixtures")

# MCP helper — silent reads
_proc = None
_responses = {}
_qid = 20000


def _send(obj):
    _proc.stdin.write(json.dumps(obj).encode() + b"\n")
    _proc.stdin.flush()


def _wait(qid, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        raw = _proc.stdout.readline()
        if not raw:
            break
        try:
            msg = json.loads(raw.decode())
        except Exception:
            continue
        if msg.get("id") == qid:
            _responses[qid] = msg
            return msg
    return None


def _call(tool, args, qid):
    _send({"jsonrpc": "2.0", "id": qid, "method": "tools/call",
           "params": {"name": tool, "arguments": args}})
    return _wait(qid)


def _text(result):
    c = result.get("result", {}).get("content", [{}])
    return c[0].get("text", "") if c else ""


def _read_hex(addr, size):
    global _qid
    _qid += 1
    r = _call("read_memory", {"address": hex(addr), "size": size, "format": "hex"}, _qid)
    if not r:
        return b""
    d = json.loads(_text(r))
    hx = d.get("data", "").split()
    return bytes.fromhex("".join(hx))


def rd_ptr(addr):
    data = _read_hex(addr, 8)
    return struct.unpack("<Q", data)[0] if len(data) >= 8 else 0


def rd_i32(addr):
    data = _read_hex(addr, 4)
    return struct.unpack("<i", data)[0] if len(data) >= 4 else 0


def rd_byte(addr):
    data = _read_hex(addr, 1)
    return data[0] if data else 0


def rd_str(addr):
    """Read MSVC std::string (SSO: _Bx[16] + _Mysize[8] + _Myres[8])."""
    raw = _read_hex(addr, 32)
    if len(raw) < 32:
        return "<err>"
    mysz = struct.unpack_from("<Q", raw, 16)[0]
    if mysz == 0:
        return ""
    if mysz <= 16:
        return raw[:mysz].decode("utf-8", errors="replace")
    ptr = struct.unpack_from("<Q", raw, 0)[0]
    if ptr == 0:
        return "<null>"
    raw2 = _read_hex(ptr, min(mysz, 256))
    return raw2[:mysz].decode("utf-8", errors="replace") if raw2 else "<err>"


def walk_inorder(myhead, mysz):
    """In-order walk of MSVC std::map red-black tree.

    _Isnil is at +0x19 (byte): 1=sentinel/nil, 0=real node.
    _Myhead->_Parent is the root.  Nil children point back to _Myhead.
    """
    def is_nil(node):
        if not node or node == myhead:
            return True
        return rd_byte(node + 0x19) != 0

    def visit(node):
        key = rd_i32(node + 0x20)
        pe = node + 0x28
        name = rd_str(pe)
        level = rd_i32(pe + 0x20)
        pclass = rd_i32(pe + 0x24)
        hp = rd_i32(pe + 0x28)
        maxhp = rd_i32(pe + 0x2C)
        return (key, name, level, pclass, hp, maxhp)

    root = rd_ptr(myhead + 0x08)
    results = []
    stack = []
    node = root
    safety = mysz * 8 + 30

    while safety > 0:
        safety -= 1
        # Go left as far as possible
        if not is_nil(node):
            stack.append(node)
            node = rd_ptr(node + 0x00)  # _Left
            continue
        # Can't go left — pop and visit
        if not stack:
            break
        node = stack.pop()
        results.append(visit(node))
        # Go right
        node = rd_ptr(node + 0x10)  # _Right

    return results


def main():
    global _proc

    exe = os.path.join(FX, "gateapp_test.exe")
    if not os.path.isfile(exe):
        print(f"not found: {exe}")
        return

    target = subprocess.Popen(
        [exe], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    pid = int(re.search(r"PID=(\d+)", target.stdout.readline()).group(1))
    print(f"pid = {pid}")

    _proc = subprocess.Popen(
        [sys.executable, "-m", "fridamcp", "--pid", str(pid),
         "--symbol-path", FX, "--frida-calls", "--transport", "stdio"],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

    # Handshake
    _send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
           "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                      "clientInfo": {"name": "d", "version": "1"}}})
    _wait(0)
    _send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    time.sleep(3)

    # Find instance()
    global _qid
    _qid += 1
    r = _call("symbol_query",
              {"symbol": "*CGateEntityManager*instance*", "module": "gateapp_test",
               "symbol_type": "function"}, _qid)
    d = json.loads(_text(r))
    func_addr = d["matches"][0]["address"]

    # Resolve singleton
    _qid += 1
    r = _call("resolve_singleton", {"function_address": func_addr}, _qid)
    d = json.loads(_text(r))
    inst = int(d["instance_pointer"], 16)
    print(f"instance = 0x{inst:x}")

    # Read struct for _Myhead + _Mysize
    _qid += 1
    r = _call("read", {"type_name": "CGateEntityManager",
              "address": hex(inst), "format": "json", "depth": 1}, _qid)
    d = json.loads(_text(r))
    tv = d["fields"]["entityMap_"]["_Mypair"]["_Myval2"]["_Myval2"]
    myhead = int(tv["_Myhead"], 16)
    mysz = tv["_Mysize"]
    print(f"_Myhead  = 0x{myhead:x}")
    print(f"_Mysize  = {mysz}\n")

    # Walk the tree
    print(f"{'Key':>6}  {'Name':<14} {'Lv':>4} {'Class':>8} {'HP':>6} {'MaxHP':>6}")
    print("-" * 60)

    entries = walk_inorder(myhead, mysz)
    for key, name, level, pclass, hp, maxhp in entries:
        cls = {1: "Warrior", 2: "Mage", 3: "Archer"}.get(pclass, str(pclass))
        print(f"{key:>6}  {name:<14} {level:>4} {cls:>8} {hp:>6} {maxhp:>6}")

    print(f"\nwalked {len(entries)} / {mysz} entries")
    print(f"fixture alive: {target.poll() is None}")

    _proc.terminate()
    target.terminate()


if __name__ == "__main__":
    main()
