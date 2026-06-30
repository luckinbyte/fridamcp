"""FastMCP server registering the Frida+DbgHelp tools.

Tools are registered as closures that capture the singleton ``SessionController``
and ``Config`` created at startup.
"""

from __future__ import annotations

import json

from mcp.server.fastmcp import FastMCP

from . import deep_reader
from . import memory_reader
from . import symbol_search


_SYM_QUERY_DESC = """\
Query symbols in the target process using a symbol-cache-first approach.

When the **symbol cache** is built (startup), lookups are microseconds and a
global search is cheap — module scoping becomes optional.

**search mode** (default):
  - Exact name (no `*`) → O(1) dict probe (µs).
  - Wildcard (`*X*`, `X*`, `*X`) → in-memory substring/glob scan (ms).
  - Returns {"address","size","type","module","name","value"}.
  - Multiple matches → {"count","matches":[...]}.
  - `symbol_type="data"` → only data symbols (globals, static locals — tag 7).
    `symbol_type="function"` → only functions (tag 5). Default: all.

**address mode**: find the nearest symbol to a hex address (bisect).

Examples:
  - symbol_query("CGateEntityManager::instance", module="GateApp")
    → exact, O(1) via cache
  - symbol_query("*instance*", module="GateApp", symbol_type="data")
    → wildcard, data symbols only — finds the backing static variable
  - symbol_query("0x7fff12345678", mode="address")
    → nearest symbol

Args:
  symbol: Symbol name/pattern (search mode) or hex address (address mode).
  module: Module name (optional when cache is built).
  mode: "search" or "address".
  symbol_type: "data", "function", or "" (default, all).
"""

_MOD_DESC = """\
List loaded modules in the target process with their symbol (PDB) load status.

Call this FIRST before using symbol_query — it tells you:
1. Module names to scope symbol_query searches (e.g. `module="GateApp"`)
2. Which modules have PDBs loaded vs missing

Returns a summary: total modules and a per-module list with name and address
range.
"""

_READMEM_DESC = """\
Read raw memory at a given address. Returns hex bytes with optional typed
parsing (int32, pointer, float, etc.). This is the lowest-level memory
inspection tool — use it when you know exactly what offset and type lives at a
memory location.

Reads via Frida (non-interrupting, sub-ms).

Examples:
  - read_memory(address="0x7ff6a3b20048", size=64) → 64 bytes of hex + int32/pointer parsing
  - read_memory(address="0x...", size=4, parse_as="int32") → single int32 value

Args:
  address: Hex address to read from, e.g. "0x7ff6a3b20048"
  size: Number of bytes to read (default 64, max 1024)
  format: Display format: "hex" (byte-level, default), "byte", "word", "dword", "qword"
  parse_as: Optional type hint for typed parsing: "int8/16/32/64", "uint8/16/32/64",
            "float32/64", "pointer"
"""

_RESOLVE_SINGLETON_DESC = """\
Find a singleton instance by disassembling its accessor function and reading the
static local variable — the reliable, read-only alternative to calling the
function.

Three resolution paths, best first:
  1. Frida call (--frida-calls): call the accessor directly via NativeFunction.
  2. Frida read: disassemble to locate the static local, then read with Frida.
  3. Neither available → clear error.

Example — get CGateEntityManager singleton:
  1. symbol_query("CGateEntityManager::instance", symbol_type="function")
     → {"address": "0x2445390"}
  2. resolve_singleton(function_address="0x2445390")
     → {"instance_pointer":"0x1f614a75d30", "method":"frida_call"}
  3. read(type_name="CGateEntityManager", address="0x1f614a75d30")

Args:
  function_address: Hex address of the function (from symbol_query).
"""

_READ_DESC = """\
Read a typed C++ object and drill into nested structs, pointers and STL
containers via a path. This is the primary data-inspection tool — start from a
singleton address (from resolve_singleton) and navigate down to any leaf.

Two input forms (pick one):
  - expr: a whole cast expression, e.g.
      "((GateApp::CGateEntityManager*)0x224f58a0)->_entityMap"
  - type_name + address [+ path]: the decomposed form.

Path grammar (dotted, with optional [key]/[index]):
  - ".field"        → field of the current struct
  - "[k]"           → key lookup on a map/set/unordered container, OR an
                      integer index on a vector / array field
  - "->" equals "."

What it returns depends on the terminal node:
  - struct   → {"type","address","fields":{...}}  (recursive to `depth`)
  - container→ {"kind","type","address","count"}  (O(1) count, NOT a full walk)
  - scalar   → {"value": ...}
  - string   → {"value": "..."}
  - container[key] / array[i] → the element (a struct shows its fields)

Examples:
  - read(type_name="CGateEntityManager", address="0x224f58a0")
    → top-level: every field, containers summarized
  - read(expr="((CGateEntityManager*)0x224f58a0)->_entityMap")
    → the map summary: {kind:"unordered_map", address, count}
  - read(expr="((CGateEntityManager*)0x224f58a0)->_entityMap[1001]")
    → the PlayerEntity value for key 1001 (its fields)
  - read(expr="((CGateEntityManager*)0x224f58a0)->_entityMap[1001].inventory[3].count")
    → a deep scalar (e.g. 5) — map key → struct → array index → field

Args:
  type_name: C++ type of the root object (e.g. "CGateEntityManager").
  address: Hex address of the root object (e.g. "0x224f58a0").
  path: Optional dotted/indexed path to drill into.
  expr: Optional "((Type*)addr)->path" form (overrides type_name/address/path).
  depth: Recursion depth for struct fields (default 1).
  limit: Max array elements / walk bound (default 10).
  format: "json" (default) or "text".
"""

_COUNT_DESC = """\
Return the element count of an STL container in O(1), by reading the MSVC
internal _Mysize / (Mylast-Myfirst) layout. Cheapest way to answer "how many?"
(e.g. online player count = size of the singleton's player map).

Input forms: same `expr` / `type_name+address+path` as `read`; the path must
point at the container itself (no trailing [key]).

Examples:
  - count(expr="((CGateEntityManager*)0x224f58a0)->_entityMap")  → {"count":5}
  - count(type_name="CGateEntityManager", address="0x224f58a0", path="_entityMap")

Args:
  type_name, address, path, expr: see `read`.
"""

_CONTAINS_DESC = """\
Whether a key exists in a map / set / unordered container (read-only walk).

Input forms: same `expr` / `type_name+address+path` as `read`; the path must
point at the container itself. Pass the key to test separately.

Examples:
  - contains(expr="((CGateEntityManager*)0x224f58a0)->_entityMap", key="1001")
    → {"key":"1001","exists":true}
  - contains(type_name="CGateEntityManager", address="0x224f58a0",
             path="_entityMap", key="9999")  → {"exists":false}

Args:
  type_name, address, path, expr: see `read`.
  key: The key to test (numeric keys like "1001" are parsed as int).
"""

_LAYOUT_DESC = """\
Dump a C++ type's field layout (byte offsets / kinds / sizes) straight from the
PDB — the ground truth that stops you guessing offsets. No memory read, no
target interruption. Bare class names auto-resolve like `read` does.

Two modes:
  - type_name only  → list every direct field with its offset/kind/size/type.
  - type_name + path → resolve a dotted member path to its CUMULATIVE byte
                       offset within the type (walking nested inline structs),
                       plus the terminal field's kind/size/type. "->" = ".".

Use this to answer "where is field X?" instead of guessing from MSVC STL
memory (e.g. where an unordered_map's `_Mysize` count lives).

Examples:
  layout(type_name="GateApp::CGateEntityManager")
    → {"type":"...","size":68,"fields":[
         {"name":"_entityMap","offset":0,"kind":"struct","type":"std::unordered_map<...>"},
         {"name":"_gateNotice","offset":40,...}]}
  layout(type_name="std::unordered_map<...>", path="_List._Mypair._Myval2._Mysize")
    → {"type":"...","path":"...","offset":56,"terminal":"_Mysize","kind":"uint","size":8}

Args:
  type_name: C++ type (bare or qualified, e.g. "CGateEntityManager").
  path: optional dotted member path (e.g. "_List._Mypair._Myval2._Mysize").
"""

_SERVER_INSTRUCTIONS = """\
fridamcp — Windows Frida+DbgHelp MCP server for inspecting a running C++ process.

RECOMMENDED WORKFLOW (singleton → deep detail):

1. symbol_query("CGateEntityManager::instance", module="GateApp",
                 symbol_type="function")
   → O(1) lookup via the symbol cache. Use symbol_type="data" for static data.

2. resolve_singleton(function_address="0x...")
   → Get the singleton's instance pointer.

3. read(type_name="CGateEntityManager", address="0x...")
   → Top-level view: every field; STL containers shown as summaries
     {kind, type, address, count}. This tells you the field names to drill.

4. count / contains / read to drill into detail:
   - count(...)       → O(1) element count of a container (e.g. player count).
   - contains(...,key="1001") → does key 1001 exist?
   - read(...,path="_entityMap[1001]")            → the player struct.
   - read(...,path="_entityMap[1001].inventory[3].count") → a deep scalar.
   Any of these accept expr="((Type*)addr)->field[0].x" instead of the
   decomposed type_name/address/path.

OTHER TOOLS:
- read_memory — raw bytes with typed parsing (Frida, non-interrupting)
- modules — list loaded modules + PDB status
"""


def _dump(result: dict, fmt: str) -> str:
    """Serialize a tool result dict. ``text`` is a compact human-readable form."""
    if fmt == "text":
        return _to_text(result)
    return json.dumps(result, ensure_ascii=False, indent=2)


def _to_text(node, prefix: str = "") -> str:
    """Best-effort readable rendering of a read/count/contains result."""
    if not isinstance(node, dict):
        return str(node)
    if "_error" in node:
        return f"error: {node['_error']}"
    if "count" in node and "container" in node:        # count tool
        return f"{node.get('container','?')}  size = {node['count']}"
    if "exists" in node:                               # contains tool
        return f"key {node.get('key')!r}: {'FOUND' if node['exists'] else 'not found'}"
    if "value" in node and "fields" not in node:       # scalar / string leaf
        return f"{node.get('path', prefix)} = {node['value']}"
    if "kind" in node and "_count" not in node and "count" in node:  # container summary
        return (f"{node.get('path', prefix)} : {node['kind']} "
                f"count={node['count']} @ {node.get('address','?')}")
    if "fields" in node:                               # struct
        head = f"{node.get('type','?')} @ {node.get('address','?')}"
        lines = [head]
        for n, v in node["fields"].items():
            cell = _to_text(v).splitlines()[0] if isinstance(v, dict) else v
            lines.append(f"   {n} : {cell}")
        return "\n".join(lines)
    return json.dumps(node, ensure_ascii=False)


def build_server(ctl, cfg) -> FastMCP:
    mcp = FastMCP("fridamcp", instructions=_SERVER_INSTRUCTIONS)

    @mcp.tool(name="symbol_query", description=_SYM_QUERY_DESC)
    def query_symbol_tool(symbol: str, module: str = "", mode: str = "search",
                          symbol_type: str = "") -> str:
        if mode not in ("search", "address"):
            mode = "search"
        return symbol_search.query_symbol(ctl, cfg, symbol, module, mode,
                                          symbol_type=symbol_type)

    @mcp.tool(name="modules", description=_MOD_DESC)
    def list_modules() -> str:
        return symbol_search.list_modules(ctl, cfg)

    @mcp.tool(name="read_memory", description=_READMEM_DESC)
    def read_memory_tool(address: str, size: int = 64, format: str = "hex",
                         parse_as: str | None = None) -> str:
        return memory_reader.read_memory(ctl, cfg, address, size, format, parse_as)

    @mcp.tool(name="resolve_singleton", description=_RESOLVE_SINGLETON_DESC)
    def resolve_singleton_tool(function_address: str) -> str:
        return symbol_search.resolve_singleton(ctl, cfg, function_address)

    @mcp.tool(name="read", description=_READ_DESC)
    def read_tool(type_name: str = "", address: str = "", path: str = "",
                  expr: str = "", depth: int = 1, limit: int = 10,
                  format: str = "json") -> str:
        frida = getattr(ctl, "frida", None)
        cache = getattr(ctl, "symbol_cache", None)
        result = deep_reader.read_entry(frida, cache, type_name, address,
                                        path, expr, depth, limit)
        return _dump(result, format)

    @mcp.tool(name="count", description=_COUNT_DESC)
    def count_tool(type_name: str = "", address: str = "", path: str = "",
                   expr: str = "") -> str:
        frida = getattr(ctl, "frida", None)
        cache = getattr(ctl, "symbol_cache", None)
        result = deep_reader.count_entry(frida, cache, type_name, address,
                                         path, expr)
        return _dump(result, "json")

    @mcp.tool(name="contains", description=_CONTAINS_DESC)
    def contains_tool(type_name: str = "", address: str = "", path: str = "",
                      expr: str = "", key: str = "") -> str:
        frida = getattr(ctl, "frida", None)
        cache = getattr(ctl, "symbol_cache", None)
        result = deep_reader.contains_entry(frida, cache, type_name, address,
                                            path, expr, key)
        return _dump(result, "json")

    @mcp.tool(name="layout", description=_LAYOUT_DESC)
    def layout_tool(type_name: str = "", path: str = "") -> str:
        return symbol_search.describe_type(ctl, cfg, type_name, path)

    return mcp
