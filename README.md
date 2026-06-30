# fridamcp

A standalone **MCP (Model Context Protocol) server for Windows** that inspects a
running C++ process's live memory using **Frida** (injected agent) and
**DbgHelp** (PDB symbols) — **no debugger attached**.

Zero source-level intrusion (no target code or build is modified). The AI reads
the source to learn the data structures, then uses fridamcp's tools to read live
state at runtime.

```
MCP client ──stdio or HTTP──▶ fridamcp (Python) ──Frida──▶ target C++ process (+PDB)
                                   │
                                   └── symbol cache (DbgHelp): name→address in µs
```

## Architecture

fridamcp uses a **two-layer** approach — no resident debugger:

| Layer | Role |
| --- | --- |
| **Frida** | Injects a lightweight agent into the target for memory reads (`Memory.read*`) and optional function calls (`NativeFunction`). Sub-ms, non-interrupting. |
| **DbgHelp** | Loads PDBs at startup (`SymEnumSymbols`) to build a name→address index and typed layout cache. |

The target process runs uninterrupted — no debug attach, no breakpoints, no
Ctrl-Break. On fridamcp exit, the Frida agent is detached and the target keeps
running.

## The symbol cache

DbgHelp's symbol engine has **no name→address index** — a raw `SymFromName` is a
scan. fridamcp solves this with a one-time **symbol cache**
(`fridamcp/symbol_cache.py`): at startup it loads every module's PDB with
`SymLoadModuleEx`, enumerates all symbols with `SymEnumSymbols`, and pours them
into Python dicts. After that:

| Operation | Without cache | With cache |
| --- | --- | --- |
| Exact name → address | ~15–20s | **O(1) dict probe, µs** |
| Wildcard / substring search | ~40s | **in-memory scan, ms** |
| Address → nearest symbol | slow | **sorted-array bisect, µs** |

Cache controls:

| Flag / config key | Default | Effect |
| --- | --- | --- |
| `--no-symbol-cache` / `symbol_cache_enabled` | enabled | disable the cache |
| `--cache-build-timeout` / `cache_build_timeout` | `300` | wall-clock cap (s) on the one-time build |
| `--cache-modules` / `cache_modules` | all modules | load only these module names (faster build), e.g. `GateApp,engine` |

## Tools

All tools are called via `tools/call` JSON-RPC over stdio or HTTP.

| Tool | Purpose |
| --- | --- |
| `symbol_query` | Symbol search / address→symbol — cache-first (µs) |
| `modules` | List loaded modules + PDB status |
| `resolve_singleton` | Find a singleton instance by disassembling its accessor function |
| `read_memory` | Read raw bytes at an address, with typed parsing (Frida) |
| `read` | Read a typed object or drill into nested fields/containers via a path |
| `count` | O(1) element count of an STL container |
| `contains` | Whether a key exists in a map / set / unordered container |

### Typical workflow: singleton → deep data

1. Find the singleton accessor:

```json
symbol_query({
  "symbol": "CGateEntityManager::instance",
  "module": "GateApp",
  "symbol_type": "function"
})
```

2. Resolve the singleton pointer:

```json
resolve_singleton({"function_address": "0x2445390"})
```

3. Read the top-level object to discover fields and container summaries:

```json
read({"type_name": "GateApp::CGateEntityManager", "address": "0x224f58a0"})
```

4. Drill into detail:

```json
count({
  "type_name": "GateApp::CGateEntityManager",
  "address": "0x224f58a0",
  "path": "_entityMap"
})

contains({
  "type_name": "GateApp::CGateEntityManager",
  "address": "0x224f58a0",
  "path": "_entityMap",
  "key": "1001"
})

read({
  "type_name": "GateApp::CGateEntityManager",
  "address": "0x224f58a0",
  "path": "_entityMap[1001].inventory[3].count"
})
```

### Expression form

`read`, `count`, and `contains` also accept a single C++-style cast expression.
This is parsed by fridamcp (not evaluated by a debugger):

```json
read({"expr": "((GateApp::CGateEntityManager*)0x224f58a0)->_entityMap[1001].level"})
count({"expr": "((GateApp::CGateEntityManager*)0x224f58a0)->_entityMap"})
contains({"expr": "((GateApp::CGateEntityManager*)0x224f58a0)->_entityMap", "key": "1001"})
```

Path grammar:

```
path    = segment ('.' segment)*
segment = field_name ('[' key_or_index ']')?
```

- `field` walks a struct field from DbgHelp type layout.
- `[key]` looks up a map/set/unordered key.
- `[i]` indexes a vector or array.
- `->` is normalized to `.` in expression form.

### `read(type_name="", address="", path="", expr="", depth=1, limit=10, format="json")`

Primary typed navigation tool. Terminal behavior:

- struct → fields recursively read up to `depth`
- container → `{kind,type,address,count}` summary; count is O(1)
- scalar/string → `{value}`
- container key / vector index / array index → selected element

### `count(type_name="", address="", path="", expr="")`

Returns the element count of the target container by reading MSVC layout fields
(`_Mysize` or vector `_Mylast - _Myfirst`). Does not enumerate elements.

### `contains(type_name="", address="", path="", expr="", key="")`

Returns whether `key` exists in a map / set / unordered container. This walks the
container read-only via Frida.

### `read_memory(address, size=64, format="hex", parse_as=None)`

Raw bytes escape hatch with optional typed parsing (`int32`, `pointer`,
`float32`, …). Use when you know exactly what address/offset to inspect.

## Requirements

- **Windows x64** (Frida + DbgHelp).
- A **target** built with debug info (a matching PDB) for symbol/type resolution.
- **Privilege** to inject into the target (same user / same integrity).
- **Frida** (`pip install frida-tools`). Add the Frida agent directory to
  Defender exclusions if needed.

## Install

```bat
pip install -e .
```

## Run

```bat
python -m fridamcp --pid <PID> --symbol-path "P:\path\to\pdb"
```

Common flags: `--pid <PID>` (required), `--symbol-path`, `--frida-calls` (allow
Frida to call functions in the target), `--no-frida`, `--no-symbol-cache`,
`--transport http --host localhost --port 8765`, `--auth-token SECRET`,
`--config config.json`. Run `python -m fridamcp --help` for the full list.

Client config (Claude Code / Cursor):

```json
{
  "mcpServers": {
    "fridamcp": {
      "command": "python",
      "args": ["-m", "fridamcp", "--pid", "12345", "--symbol-path", "P:\\path\\to\\pdb"]
    }
  }
}
```

### HTTP transport

```bat
python -m fridamcp --transport http --host 0.0.0.0 --port 8765 ^
    --pid <PID> --symbol-path "P:\path\to\pdb" ^
    --auth-token SECRET
```

Endpoint: `POST http://<host>:8765/mcp` (MCP streamable-http).

## Frida function calls (`--frida-calls`)

With `--frida-calls`, fridamcp can call functions in the target via Frida
`NativeFunction`. This runs target code (not read-only), but enables the most
reliable singleton resolution (`resolve_singleton` calls `instance()` directly).

Recommended companion: **rebuild the target with `/Ob0`** (disable inlining) if
you need to call real out-of-line target methods during experiments.

## Architecture / code map

| File | Role |
| --- | --- |
| `fridamcp/__main__.py` | CLI entry: parse args, attach Frida, build symbol cache, serve |
| `fridamcp/config.py` | Config load (JSON + CLI); Frida + cache controls |
| `fridamcp/session.py` | Lightweight resource container (Frida backend + symbol cache) |
| `fridamcp/symbol_cache.py` | DbgHelp name→address index; lookup/search/nearest; type-layout cache |
| `fridamcp/symbol_search.py` | `symbol_query` + `modules` + `resolve_singleton` |
| `fridamcp/deep_reader.py` | `read`/`count`/`contains`: typed path navigation + STL container access |
| `fridamcp/memory_reader.py` | `read_memory` (Frida `Memory.read*`) + typed parsing |
| `fridamcp/memory_native.py` | `FridaBackend`: attach + `read_*` + `call_function` |
| `fridamcp/type_layout.py` | `TypeLayout`/`FieldInfo` + `interpret`/`render_struct`/`resolve_field_offset` |
| `fridamcp/auth.py` | Bearer auth + ASGI middleware (HTTP transport) |
| `fridamcp/http_transport.py` | Streamable-HTTP transport (uvicorn) with bearer auth |
| `fridamcp/lifecycle.py` | atexit + console-control handlers → clean Frida detach |
| `fridamcp/mcp_server.py` | FastMCP server registering all tools |

## Differences from gdbmcp

- **Engine**: GDB/MI → **Frida + DbgHelp** (no debugger attached).
- **STL layout**: libstdc++/libc++ → **MSVC STL**. Type layouts extracted from
  PDB via DbgHelp; fields read via Frida.
- **Symbols**: DWARF → **PDB** + `_NT_SYMBOL_PATH` / `--symbol-path`, plus the
  **DbgHelp symbol cache** for O(1) lookups.
- **No interrupt**: the target runs uninterrupted. Reads are cross-process via
  Frida; no debug attach, no breakpoints.
- **Transports**: stdio (default) and HTTP (streamable-http) with bearer auth.
