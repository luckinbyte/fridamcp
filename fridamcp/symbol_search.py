"""Symbol query and module listing tools for fridamcp.

This module provides two MCP tools:

1. ``query_symbol`` — unified symbol search/resolution.
   - ``mode="search"`` (default): resolve a symbol by name or pattern via the
     in-memory symbol cache (microseconds). An exact name is an O(1) dict
     probe; a wildcard pattern is an in-memory scan. Without the cache,
     returns a suggestion to build it first.
   - ``mode="address"``: find the nearest symbol to an address (bisect on
     the cache's sorted address array).

2. ``list_modules`` — list all loaded modules with PDB status. The parsed
   result is memoized on the controller so repeat calls don't re-scan.
"""

from __future__ import annotations

import json

from .type_layout import K_STRUCT


# ---------------------------------------------------------------------------
# Suggestion returned when no cache is built
# ---------------------------------------------------------------------------
_NO_CACHE_SUGGESTION = (
    "The symbol cache is not built yet. Wait for the startup build to finish, "
    "or pass --symbol-path / --cache-build-timeout to configure it. "
    "Without the cache, symbol search is not available."
)


# ---------------------------------------------------------------------------
# query_symbol — the unified symbol query tool
# ---------------------------------------------------------------------------

def _get_cache(ctl):
    """Return the resident SymbolCache attached to the controller, or None."""
    cache = getattr(ctl, "symbol_cache", None) if ctl is not None else None
    if cache is not None and getattr(cache, "built", False):
        return cache
    return None


def query_symbol(ctl, cfg, symbol: str, module: str = "",
                 mode: str = "search", timeout: float | None = None,
                 symbol_type: str = "") -> str:
    """Query symbols in the target process using the symbol cache.

    Args:
        symbol: Symbol name/pattern (search mode) or hex address (address mode).
        module: Module name to scope the search (optional when cache is built).
        mode:   "search" (default) — search by name;
                "address" — find nearest symbol to an address.
        symbol_type: "data" → only data symbols, "function" → only functions,
                     "" (default) → all.
    """
    if not symbol.strip():
        return json.dumps({"error": "empty symbol name"}, ensure_ascii=False)

    mode = mode if mode in ("search", "address") else "search"
    cache = _get_cache(ctl)

    if cache is None:
        return json.dumps({
            "error": "symbol cache not available",
            "suggestion": _NO_CACHE_SUGGESTION,
            "symbol": symbol,
        }, ensure_ascii=False, indent=2)

    if mode == "search":
        return _search_via_cache(cache, symbol, module, symbol_type)
    return _lookup_address_via_cache(cache, symbol)


def _search_via_cache(cache, symbol: str, module: str,
                      symbol_type: str = "") -> str:
    """In-memory symbol resolution (microseconds).

    A pattern WITHOUT wildcards is an EXACT name (O(1) dict probe);
    a pattern WITH wildcards is a substring/glob scan over the whole index."""
    mod = module.strip()
    has_wild = any(ch in symbol for ch in "*?")

    if not has_wild:
        entry = cache.lookup(symbol)
        if entry is not None and (not mod or entry["module"].lower() == mod.lower()):
            entry = dict(entry)
            entry.setdefault("value", None)
            entry["source"] = "symbol_cache"
            return json.dumps(entry, ensure_ascii=False, indent=2)

    results = cache.search(symbol, module=mod, limit=200,
                           symbol_type=symbol_type)
    if not results:
        return json.dumps(
            {"error": "no symbols found matching the pattern",
             "symbol": symbol, "module": mod or "(all)",
             "source": "symbol_cache"},
            ensure_ascii=False, indent=2)
    for r in results:
        r.setdefault("value", None)
        r["source"] = "symbol_cache"
    if len(results) == 1:
        return json.dumps(results[0], ensure_ascii=False, indent=2)
    return json.dumps(
        {"symbol": symbol, "module": mod or "(all)",
         "count": len(results), "matches": results,
         "source": "symbol_cache"},
        ensure_ascii=False, indent=2)


def _lookup_address_via_cache(cache, address: str) -> str:
    """Nearest-symbol lookup via the cache's sorted address array."""
    result = cache.nearest(address.strip())
    if result is None:
        return json.dumps(
            {"error": "no symbol found near the given address",
             "address": address, "source": "symbol_cache"},
            ensure_ascii=False, indent=2)
    offset = result.get("offset", 0) or 0
    result["match_type"] = "exact" if offset == 0 else "near"
    result["source"] = "symbol_cache"
    return json.dumps(result, ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# list_modules — first step in the progressive workflow
# ---------------------------------------------------------------------------

def list_modules(ctl, cfg) -> str:
    """Return structured module/symbol info from the symbol cache.

    This is the first thing an AI client should call to discover module names
    (needed to scope symbol_query searches).
    """
    memo = getattr(ctl, "_modules_text", None)
    if memo is not None:
        return memo

    cache = getattr(ctl, "symbol_cache", None)
    if cache is not None and getattr(cache, "built", False):
        mods = cache.modules()
        if mods:
            lines = [f"Total modules: {len(mods)} (via symbol cache)"]
            for m in mods:
                lines.append(f"  {m['name']}  [0x{m['base']:x}+0x{m['size']:x}]")
            text = "\n".join(lines)
            try:
                setattr(ctl, "_modules_text", text)
            except Exception:
                pass
            return text
    return ("symbol cache not built; module list unavailable. "
            "Wait for the startup build to finish.")


# ---------------------------------------------------------------------------
# describe_type — the `layout` tool: ground-truth field offsets from the PDB
# ---------------------------------------------------------------------------

def describe_type(ctl, cfg, type_name: str = "", path: str = "") -> str:
    """Dump a type's field layout (byte offsets / kinds / sizes) straight from
    the PDB, or resolve a dotted member path to its cumulative byte offset.

    No memory read, no target interruption — pure type-info. Bare class names
    auto-resolve the same way ``read`` does. Use this instead of guessing
    offsets (e.g. where an STL container's ``_Mysize`` lives).

    Args:
        type_name: C++ type (bare or qualified, e.g. "CGateEntityManager").
        path: optional dotted member path (e.g.
            "_List._Mypair._Myval2._Mysize"). "->" is accepted as ".".
    """
    cache = _get_cache(ctl)
    if cache is None:
        return json.dumps({"error": "symbol cache not available",
                           "suggestion": _NO_CACHE_SUGGESTION},
                          ensure_ascii=False, indent=2)
    tname = (type_name or "").strip()
    if not tname:
        return json.dumps({"error": "type_name is required"},
                          ensure_ascii=False)

    layout = cache.load_type_layout(tname)
    if layout is None:
        return json.dumps(
            {"error": f"no layout for {tname}",
             "hint": "try a qualified name, or symbol_query '*TypeName*' to "
                     "discover the class and its namespace"},
            ensure_ascii=False, indent=2)

    provider = cache.load_type_layout
    p = (path or "").strip().replace("->", ".")

    if p:
        parts = [seg for seg in p.split(".") if seg]
        cur = layout
        offset = 0
        terminal = None
        for i, part in enumerate(parts):
            fi = cur.fields.get(part)
            if fi is None:
                return json.dumps(
                    {"type": tname, "path": path,
                     "error": f"field '{part}' not found at hop {i + 1}",
                     "available_fields": list(cur.fields.keys())[:40],
                     "partial_offset": offset},
                    ensure_ascii=False, indent=2)
            offset += fi.offset
            terminal = fi
            if i == len(parts) - 1:
                break
            if fi.kind != K_STRUCT or not fi.type_name:
                return json.dumps(
                    {"type": tname, "path": path,
                     "error": f"'{part}' (kind={fi.kind}) is not an inline "
                              f"struct — cannot descend into it",
                     "partial_offset": offset},
                    ensure_ascii=False, indent=2)
            sub = provider(fi.type_name)
            if sub is None:
                return json.dumps(
                    {"type": tname, "path": path,
                     "error": f"no layout for nested type '{fi.type_name}'",
                     "partial_offset": offset},
                    ensure_ascii=False, indent=2)
            cur = sub
        result = {"type": tname, "path": path, "offset": offset,
                  "terminal": terminal.name, "kind": terminal.kind,
                  "size": terminal.size}
        if terminal.type_name:
            result["field_type"] = terminal.type_name
        if terminal.bit_length:
            result["bit_position"] = terminal.bit_position
            result["bit_length"] = terminal.bit_length
        return json.dumps(result, ensure_ascii=False, indent=2)

    # No path: list the direct fields with their offsets/kinds/sizes/types.
    fields = []
    for name, fi in layout.fields.items():
        d = {"name": name, "offset": fi.offset, "size": fi.size,
             "kind": fi.kind}
        if fi.type_name:
            d["type"] = fi.type_name
        if fi.bit_length:
            d["bit_position"] = fi.bit_position
            d["bit_length"] = fi.bit_length
        fields.append(d)
    return json.dumps({"type": tname, "size": layout.size, "fields": fields},
                      ensure_ascii=False, indent=2)


# ---------------------------------------------------------------------------
# resolve_singleton — disassemble a function to find its static local, then
# read the pointer value.
# ---------------------------------------------------------------------------

def resolve_singleton(ctl, cfg, function_address: str) -> str:
    """Find the static local variable inside a function and read its pointer value.

    Three resolution paths, best first:

    * **Frida call** (``--frida-calls``): call the accessor directly via
      ``NativeFunction``. Most reliable; runs target code.
    * **Frida read**: disassemble to locate the static local, then read it with
      ``read_pointer``. Read-only.
    * Neither available → clear error.

    Args:
        function_address: Hex address of the function (from symbol_query).
    Returns:
        JSON with ``function_address``, ``static_local_address``, ``instance_pointer``,
        and ``method`` (``frida_call`` | ``frida_read``).
    """
    addr = function_address.strip().replace("`", "")
    if not addr.startswith("0x") and not addr.startswith("0X"):
        addr = f"0x{addr}"
    addr_int = int(addr, 16)
    frida = getattr(ctl, "frida", None)

    # Path A: call the accessor directly via Frida.
    if getattr(cfg, "frida_calls", False) and frida is not None and frida.ensure():
        ptr = frida.call_function(addr_int, "pointer", [], [])
        if ptr and ptr != 0:
            return json.dumps({
                "function_address": addr,
                "instance_pointer": hex(ptr),
                "method": "frida_call",
                "source": "frida",
            }, ensure_ascii=False, indent=2)

    # Path B: disassemble + Frida read.
    if frida is None or not frida.ensure():
        calls_on = getattr(cfg, "frida_calls", False)
        if calls_on:
            reason = ("Frida is NOT attached (check startup stderr for "
                      "'Frida backend disabled'). Fix Frida injection "
                      "(AV exclusion / fresh process) before this works.")
        else:
            reason = ("Frida is not attached. Pass --frida-calls to enable "
                      "function call resolution, or ensure Frida can attach.")
        return json.dumps({
            "error": f"resolve_singleton could not resolve the pointer: {reason}",
            "function_address": addr,
        }, ensure_ascii=False, indent=2)

    # Step 1: disassemble the function via Frida (read bytes + capstone).
    # We read the function's raw bytes and use Frida's disassemble if available,
    # or fall back to reading raw bytes and parsing the pattern.
    # For simplicity, read 512 bytes from the function address and look for
    # the lea/mov pattern that loads the static local.
    raw_bytes = frida.read_bytes(addr_int, 512)
    if raw_bytes is None:
        return json.dumps(
            {"error": "could not read function bytes at the given address",
             "function_address": addr}, ensure_ascii=False, indent=2)

    # Use Frida's disassemble if available, otherwise try pattern matching.
    # For now, we'll try to use the Frida backend's disassemble capability
    # or fall back to a simple pattern search on raw bytes.
    inst_addr = _find_static_local_from_bytes(raw_bytes, addr_int)
    if inst_addr is None:
        return json.dumps(
            {"error": "couldn't find static local in disassembly. "
             "The function may not have a static local, or the pattern "
             "'lea rax,[...]' was not found.",
             "function_address": addr},
            ensure_ascii=False, indent=2)

    # Step 2: read the pointer value stored at the static local's address.
    ptr_val = frida.read_pointer(inst_addr)
    if ptr_val is None or ptr_val == 0:
        return json.dumps(
            {"error": "couldn't read pointer value at static local address",
             "function_address": addr,
             "static_local_address": hex(inst_addr)},
            ensure_ascii=False, indent=2)

    return json.dumps({
        "function_address": addr,
        "static_local_address": hex(inst_addr),
        "instance_pointer": hex(ptr_val),
        "method": "frida_read",
        "source": "frida",
    }, ensure_ascii=False, indent=2)


def _find_static_local_from_bytes(raw: bytes, base_addr: int) -> int | None:
    """Scan raw x86-64 bytes for a lea/mov reg,[rip+disp32] instruction.

    Returns the absolute address of the memory operand, or None.

    Matches common MSVC singleton patterns:
      - 48 8d 05 xx xx xx xx  (lea rax, [rip+disp32])
      - 48 8b 05 xx xx xx xx  (mov rax, [rip+disp32])
      - 48 8d 0d xx xx xx xx  (lea rcx, [rip+disp32])
      - 48 8d 15 xx xx xx xx  (lea rdx, [rip+disp32])
      - ... any REX.W=1 + lea/mov + ModR/M with rip-relative addressing

    Also matches without REX.W prefix (32-bit operand, still rip-relative
    in x64 mode):
      - 8d 05 xx xx xx xx  (lea eax, [rip+disp32])
      - 8d 0d xx xx xx xx  (lea ecx, [rip+disp32])
      - 8d 15 xx xx xx xx  (lea edx, [rip+disp32])

    Searches the entire buffer (the static local load can appear anywhere
    in the function, not just near the ret).
    """
    import struct

    candidates = []
    i = 0
    while i < len(raw) - 4:
        # Pattern 1: REX.W (0x48) + lea/mov + modrm (7 bytes total)
        if (i + 6 < len(raw) and raw[i] == 0x48
                and raw[i + 1] in (0x8d, 0x8b)):
            modrm = raw[i + 2]
            # mod=00 (bits 7-6 == 0), r/m=101 (bits 2-0 == 5) => rip-rel
            if (modrm & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", raw, i + 3)[0]
                addr = (base_addr + i + 7) + disp
                candidates.append((i, addr))
                i += 7
                continue

        # Pattern 2: no REX prefix — lea/mov directly (6 bytes total)
        if (i + 5 < len(raw) and raw[i] in (0x8d, 0x8b)):
            modrm = raw[i + 1]
            if (modrm & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", raw, i + 2)[0]
                addr = (base_addr + i + 6) + disp
                candidates.append((i, addr))
                i += 6
                continue

        i += 1

    if not candidates:
        return None

    # Find the last ret (0xC3) to know the function boundary
    ret_pos = -1
    for j in range(len(raw) - 1, -1, -1):
        if raw[j] == 0xC3:
            ret_pos = j
            break

    if ret_pos >= 0:
        # Prefer candidates near the ret (within 80 bytes) — the static local
        # load is typically in the function epilogue or just before the return.
        near_ret = [(pos, addr) for pos, addr in candidates
                    if ret_pos - 80 <= pos <= ret_pos]
        if near_ret:
            # Return the one closest to ret (most likely the singleton load)
            return min(near_ret, key=lambda x: ret_pos - x[0])[1]

    # Fallback: return the last candidate (forward scan, last match)
    return candidates[-1][1]
