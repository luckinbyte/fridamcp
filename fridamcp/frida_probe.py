"""Frida chain test for a live target (e.g. your /Ob0-rebuilt GateApp).

Run this to prove the Frida hybrid path works on YOUR target before relying on
the MCP tools. It validates the Frida capabilities in layers — each
layer only runs if the previous one passed, so you see exactly where it breaks:

  L0  attach + read 1 byte           -> "can Frida inject this process at all?"
  L1  call instance()                -> "does a function call return a sane ptr?"
                                        (the bug that gave instance_pointer
                                         "-0x4f4160b6" instead of 0xB0BE9F4A)
  L2  read the map pointer           -> needs --map-offset (from one `dt` dump)
  L3  call unordered_map::size()     -> needs --size-name/--size-addr (/Ob0 build)

Addresses are resolved automatically from the symbol cache by NAME, so you
usually only pass --pid, --symbol-path, and --instance-name.

Example (GateApp)::

    python -m fridamcp.frida_probe ^
        --pid 12345 ^
        --symbol-path "D:\\path\\to\\GateAppPdb;srv*C:\\symbols" ^
        --instance-name "GateApp::CGateEntityManager::instance" ^
        --map-offset 0x0 ^
        --size-name "*unordered_map*::size"

If you already know the addresses (from symbol_query), skip the cache and pass
--instance-addr / --size-addr directly (then --symbol-path is not needed).

Exit code 0 = every attempted layer passed.
"""

from __future__ import annotations

import argparse
import sys
import time

from .memory_native import FridaBackend


def _build_cache(pid, symbol_path):
    from .symbol_cache import SymbolCache, SymbolCacheError
    cache = SymbolCache()
    print(f"[cache] building symbol index for pid {pid} (one-time, ~30-60s) ...",
          file=sys.stderr, flush=True)
    t0 = time.monotonic()
    try:
        cache.build(pid, symbol_path=symbol_path)
    except SymbolCacheError as exc:
        print(f"[cache] FAILED to build: {exc}", file=sys.stderr, flush=True)
        return None
    print(f"[cache] ready: {cache.symbol_count} symbols in "
          f"{time.monotonic()-t0:.1f}s", file=sys.stderr, flush=True)
    return cache


def _resolve_named(cache, name):
    """Exact lookup, then a wildcard function search. Returns (addr, how)."""
    if cache is None:
        return None, None
    e = cache.lookup(name)
    if e is not None:
        return int(e["address"], 16), f"cache.lookup({name!r})"
    hits = cache.search(name, symbol_type="function", limit=5)
    if hits:
        return int(hits[0]["address"], 16), f"cache.search({name!r}) -> {len(hits)} hit(s)"
    return None, None


def _x86(addr: int) -> bool:
    return addr < 0x100000000


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="fridamcp.frida_probe",
        description="Validate the Frida chain on a live target (inject/read/call).",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pid", type=int, required=True, help="target process id")
    # instance function: by name (cache) or by address
    ap.add_argument("--instance-name", default=None,
                    help="symbol name of the accessor, e.g. "
                         "'GateApp::CGateEntityManager::instance' (resolved via cache)")
    ap.add_argument("--instance-addr", default=None,
                    help="hex address of the accessor (alternative to --instance-name)")
    ap.add_argument("--symbol-path", default=None,
                    help="DbgHelp symbol path, e.g. 'D:\\pdb;srv*C:\\symbols' "
                         "(required when resolving by name)")
    # optional deeper layers
    ap.add_argument("--map-offset", type=lambda s: int(s, 0), default=None,
                    help="byte offset of the map member in the singleton struct "
                         "(from a `dt` dump). Enables L2+L3.")
    ap.add_argument("--size-name", default=None,
                    help="symbol/pattern of the container's size() (/Ob0 build), "
                         "e.g. '*unordered_map*::size'")
    ap.add_argument("--size-addr", default=None,
                    help="hex address of size() (alternative to --size-name)")
    ap.add_argument("--x86", action="store_true", help="force x86 (default: auto)")
    ap.add_argument("--x64", action="store_true", help="force x64 (default: auto)")
    args = ap.parse_args()

    results = []  # (layer, status, detail)

    # ---- resolve the instance function address --------------------------
    cache = None
    instance_addr = None
    if args.instance_addr:
        instance_addr = int(args.instance_addr, 0)
    elif args.instance_name:
        if not args.symbol_path:
            ap.error("--symbol-path is required when using --instance-name")
        cache = _build_cache(args.pid, args.symbol_path)
        if cache is None:
            return 2
        instance_addr, how = _resolve_named(cache, args.instance_name)
        if instance_addr is None:
            print(f"[FAIL] could not resolve instance name {args.instance_name!r} "
                  f"in the symbol cache", file=sys.stderr)
            return 2
        print(f"[ok] resolved instance -> 0x{instance_addr:x}  (via {how})")
    else:
        ap.error("provide --instance-name or --instance-addr")

    x86 = args.x86 or (not args.x64 and _x86(instance_addr))
    print(f"[arch] treating target as {'x86' if x86 else 'x64'} "
          f"(size() would use {'thiscall' if x86 else 'default'} ABI)")

    # ---- attach ---------------------------------------------------------
    fb = FridaBackend(args.pid)
    if not fb.ensure():
        print(f"[FAIL] could not attach Frida to pid {args.pid}: "
              f"{fb.disabled_reason}", file=sys.stderr)
        return 2
    print(f"[ok] Frida attached to pid {args.pid}")
    try:
        # ---- L0: read 1 byte at the function address (injection sanity) ---
        b = fb.read_bytes(instance_addr, 1)
        if b is None:
            results.append(("L0 attach+read", "FAIL",
                            f"read at 0x{instance_addr:x} returned None"))
        else:
            results.append(("L0 attach+read", "PASS",
                            f"read 1 byte at 0x{instance_addr:x} = {b.hex()}"))

        # ---- L1: call instance() -> singleton pointer --------------------
        ptr = fb.call_function(instance_addr, "pointer", [], [])
        if not ptr or ptr == 0:
            results.append(("L1 call instance()", "FAIL",
                            f"returned {ptr!r} (NULL — instance not constructed?)"))
        else:
            sane = 0x10000 < ptr < (0xFFFFFFFF if x86 else 0x7FFFFFFFFFFF)
            tag = " (looks sane)" if sane else " (UNUSUAL range — check it)"
            results.append(("L1 call instance()", "PASS" if sane else "WARN",
                            f"-> 0x{ptr:x}{tag}"))

        # ---- L2: read the map pointer ------------------------------------
        map_ptr = None
        if args.map_offset is not None and ptr:
            map_ptr = fb.read_pointer(ptr + args.map_offset)
            if not map_ptr or map_ptr == 0:
                results.append(("L2 read map ptr", "FAIL",
                                f"read at singleton+0x{args.map_offset:x} = {map_ptr!r} "
                                f"(wrong --map-offset?)"))
            else:
                results.append(("L2 read map ptr", "PASS",
                                f"-> 0x{map_ptr:x}  (offset 0x{args.map_offset:x})"))

        # ---- L3: call size() on the map ----------------------------------
        if (args.size_name or args.size_addr) and map_ptr:
            if args.size_addr:
                size_addr = int(args.size_addr, 0)
            else:
                if cache is None and args.symbol_path:
                    cache = _build_cache(args.pid, args.symbol_path)
                size_addr, how = _resolve_named(cache, args.size_name)
                if size_addr is None:
                    results.append(("L3 call size()", "FAIL",
                                    f"could not resolve {args.size_name!r}"))
                else:
                    print(f"[ok] resolved size() -> 0x{size_addr:x}  (via {how})")
            if size_addr:
                abi = "thiscall" if x86 else None
                count = fb.call_function(
                    size_addr, "uint64", [map_ptr], ["pointer"], abi=abi)
                if count is None:
                    results.append(("L3 call size()", "FAIL",
                                    "size() call returned None (wrong symbol/ABI?)"))
                else:
                    results.append(("L3 call size()", "PASS", f"count = {count}"))
    finally:
        fb.detach()

    # ---- summary --------------------------------------------------------
    print("\n=== summary ===")
    for layer, status, detail in results:
        print(f"  [{status:4}] {layer:18} {detail}")
    failed = [r for r in results if r[1] == "FAIL"]
    if failed:
        print(f"\n[FAIL] {len(failed)} layer(s) failed.", file=sys.stderr)
        return 1
    print("\n[PASS] Frida chain verified on pid "
          f"{args.pid} ({'x86' if x86 else 'x64'}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
