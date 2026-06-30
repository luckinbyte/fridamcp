"""Diagnostic: why does load_type_layout(type) return None?

It reproduces the EXACT code path the fridamcp `read` tool uses (SymbolCache
+ DbgHelp SymGetTypeFromName + SymGetTypeInfo) and probes the type at every
level, so you can see precisely where it breaks:

  L0  cache build OK?            (DbgHelp session alive at all)
  L1  owning module's PDB load?  (any symbols enumerated for it)
  L2  does the class exist?      (wildcard search finds its functions/data)
  L3  SymGetTypeFromName finds the UDT?
  L4  SymGetTypeInfo yields field offsets?

Run ON THE TEST MACHINE, against the LIVE target process:

    python tests\\diag_type.py --pid <PID> --type CGateEntityManager ^
        [--symbol-path "P:\\path\\to\\pdb"] [--module GateApp]

  --module : restrict the build to one module (much faster). Default: ALL
             modules (faithful to what the real server builds). If L2/L3 come
             back empty with --module set, the class may live in a DLL — re-run
             WITHOUT --module (or with the DLL name).

Paste the full output back; each line tells us which layer failed.
"""

import argparse
import os
import sys
import time

# Dump DbgHelp type-extraction trace lines too (symbol_cache._tlog -> stderr).
os.environ.setdefault("FRIDAMCP_TYPE_DEBUG", "1")

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fridamcp import symbol_cache as sc  # noqa: E402


def _layer(msg):
    print(msg, flush=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int, required=True)
    ap.add_argument("--type", default="CGateEntityManager",
                    help="C++ type to look up (default: CGateEntityManager)")
    ap.add_argument("--module", default="",
                    help="restrict build to this module (default: all)")
    ap.add_argument("--symbol-path", default="",
                    help="DbgHelp search path (e.g. srv*C:\\symbols or the "
                         "PDB dir). Default: _NT_SYMBOL_PATH / exe dir.")
    args = ap.parse_args()

    tname = args.type.strip()

    # ---- L0: build the cache (same code path as the real server) -----------
    cache = sc.SymbolCache()
    module_filter = (lambda n: n.lower() == args.module.lower()) if args.module else None

    def prog(i, total, name, count):
        if i == 0 or i == total or i % 10 == 0:
            print(f"  build [{i}/{total}] {name}: {count} syms", flush=True)

    _layer(f"\n=== L0 build cache for pid {args.pid} "
           f"(module={args.module or 'ALL'}, symbol_path={args.symbol_path or '<default>'}) ===")
    try:
        cache.build(args.pid, symbol_path=args.symbol_path or None,
                    module_filter=module_filter,
                    deadline=time.monotonic() + 600, progress=prog)
    except sc.SymbolCacheError as exc:
        _layer(f"\nL0 FAIL: cache build raised SymbolCacheError: {exc}")
        _layer("    => most likely: cannot open the target process, or NO module "
               "produced any symbols (PDBs missing / wrong symbol-path).")
        return
    except Exception as exc:  # noqa: BLE001
        _layer(f"\nL0 FAIL: cache build raised {exc!r}")
        return

    mods = cache.modules()
    _layer(f"L0 OK: {cache.symbol_count} symbols across {len(mods)} module(s).")
    base2name = {m["base"]: m["name"] for m in mods}
    if args.module:
        _layer(f"    (built only: {args.module})")

    # ---- L1: did the owning module load real symbols? ----------------------
    scoped = [m for m in mods if not args.module
              or m["name"].lower() == args.module.lower()]
    _layer(f"\n=== L1 modules in scope ({len(scoped)}) ===")
    for m in scoped:
        _layer(f"    {m['name']:<24} base=0x{m['base']:x} size=0x{m['size']:x}")

    # ---- L2: does the class exist in the PDB at all? -----------------------
    hits = cache.search(f"*{tname}*", limit=60)
    _layer(f"\n=== L2 wildcard search '*{tname}*': {len(hits)} hit(s) ===")
    sample = sorted(hits, key=lambda h: (h["module"], h["name"]))[:25]
    for h in sample:
        _layer(f"    [{h['module']}] {h['type']:<8} {h['name']}")
    if not hits:
        _layer("    (none) — see verdict below.")

    # ---- L3/L4: the typed path (needs the live DbgHelp session) ------------
    win = cache._windbg
    if win is None or getattr(win, "_handle", None) is None:
        _layer("\nL3 SKIP: no live DbgHelp session (_windbg closed).")
        cache.close()
        return

    found = None
    err = None
    try:
        found = win.find_type(tname)
    except Exception as exc:  # noqa: BLE001
        err = exc
    if err is not None:
        _layer(f"\nL3 FAIL: find_type raised {err!r}")
        cache.close()
        return

    if not found:
        _layer(f"\nL3 FAIL: SymGetTypeFromName did NOT find UDT '{tname}'.")
        for variant in (f"GateApp::{tname}", f"::{tname}"):
            try:
                v = win.find_type(variant)
            except Exception:
                v = None
            _layer(f"    variant {variant!r:32} -> {'FOUND' if v else 'not found'}")
        _layer("\n--- VERDICT ---")
        if hits:
            _layer("L2 found symbols but L3 has no UDT: the PDB loaded, but the")
            _layer("class's TYPE record is absent. Typical causes:")
            _layer("  * /DEBUG:FASTLINK sneaked into the link line (type info left")
            _layer("    in .obj/.ilk, not written into the PDB). Check the link")
            _layer("    command: cmake --build . --verbose | findstr /DEBUG")
            _layer("  * the class is only forward-declared (class X;) everywhere")
            _layer("    it's referenced, so the compiler never emitted its layout.")
        else:
            _layer("L2 found NO symbols at all: the owning module's PDB did NOT")
            _layer("load (or this is the wrong module). Causes:")
            _layer("  * PDB not beside the exe and not on --symbol-path;")
            _layer("  * PDB GUID/Age != running exe (rebuilt? restart the target!);")
            _layer("  * --module excluded the real owner — re-run without --module.")
            _layer("  * truly a different class name — try: --type '*Manager' etc.")
        cache.close()
        return

    mod_base, type_id = found
    mod_name = base2name.get(mod_base, "?")
    tag = win._ti_dword(mod_base, type_id, sc._TI_GET_SYMTAG)
    nchild = win._ti_dword(mod_base, type_id, sc._TI_GET_CHILDRENCOUNT)
    nm = win._ti_symname(mod_base, type_id)
    tag_label = "UDT" if tag == sc._SYMTAG_UDT else f"tag={tag}"
    _layer(f"\nL3 OK: found in module '{mod_name}' (base=0x{mod_base:x}, "
           f"type_id={type_id})")
    _layer(f"    SymTag={tag_label}  children={nchild}  name={nm!r}")
    if tag != sc._SYMTAG_UDT:
        _layer(f"    NOTE: tag {tag} is not UDT(11) — this type has no field "
               f"layout (typedef/forward decl/etc.).")

    _layer(f"\n=== L4 extract_layout('{tname}') ===")
    layout = cache.load_type_layout(tname)
    if layout is None:
        _layer("L4 FAIL: load_type_layout returned None despite find_type succeeding.")
        cache.close()
        return

    _layer(f"L4 OK: size={layout.size} bytes, {len(layout.fields)} field(s):")
    for n, fi in list(layout.fields.items())[:40]:
        extra = f" -> {fi.type_name}" if fi.type_name else ""
        _layer(f"    +0x{fi.offset:04x}  {fi.kind:<8} {n}{extra}")
    if not layout.fields:
        _layer("    NOTE: 0 fields — UDT has only methods/nested types, no data.")

    _layer("\n--- VERDICT ---")
    if layout.fields:
        _layer("ALL LAYERS OK on this machine. If the real server still reports")
        _layer("'no layout', the difference is runtime config: the server's cache")
        _layer("build failed, or it was started with --cache-modules that excludes")
        _layer("this module, or --symbol-path differs. Check the server's stderr")
        _layer("('symbol cache ready: N symbols ...'). 0 symbols => PDB not found.")
    cache.close()


if __name__ == "__main__":
    main()
