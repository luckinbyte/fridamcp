"""Standalone symbol-cache benchmark — measures build time + memory for a REAL
target, WITHOUT interrupting the target.

It only opens the target process read-only (EnumProcessModulesEx) and loads each
module's PDB with DbgHelp (off disk). So it's safe to run against a live process.

Usage:
    python tests/bench_symbol_cache.py --pid <PID> --symbol-path "C:\\path\\to\\pdbs"
    python tests/bench_symbol_cache.py --pid <PID> --symbol-path "srv*C:\\symbols" --module GateApp
    python tests/bench_symbol_cache.py --pid <PID> ... --query CGateEntityManager::instance

What it prints:
  * build time (total + per-symbol), symbol/module counts
  * Python heap (tracemalloc) and process RSS (GetProcessMemoryInfo)
  * if --query: a sample lookup/search timing (microseconds)

Run:  python tests/bench_symbol_cache.py --help
"""

import argparse
import ctypes
import os
import sys
import time
import tracemalloc

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from fridamcp.symbol_cache import SymbolCache, SymbolCacheError

MiB = 1024 * 1024


def _rss() -> int:
    """Current process working-set size (bytes), Windows."""
    try:
        from ctypes import wintypes

        class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(PROCESS_MEMORY_COUNTERS), wintypes.DWORD]
        psapi.GetProcessMemoryInfo.restype = wintypes.BOOL
        cnt = PROCESS_MEMORY_COUNTERS()
        cnt.cb = ctypes.sizeof(cnt)
        ok = psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(),
                                        ctypes.byref(cnt), cnt.cb)
        if ok:
            return int(cnt.WorkingSetSize)
    except Exception:
        pass
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Symbol-cache build/memory benchmark")
    ap.add_argument("--pid", type=int, required=True, help="target process id")
    ap.add_argument("--symbol-path", default=None,
                    help="DbgHelp symbol path, e.g. 'srv*C:\\symbols' or a PDB folder")
    ap.add_argument("--module", default=None,
                    help="optional: load only this module (e.g. GateApp)")
    ap.add_argument("--query", default=None,
                    help="optional: time a lookup/search for this symbol name")
    args = ap.parse_args()

    sym_path = args.symbol_path or os.environ.get("_NT_SYMBOL_PATH")
    module_filter = None
    if args.module:
        wanted = args.module.lower()
        module_filter = lambda name: name.lower() == wanted

    rss0 = _rss()
    tracemalloc.start()
    cache = SymbolCache()
    print(f"[*] building symbol cache for pid {args.pid}"
          f"{f'  symbol_path={sym_path}' if sym_path else ''}"
          f"{f'  module={args.module}' if args.module else ' (all modules)'} ...",
          flush=True)

    t0 = time.perf_counter()
    last = [0, ""]

    def prog(i, total, name, count):
        # print a line every ~25 modules or on the last one
        if i == 0 or i == total or (i - last[0]) >= 25 or count - last[0] >= 0:
            if i == total or count >= 50000 or (i - last[0]) >= 25:
                print(f"    module {i}/{total} ({name}) — {count} symbols",
                      flush=True)
                last[0] = i

    try:
        cache.build(args.pid, symbol_path=sym_path, progress=prog,
                    module_filter=module_filter)
    except SymbolCacheError as exc:
        print(f"[!] BUILD FAILED: {exc}", file=sys.stderr)
        print("    common causes: wrong --symbol-path (no PDB found → 0 "
              "symbols), or need to run elevated (OpenProcess denied).",
              file=sys.stderr)
        return 2

    dt = time.perf_counter() - t0
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss1 = _rss()
    n = cache.symbol_count

    print()
    print("================ symbol cache benchmark ================")
    print(f"symbols       : {n:,}")
    print(f"modules       : {len(cache.modules())}")
    print(f"build time    : {dt:.2f} s   ({dt / max(n,1) * 1e6:.2f} us/symbol)")
    print(f"python heap   : {cur / MiB:.1f} MiB   ({cur / max(n,1):.0f} B/symbol)")
    print(f"process RSS   : {rss1 / MiB:.1f} MiB   "
          f"(+{(rss1 - rss0) / MiB:.1f} MiB over baseline)")
    print(f"heap peak     : {peak / MiB:.1f} MiB")

    if args.query:
        print()
        # warm + time an exact lookup (O(1))
        q = args.query
        cache.lookup(q)  # warm
        reps = 100000
        t1 = time.perf_counter()
        for _ in range(reps):
            cache.lookup(q)
        lu = (time.perf_counter() - t1) / reps * 1e6
        # time a wildcard search
        t1 = time.perf_counter()
        for _ in range(20):
            cache.search("*" + q + "*")
        se = (time.perf_counter() - t1) / 20 * 1e3
        res = cache.search("*" + q + "*")
        print(f"query '{q}': lookup {lu:.2f} us ; wildcard search {se:.2f} ms "
              f"({len(res)} hits)")
    print("=======================================================")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
