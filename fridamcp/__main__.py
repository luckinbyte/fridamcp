"""CLI entry point: parse args -> attach Frida -> build symbol cache -> serve MCP.

Usage:
    python -m fridamcp --pid <PID> [--symbol-path P:\\...] [--transport http --host localhost --port 8765]

The MCP client (Claude Code / Cursor / claude.ai) launches this as a subprocess
and talks JSON-RPC over its stdin/stdout.
"""

from __future__ import annotations

import sys
import threading
import time

from . import lifecycle, mcp_server
from .session import SessionController
from .config import load_config


def _start_symbol_cache_build(ctl, cfg) -> None:
    """Kick off the one-time symbol-cache build in a background daemon thread.

    Non-fatal: on any failure it logs to stderr and leaves the cache unbuilt.
    The build uses its own DbgHelp session (independent of Frida), so it can
    run while the server is already serving."""
    if not getattr(cfg, "symbol_cache_enabled", True):
        return
    if sys.platform != "win32":
        print("[fridamcp] symbol cache disabled (Windows only).",
              file=sys.stderr, flush=True)
        return
    from .symbol_cache import SymbolCache, SymbolCacheError

    cache = SymbolCache()
    ctl.symbol_cache = cache

    module_filter = None
    if getattr(cfg, "cache_modules", None):
        wanted = {m.lower() for m in cfg.cache_modules}
        module_filter = lambda name: name.lower() in wanted

    deadline = time.monotonic() + float(getattr(cfg, "cache_build_timeout", 300.0))

    def _work():
        try:
            def prog(i, total, name, count):
                if i == 0 or i == total or i % 25 == 0:
                    print(f"[fridamcp] symbol cache: module {i}/{total} "
                          f"({name}) - {count} symbols so far",
                          file=sys.stderr, flush=True)
            print(f"[fridamcp] building symbol cache for pid {cfg.pid} "
                  f"(symbol_path={cfg.symbol_path}) ...",
                  file=sys.stderr, flush=True)
            t0 = time.monotonic()
            cache.build(cfg.pid, symbol_path=cfg.symbol_path,
                        progress=prog, module_filter=module_filter,
                        deadline=deadline)
            dt = time.monotonic() - t0
            print(f"[fridamcp] symbol cache ready: {cache.symbol_count} symbols, "
                  f"{len(cache.modules())} modules in {dt:.1f}s",
                  file=sys.stderr, flush=True)
        except SymbolCacheError as exc:
            print(f"[fridamcp] symbol cache disabled ({exc}).",
                  file=sys.stderr, flush=True)
        except Exception as exc:
            print(f"[fridamcp] symbol cache build error: {exc!r}",
                  file=sys.stderr, flush=True)

    th = threading.Thread(target=_work, name="fridamcp-symbol-cache",
                          daemon=True)
    th.start()


def _attach_frida(ctl, cfg) -> None:
    """Best-effort: attach a FridaBackend for memory reads and function calls.
    Non-fatal — on any failure tools that need Frida will report it."""
    if not getattr(cfg, "frida_enabled", True):
        print("[fridamcp] Frida backend disabled (--no-frida).",
              file=sys.stderr, flush=True)
        return
    if sys.platform != "win32":
        return
    try:
        from .memory_native import FridaBackend
    except Exception as exc:
        print(f"[fridamcp] Frida backend unavailable ({exc!r}).",
              file=sys.stderr, flush=True)
        return
    fb = FridaBackend(cfg.pid)
    ctl.frida = fb
    if fb.ensure():
        mode = "reads + calls" if cfg.frida_calls else "reads (calls off)"
        print(f"[fridamcp] Frida backend attached to pid {cfg.pid} ({mode}).",
              file=sys.stderr, flush=True)
    else:
        print(f"[fridamcp] Frida backend disabled ({fb.disabled_reason}).",
              file=sys.stderr, flush=True)
    if cfg.frida_calls:
        print(
            "[fridamcp] WARNING: Frida function calls are ENABLED (--frida-calls). "
            "Tools may call functions in the target (e.g. instance(), STL "
            "methods under /Ob0), which RUNS target code.",
            file=sys.stderr, flush=True,
        )


def main() -> None:
    cfg = load_config(sys.argv[1:])
    ctl = SessionController(cfg)

    _attach_frida(ctl, cfg)
    _start_symbol_cache_build(ctl, cfg)
    lifecycle.install(ctl)

    server = mcp_server.build_server(ctl, cfg)

    frida_state = "Frida on" if (getattr(ctl, "frida", None) is not None
                                 and ctl.frida.available) else "Frida off"

    if cfg.transport == "http":
        from .http_transport import serve
        print(
            f"[fridamcp] serving pid {cfg.pid} | Frida+DbgHelp | "
            f"{frida_state}",
            file=sys.stderr, flush=True,
        )
        serve(server, cfg)
    else:
        print(
            f"[fridamcp] serving pid {cfg.pid} | Frida+DbgHelp | "
            f"{frida_state} | stdio",
            file=sys.stderr, flush=True,
        )
        server.run()


if __name__ == "__main__":
    main()
