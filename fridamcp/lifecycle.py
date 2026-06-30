"""Clean-detach lifecycle hooks.

On fridamcp exit (stdin closed, Ctrl-C, Ctrl-Break, console close) we detach
the Frida backend so the target keeps running. We never kill the target.
"""

from __future__ import annotations

import atexit
import signal
import threading

_installed = False
_lock = threading.Lock()


def install(ctl) -> None:
    """Register detach-on-exit handlers. Idempotent."""
    global _installed
    with _lock:
        if _installed:
            return
        _installed = True

    done = threading.Event()

    def cleanup(*_args) -> None:
        if done.is_set():
            return
        done.set()
        try:
            ctl.detach()
        except Exception:
            pass

    atexit.register(cleanup)

    # Windows console control events.
    for sig_name in ("SIGBREAK", "SIGINT"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, cleanup)
            except (ValueError, OSError):
                # Not available in the main thread / platform config.
                pass
