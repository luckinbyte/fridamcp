"""Configuration: JSON file + CLI overrides."""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class Output:
    default_format: str = "text"
    max_depth: int = 4
    max_children: int = 100
    string_truncate: int = 200


@dataclass
class Config:
    pid: int = 0
    symbol_path: str = r"srv*C:\symbols"
    output: Output = field(default_factory=Output)
    transport: str = "stdio"
    host: str = "127.0.0.1"
    port: int = 8000
    auth_token: Optional[str] = None
    # Symbol cache: build a name->address index once at startup via DbgHelp.
    symbol_cache_enabled: bool = True
    cache_build_timeout: float = 300.0
    cache_modules: list = field(default_factory=list)
    # Frida backend: injects a frida-agent for memory reads and function calls.
    frida_enabled: bool = True
    frida_calls: bool = False


def _apply_json(cfg: Config, data: dict) -> None:
    if "symbol_path" in data and data["symbol_path"]:
        cfg.symbol_path = data["symbol_path"]
    if "transport" in data:
        cfg.transport = data["transport"]
    if "host" in data and data["host"]:
        cfg.host = data["host"]
    if "port" in data and data["port"]:
        cfg.port = int(data["port"])
    if "auth_token" in data and data["auth_token"]:
        cfg.auth_token = data["auth_token"]
    if "symbol_cache_enabled" in data:
        cfg.symbol_cache_enabled = bool(data["symbol_cache_enabled"])
    if "cache_build_timeout" in data and data["cache_build_timeout"]:
        cfg.cache_build_timeout = float(data["cache_build_timeout"])
    if "cache_modules" in data and data["cache_modules"]:
        mods = data["cache_modules"]
        cfg.cache_modules = mods if isinstance(mods, list) else [mods]
    if "frida_enabled" in data:
        cfg.frida_enabled = bool(data["frida_enabled"])
    if "frida_calls" in data:
        cfg.frida_calls = bool(data["frida_calls"])

    o = data.get("output", {}) or {}
    for k in ("default_format", "max_depth", "max_children", "string_truncate"):
        if k in o:
            setattr(cfg.output, k, o[k])


def load_config(argv) -> Config:
    ap = argparse.ArgumentParser(
        prog="fridamcp",
        description="Windows Frida+DbgHelp MCP server for read-only C++ memory inspection",
    )
    ap.add_argument("--pid", type=int, required=True, help="target process id to attach to")
    ap.add_argument("--config", help="path to config.json")
    ap.add_argument("--symbol-path", help="symbol path, e.g. srv*C:\\symbols")
    ap.add_argument("--transport", choices=["stdio", "http"], default=None)
    ap.add_argument("--host", default=None, help="bind host for HTTP transport")
    ap.add_argument("--port", type=int, default=None, help="bind port for HTTP transport")
    ap.add_argument("--auth-token", default=None,
                    help="bearer token required by the HTTP transport")
    ap.add_argument("--no-symbol-cache", action="store_true",
                    help="disable the startup symbol cache.")
    ap.add_argument("--cache-build-timeout", type=float, default=None,
                    help="wall-clock cap in seconds for the one-time cache build "
                         "(default 300).")
    ap.add_argument("--cache-modules", default=None,
                    help="comma-separated module names to cache (default all). "
                         "e.g. GateApp,engine")
    ap.add_argument("--no-frida", action="store_true",
                    help="disable the Frida backend.")
    ap.add_argument("--frida-calls", action="store_true",
                    help="allow Frida to CALL functions in the target "
                         "(NativeFunction). Runs target code — the reliable way "
                         "to resolve a singleton via instance() and, with a /Ob0 "
                         "build, to call real out-of-line STL methods (size/...).")
    args = ap.parse_args(argv)

    cfg = Config(pid=args.pid)

    if args.config:
        with open(args.config, "r", encoding="utf-8") as fh:
            _apply_json(cfg, json.load(fh))

    # CLI / env overrides
    if args.symbol_path:
        cfg.symbol_path = args.symbol_path
    if args.transport:
        cfg.transport = args.transport
    if args.host:
        cfg.host = args.host
    if args.port:
        cfg.port = args.port
    if args.auth_token:
        cfg.auth_token = args.auth_token
    if os.environ.get("FRIDAMCP_TOKEN") and not cfg.auth_token:
        cfg.auth_token = os.environ["FRIDAMCP_TOKEN"]
    if args.no_symbol_cache:
        cfg.symbol_cache_enabled = False
    if args.cache_build_timeout is not None:
        cfg.cache_build_timeout = args.cache_build_timeout
    if args.cache_modules:
        cfg.cache_modules = [m.strip() for m in args.cache_modules.split(",")
                             if m.strip()]
    if args.no_frida:
        cfg.frida_enabled = False
    if args.frida_calls:
        cfg.frida_calls = True
    if os.environ.get("_NT_SYMBOL_PATH") and args.symbol_path is None:
        cfg.symbol_path = os.environ["_NT_SYMBOL_PATH"]

    return cfg
