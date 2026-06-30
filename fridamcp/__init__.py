"""fridamcp — Windows Frida+DbgHelp MCP server for read-only C++ memory inspection.

A standalone MCP server that attaches to a running C++ process via a Frida
agent and exposes tools for inspecting the target's live memory. Zero
source-level intrusion; the AI agent reads source code to understand data
structures and uses MCP's universal interface primitives to query live state.

Tools:
  - ``symbol_query`` — search symbols via DbgHelp cache (µs) or nearest lookup
  - ``modules`` — list loaded modules with PDB status
  - ``resolve_singleton`` — find a singleton by disassembling its accessor
  - ``read_memory`` — raw memory reading via Frida (non-interrupting)
  - ``read`` — read a typed object; drill into nested structs/pointers/containers via a path
  - ``count`` — O(1) element count of an STL container
  - ``contains`` — whether a key exists in a map / set / unordered container
"""

__version__ = "1.0.0"
