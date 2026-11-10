"""Model Context Protocol server over stdin/stdout (one JSON-RPC message per line).

Written against the protocol directly so it has no SDK dependency and keeps
working whichever MCP client version launches it (OpenJarvis, Claude Code,
Cursor, ...). Output is ASCII-only JSON, so the Windows console code page
cannot corrupt it.
"""

from __future__ import annotations

import json
import sys
from typing import Any

from . import __version__
from .tools import TOOLS, call

SUPPORTED = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def handle(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Answer one JSON-RPC message; notifications get no reply."""
    method = msg.get("method")
    if "id" not in msg or msg.get("id") is None:
        return None
    rid = msg["id"]
    params = msg.get("params") or {}
    if method == "initialize":
        asked = params.get("protocolVersion")
        result: Any = {
            "protocolVersion": asked if asked in SUPPORTED else SUPPORTED[0],
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "reforge", "version": __version__},
            "instructions": (
                "Tools for studying compiled programs and games so they can be rebuilt as new "
                "code. Start with target_scan on a folder or project_study on an executable. "
                "Everything is read-only except project_check, which runs programs."
            ),
        }
    elif method == "ping":
        result = {}
    elif method == "tools/list":
        result = {
            "tools": [
                {"name": name, "description": spec["description"], "inputSchema": spec["schema"]}
                for name, spec in TOOLS.items()
            ]
        }
    elif method == "tools/call":
        text, is_error = call(str(params.get("name")), params.get("arguments") or {})
        result = {"content": [{"type": "text", "text": text}], "isError": is_error}
    elif method in ("resources/list", "prompts/list"):
        result = {method.split("/")[0]: []}
    else:
        return {"jsonrpc": "2.0", "id": rid,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def serve() -> None:
    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer
    # Anything a library prints must not land in the protocol stream.
    sys.stdout = sys.stderr
    while True:
        line = stdin.readline()
        if not line:
            return
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line.decode("utf-8", "replace"))
        except ValueError:
            reply: Any = {"jsonrpc": "2.0", "id": None,
                          "error": {"code": -32700, "message": "parse error"}}
        else:
            if isinstance(msg, list):
                reply = [r for r in (handle(m) for m in msg if isinstance(m, dict)) if r] or None
            elif isinstance(msg, dict):
                reply = handle(msg)
            else:
                reply = None
        if reply is not None:
            stdout.write(json.dumps(reply).encode("ascii") + b"\n")
            stdout.flush()
