"""JSON-RPC 2.0 MCP stdio server exposing all 10 OpenScamGuard defensive security tools."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional, TextIO

from pydantic import ValidationError

from openscamdefense import __version__
from openscamdefense.integrations.agent_gateway.gateway import OpenScamGuardGateway


class OpenScamGuardMCPServer:
    """Standard Model Context Protocol server over stdio (JSON-RPC 2.0)."""

    PROTOCOL_VERSION = "2024-11-05"

    def __init__(self, gateway: Optional[OpenScamGuardGateway] = None) -> None:
        self.gateway = gateway or OpenScamGuardGateway()

    def handle_request(self, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Process one parsed JSON-RPC 2.0 message and return a response dict (or None for notifications)."""
        req_id = payload.get("id")
        method = str(payload.get("method") or "")
        params = payload.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return {"jsonrpc": "2.0", "id": req_id, "result": {}}
        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": self.PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "openscamguard-mcp",
                        "version": __version__,
                    },
                },
            }
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.gateway.tool_schemas()},
            }
        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            tool_args = params.get("arguments") or {}
            try:
                decision = self.gateway.call_tool(tool_name, tool_args)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(decision, ensure_ascii=False)}],
                        "structuredContent": decision,
                        "isError": False,
                    },
                }
            except (ValueError, ValidationError) as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": str(exc)}],
                        "isError": True,
                    },
                }

        if req_id is None:
            return None
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method '{method}' not found."},
        }

    def serve_stdio(
        self,
        in_stream: Optional[TextIO] = None,
        out_stream: Optional[TextIO] = None,
    ) -> None:
        """Read newline-delimited JSON-RPC 2.0 frames from stdin and emit responses to stdout."""
        reader = in_stream or sys.stdin
        writer = out_stream or sys.stdout
        for raw_line in reader:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                resp = self.handle_request(req)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            if resp is not None:
                writer.write(json.dumps(resp, ensure_ascii=False) + "\n")
                writer.flush()
