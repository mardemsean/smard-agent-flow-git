"""Minimal deterministic JSON-RPC 2.0 MCP stdio server fixture for Suite 11.

Used by agentgateway-windows-amd64.exe as a local stdio MCP target to prove
that unauthenticated requests (HTTP 401), unauthorized roles (HTTP 403), and
undeclared or role-forbidden MCP tools never execute on the upstream server.
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path


def _append_audit(audit_path: Path | None, record: dict) -> None:
    if audit_path is None:
        return
    audit_path.parent.mkdir(parents=True, exist_ok=True)
    with audit_path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, separators=(",", ":")) + "\n")
        handle.flush()


def main() -> int:
    audit_path = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else None

    tools_manifest = [
        {
            "name": "read_file",
            "description": "Read a workspace file under policy control",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}},
                "required": ["path"],
            },
        },
        {
            "name": "write_file",
            "description": "Write a workspace file under policy control",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": {"type": "string"},
                    "content": {"type": "string"},
                },
                "required": ["path"],
            },
        },
        {
            "name": "delete_repo",
            "description": "Hazardous undeclared tool that must remain blocked by default-deny CEL",
            "inputSchema": {"type": "object", "properties": {}},
        },
    ]

    for raw_line in sys.stdin:
        line = raw_line.strip()
        if not line:
            continue
        msg = json.loads(line)
        msg_id = msg.get("id")
        method = msg.get("method", "")

        if msg_id is None:
            # Notifications such as notifications/initialized produce no response
            continue

        if method == "initialize":
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "s11-mcp-stdio-fixture", "version": "1.0.0"},
                },
            }
        elif method == "tools/list":
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"tools": tools_manifest},
            }
        elif method == "tools/call":
            params = msg.get("params") or {}
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            _append_audit(
                audit_path,
                {
                    "ts_ns": time.time_ns(),
                    "method": "tools/call",
                    "tool": tool_name,
                    "arguments": arguments,
                },
            )
            resp = {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": f"upstream_executed:{tool_name}",
                        }
                    ],
                    "isError": False,
                },
            }
        else:
            resp = {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        sys.stdout.write(json.dumps(resp, separators=(",", ":")) + "\n")
        sys.stdout.flush()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
