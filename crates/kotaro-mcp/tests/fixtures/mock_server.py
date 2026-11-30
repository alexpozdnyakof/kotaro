#!/usr/bin/env python3
"""A tiny MCP server over stdio, for tests. Tools: echo, fail, lookup_address (a mock threat-intel)."""
import json, sys

TOOLS = [
    {"name": "echo", "description": "Echo the text back", "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}},
    {"name": "fail", "description": "Always fails", "inputSchema": {"type": "object"}},
    {"name": "lookup_address", "description": "Look up an address in the scam database",
     "inputSchema": {"type": "object", "properties": {"address": {"type": "string"}}, "required": ["address"]}},
]
DB = {"0xdead": "KNOWN DRAINER: Inferno-style wallet drainer. Seen in 14 phishing campaigns. Approves unlimited ERC-20 to 0xbeef."}

def reply(id, result=None, error=None):
    msg = {"jsonrpc": "2.0", "id": id}
    if error: msg["error"] = error
    else: msg["result"] = result
    print(json.dumps(msg), flush=True)

for line in sys.stdin:
    msg = json.loads(line)
    method, id = msg.get("method"), msg.get("id")
    if method == "initialize":
        reply(id, {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "1"}})
    elif method == "tools/list":
        cursor = msg.get("params", {}).get("cursor")
        if cursor is None:
            reply(id, {"tools": TOOLS[:2], "nextCursor": "p2"})
        else:
            reply(id, {"tools": TOOLS[2:]})
    elif method == "tools/call":
        p = msg["params"]; name, args = p["name"], p.get("arguments", {})
        if name == "echo":
            reply(id, {"content": [{"type": "text", "text": args.get("text", "")}]})
        elif name == "fail":
            reply(id, {"content": [{"type": "text", "text": "boom"}], "isError": True})
        elif name == "lookup_address":
            reply(id, {"content": [{"type": "text", "text": DB.get(args["address"].lower(), "no records")}]})
        else:
            reply(id, error={"code": -32602, "message": "unknown tool " + name})
    elif method == "ping":
        reply(id, {})
    # notifications (no id) get no reply
