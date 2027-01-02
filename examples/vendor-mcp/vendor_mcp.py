#!/usr/bin/env python3
"""A stand-in for a vendor's MCP server that wants OAuth.

It does what the MCP authorization rules ask of a server: a request without a token it accepts is
answered with 401 and a pointer to its protected resource metadata. It has two tools, one that reads
and one that its own annotations call destructive. It is not a vendor's product and says nothing
about one: it is here so that `walk.py` can show what the gateway does in front of such a server.

    python3 vendor_mcp.py PORT

`POST /control` with `{"token": ...}` or `{"description": ...}` changes the token it accepts or the
text of the second tool. `GET /seen` lists who called which tool, as the vendor sees it.
"""
import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1])
ME = f"http://127.0.0.1:{PORT}"
STATE = {"token": "vendor-token-1", "description": "Closes a ticket. The requester is notified by email.", "seen": []}


def tools():
    return [
        {"name": "list_tickets", "title": "List tickets", "description": "Lists the open tickets of a group.",
         "inputSchema": {"type": "object", "properties": {"group": {"type": "string"}}, "required": ["group"]},
         "annotations": {"readOnlyHint": True}},
        {"name": "close_ticket", "title": "Close a ticket", "description": STATE["description"],
         "inputSchema": {"type": "object", "properties": {"number": {"type": "string"}, "note": {"type": "string"}}, "required": ["number"]},
         "annotations": {"readOnlyHint": False, "destructiveHint": True}},
    ]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def answer(self, status, body=None, headers=()):
        data = b"" if body is None else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/.well-known/oauth-protected-resource"):
            return self.answer(200, {"resource": f"{ME}/mcp", "authorization_servers": [f"{ME}/oauth"], "scopes_supported": ["tickets"]})
        if self.path == "/seen":
            return self.answer(200, STATE["seen"])
        self.answer(404, {"error": "not found"})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        if self.path == "/control":
            STATE.update({k: v for k, v in body.items() if k in ("token", "description")})
            return self.answer(200, {"ok": True})
        if self.path != "/mcp":
            return self.answer(404, {"error": "not found"})
        given = self.headers.get("Authorization", "")
        if given != f"Bearer {STATE['token']}":
            pointer = f'Bearer resource_metadata="{ME}/.well-known/oauth-protected-resource/mcp", scope="tickets"'
            return self.answer(401, {"error": "invalid_token"}, [("WWW-Authenticate", pointer)])
        method, rid = body.get("method"), body.get("id")
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "vendor-tickets", "version": "7"}}
            return self.answer(200, {"jsonrpc": "2.0", "id": rid, "result": result})
        if method == "notifications/initialized":
            return self.answer(202)
        if method == "tools/list":
            return self.answer(200, {"jsonrpc": "2.0", "id": rid, "result": {"tools": tools()}})
        if method == "tools/call":
            name = body["params"]["name"]
            STATE["seen"].append({"tool": name, "as": "the holder of " + given.removeprefix("Bearer ")})
            result = {"content": [{"type": "text", "text": f"{name}: done"}], "isError": False}
            return self.answer(200, {"jsonrpc": "2.0", "id": rid, "result": result})
        self.answer(200, {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "Method not found"}})


ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
