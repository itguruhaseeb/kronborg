# A vendor's MCP server, stood in for

`vendor_mcp.py` is a small MCP server that wants OAuth: without a token it accepts, it answers 401 and points to its protected resource metadata, as the [MCP authorization rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) ask of a server. It has one tool that reads and one that its own annotations call destructive. It is not a vendor's product and says nothing about one.

`walk.py` starts it and a gateway with a throwaway database, walks through the steps of [In front of vendors' own MCP servers](../../docs/vendor-mcp.md) and prints what happened at each:

```bash
python3 examples/vendor-mcp/walk.py /path/to/kronborg
```

It needs Python 3.9 or later and the gateway's program, uses two free ports on this machine and leaves nothing behind. It checks nothing: it is a record of what a version does, to compare with what the guide says.

## A server that checks its tokens itself

`reference_server.py` is an MCP server built with the official MCP Python SDK. It takes the tokens of an authorization server that you name, and checks the signature, issuer, audience and scope of each one itself. Each of its tools answers for the account that the token names, so it shows whom a server behind the gateway sees. `scripts/vendor_check.sh` starts it with Keycloak as its authorization server, puts the gateway in front, and walks through [each person signing in there](../../docs/upstream-identity.md#an-upstream-mcp-server-where-each-person-signs-in) in a browser. The project's CI runs that on every change.

```bash
scripts/vendor_check.sh
```

It needs Docker, Python 3.10 or later and Node.js with Playwright.
