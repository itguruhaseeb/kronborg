# A vendor's MCP server, stood in for

`vendor_mcp.py` is a small MCP server that wants OAuth: without a token it accepts, it answers 401 and points to its protected resource metadata, as the [MCP authorization rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) ask of a server. It has one tool that reads and one that its own annotations call destructive. It is not a vendor's product and says nothing about one.

`walk.py` starts it and a gateway with a throwaway database, walks through the steps of [In front of vendors' own MCP servers](../../docs/vendor-mcp.md) and prints what happened at each:

```bash
python3 examples/vendor-mcp/walk.py /path/to/kronborg
```

It needs Python 3.9 or later and the gateway's program, uses two free ports on this machine and leaves nothing behind. It checks nothing: it is a record of what a version does, to compare with what the guide says.
