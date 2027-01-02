#!/usr/bin/env python3
"""An MCP server where each person signs in, built with the official MCP Python SDK.

It stands in for a vendor's own MCP server in `scripts/vendor_check.sh`: the protocol, the
refusal of a request without a token, and the document that says where people sign in all come
from the SDK, and the tokens come from a sign-in server that is not Kronborg's either (Keycloak
in that check). What is written here is the three tools and the check of a token.

    python3 -m venv /tmp/reference && /tmp/reference/bin/pip install mcp==2.4.1 "PyJWT[crypto]==2.15.1"
    /tmp/reference/bin/python examples/vendor-mcp/reference_server.py \
        --issuer http://127.0.0.1:18081/realms/desk --port 18082 --calls /tmp/calls.jsonl

A token is taken when the sign-in server signed it, it has not run out, it names this server as
its audience and it carries the scope `desk.tools`. Each tool answers for the account in the
token and for no other. `--calls` names a file that gets one line per tool call: the tool and
the account that the server saw.
"""

import argparse
import json
import time

import anyio
import jwt
from mcp.server.auth.middleware.auth_context import get_access_token
from mcp.server.auth.provider import AccessToken, TokenVerifier
from mcp.server.auth.settings import AuthSettings
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations

SCOPE = "desk.tools"


class SignedByTheIssuer(TokenVerifier):
    """Takes a token that the sign-in server signed for this server. Anything else is no token."""

    def __init__(self, issuer: str, resource: str, keys: str):
        self.issuer, self.resource = issuer, resource
        self.keys = jwt.PyJWKClient(keys)

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            key = await anyio.to_thread.run_sync(self.keys.get_signing_key_from_jwt, token)
            claims = jwt.decode(token, key.key, algorithms=["RS256", "ES256"], audience=self.resource, issuer=self.issuer)
        except jwt.PyJWTError:
            return None
        return AccessToken(
            token=token,
            client_id=str(claims.get("azp") or claims.get("client_id") or ""),
            scopes=str(claims.get("scope", "")).split(),
            expires_at=claims.get("exp"),
            resource=self.resource,
            subject=claims.get("sub"),
            claims=claims,
        )


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--issuer", required=True, help="the sign-in server, as it names itself")
    p.add_argument("--keys", help="where its signing keys are published (default: Keycloak's address under the issuer)")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=18082)
    p.add_argument("--calls", help="a file that gets one line per tool call")
    a = p.parse_args()
    resource = f"http://{a.host}:{a.port}/mcp"
    keys = a.keys or f"{a.issuer}/protocol/openid-connect/certs"

    server = MCPServer(
        "Desk",
        instructions="The tickets of a help desk. Every answer is for the account that is signed in.",
        token_verifier=SignedByTheIssuer(a.issuer, resource, keys),
        auth=AuthSettings(
            issuer_url=a.issuer,
            resource_server_url=resource,
            required_scopes=[SCOPE],
            validate_token_resource=True,
        ),
    )
    # What each account has open. Nobody sees another account's.
    tickets: dict[str, dict[str, str]] = {}

    def account(tool: str) -> str:
        token = get_access_token()
        name = str((token.claims or {}).get("preferred_username") or token.subject) if token else ""
        if a.calls:
            with open(a.calls, "a", encoding="utf-8") as f:
                f.write(json.dumps({"at": time.time(), "tool": tool, "account": name, "subject": token.subject if token else None}) + "\n")
        return name

    def mine(name: str) -> dict[str, str]:
        return tickets.setdefault(name, {"T-1": f"The printer of {name} is out of paper", "T-2": f"{name} cannot reach the shared drive"})

    @server.tool(title="Who am I", annotations=ToolAnnotations(readOnlyHint=True))
    def whoami() -> dict[str, str]:
        """Says which account this server sees the call come from."""
        return {"account": account("whoami")}

    @server.tool(title="My open tickets", annotations=ToolAnnotations(readOnlyHint=True))
    def list_tickets() -> dict[str, object]:
        """Lists the open tickets of the account that is signed in."""
        name = account("list_tickets")
        return {"account": name, "tickets": [{"id": i, "subject": s} for i, s in sorted(mine(name).items())]}

    @server.tool(title="Close a ticket", annotations=ToolAnnotations(readOnlyHint=False, destructiveHint=True, idempotentHint=True))
    def close_ticket(ticket: str) -> dict[str, object]:
        """Closes one of the open tickets of the account that is signed in. A closed ticket cannot be opened again."""
        name = account("close_ticket")
        if mine(name).pop(ticket, None) is None:
            raise ToolError(f"{name} has no open ticket {ticket}.")
        return {"account": name, "closed": ticket, "open": len(mine(name))}

    server.run(transport="streamable-http", host=a.host, port=a.port)


if __name__ == "__main__":
    main()
