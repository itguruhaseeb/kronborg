"""Calls a gateway filled by scripts/demo.py through the official Python SDK, in both protocol eras.

pip install "mcp>=2.4"; python tests/clients/python_client.py http://127.0.0.1:8080/mcp/support tgk_...
"""

import asyncio
import sys

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.types import ElicitResult

url, key = sys.argv[1:3]
asked = []


async def confirm(_context, params):
    asked.append(params.message)
    return ElicitResult(action="accept", content={"confirm": True})


async def main():
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {key}"}) as http:
        for mode in ("auto", "legacy"):
            async with Client(streamable_http_client(url, http_client=http), mode=mode, elicitation_callback=confirm) as c:
                names = {t.name for t in (await c.list_tools()).tools}
                assert {"orders_getOrder", "orders_refundOrder"} <= names, names
                r = await c.call_tool("orders_getOrder", {"id": 1003})
                assert r.structured_content["id"] == 1003 and not r.is_error
                r = await c.call_tool("orders_getCustomer", {"id": 1})
                assert r.structured_content["card_number"] == "[redacted:financial]"
                asked.clear()
                r = await c.call_tool("orders_refundOrder", {"id": 1003, "body": {"reason": "test"}})
                if mode == "auto":
                    assert len(asked) == 1 and not r.is_error, (asked, r)
                    print("the person was asked:", asked[0].replace("\n", " "))
                else:
                    # Legacy clients cannot be asked over a stateless connection, so the call is refused with a reason.
                    assert r.is_error and "needs a person" in r.content[0].text
                print(f"python {mode}: {c.protocol_version}, {len(names)} tools, ok")


asyncio.run(main())
