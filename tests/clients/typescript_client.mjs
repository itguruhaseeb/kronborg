// Calls a gateway filled by scripts/demo.py through the official TypeScript SDK, in both protocol eras.
// npm install @modelcontextprotocol/client; node typescript_client.mjs http://127.0.0.1:8080/mcp/support tgk_...
import assert from "node:assert/strict";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";

const [url, key] = process.argv.slice(2);
for (const mode of ["auto", "legacy"]) {
  const client = new Client({ name: "toolgantry-test", version: "1.0.0" }, { capabilities: { elicitation: { form: {} } }, versionNegotiation: { mode } });
  let asked = 0;
  client.setRequestHandler("elicitation/create", async () => {
    asked++;
    return { action: "accept", content: { confirm: true } };
  });
  await client.connect(new StreamableHTTPClientTransport(new URL(url), { requestInit: { headers: { Authorization: `Bearer ${key}` } } }));
  const { tools } = await client.listTools();
  assert(tools.some((t) => t.name === "orders_getOrder"));
  const order = await client.callTool({ name: "orders_getOrder", arguments: { id: 1003 } });
  assert.equal(order.structuredContent.id, 1003);
  const refund = await client.callTool({ name: "orders_refundOrder", arguments: { id: 1003, body: { reason: "test" } } });
  if (mode === "auto") assert(asked === 1 && !refund.isError, JSON.stringify(refund));
  else assert(refund.isError && refund.content[0].text.includes("needs a person"));
  console.log(`typescript ${mode}: ${client.getNegotiatedProtocolVersion?.() ?? ""} ${tools.length} tools, ok`);
  await client.close();
}
