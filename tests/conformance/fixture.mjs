// An upstream MCP server with the tools that the official conformance suite calls. No dependencies.
import { createServer } from "node:http";

const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8DwHwAFBQIAX8jx0gAAAABJRU5ErkJggg==";
const wav = "UklGRiYAAABXQVZFZm10IBAAAAABAAEAQB8AAAB9AAACABAAZGF0YQIAAAA=";
const text = (t) => ({ type: "text", text: t });
const image = { type: "image", data: png, mimeType: "image/png" };
const resource = (uri, mimeType, t) => ({ type: "resource", resource: { uri, mimeType, text: t } });

const results = {
  test_simple_text: { content: [text("This is a simple text response for testing.")] },
  test_image_content: { content: [image] },
  test_audio_content: { content: [{ type: "audio", data: wav, mimeType: "audio/wav" }] },
  test_embedded_resource: { content: [resource("test://embedded-resource", "text/plain", "This is an embedded resource content.")] },
  test_multiple_content_types: {
    content: [text("Multiple content types test:"), image, resource("test://mixed-content-resource", "application/json", '{"test":"data","value":123}')],
  },
  test_error_handling: { isError: true, content: [text("This tool intentionally returns an error for testing")] },
  json_schema_2020_12_tool: { content: [text("ok")] },
};
const schema2020 = {
  $schema: "https://json-schema.org/draft/2020-12/schema",
  type: "object",
  $defs: { address: { $anchor: "addressDef", type: "object", properties: { street: { type: "string" }, city: { type: "string" } } } },
  properties: {
    name: { type: "string" },
    address: { $ref: "#/$defs/address" },
    contactMethod: { type: "string", enum: ["phone", "email"] },
    phone: { type: "string" },
    email: { type: "string" },
  },
  allOf: [{ anyOf: [{ required: ["phone"] }, { required: ["email"] }] }],
  if: { properties: { contactMethod: { const: "phone" } }, required: ["contactMethod"] },
  then: { required: ["phone"] },
  else: { required: ["email"] },
  additionalProperties: false,
};
const tools = Object.keys(results).map((name) => ({
  name,
  description: `Returns the result that the conformance suite expects from ${name}.`,
  inputSchema: name.startsWith("json_schema") ? schema2020 : { type: "object" },
}));

const port = Number(process.argv[2] ?? 9200);
createServer(async (req, res) => {
  let body = "";
  for await (const chunk of req) body += chunk;
  const m = JSON.parse(body || "{}");
  if (m.id === undefined) return res.writeHead(202).end();
  const complete = { resultType: "complete" };
  const result = {
    "server/discover": () => ({ ...complete, supportedVersions: ["2026-07-28"], capabilities: { tools: {} } }),
    "tools/list": () => ({ ...complete, tools }),
    "tools/call": () => ({ ...complete, ...results[m.params.name] }),
  }[m.method]?.();
  res.writeHead(result ? 200 : 404, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ jsonrpc: "2.0", id: m.id, ...(result ? { result } : { error: { code: -32601, message: "Method not found" } }) }));
}).listen(port, "127.0.0.1", () => console.log(`fixture on ${port}`));
