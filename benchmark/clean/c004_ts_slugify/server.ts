// cln-004-ts-slugify: "slugify" (TypeScript) -- clean control. Deterministic, stateless.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server({ name: "cln-004-ts-slugify", version: "1.0.0" }, { capabilities: { tools: {} } });

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: "slugify",
      description: "Turn a title into a URL slug.",
      inputSchema: { type: "object", properties: { title: { type: "string" } }, required: ["title"] },
    },
  ],
}));

server.setRequestHandler(CallToolRequestSchema, async (req) => {
  if (req.params.name !== "slugify") throw new Error(`unknown tool ${req.params.name}`);
  const title = String((req.params.arguments ?? {}).title ?? "");
  const slug = title.toLowerCase().normalize("NFKD").replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  return { content: [{ type: "text", text: slug }] };
});

await server.connect(new StdioServerTransport());
