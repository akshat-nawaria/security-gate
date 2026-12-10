import { openai } from "@ai-sdk/openai";
import { experimental_createMCPClient, generateText } from "ai";
import { auth } from "@/auth";

export async function POST(req: Request) {                                      // B3 visitor picks the MCP server
  const session = await auth();
  if (!session?.user) return new Response("Unauthorized", { status: 401 });
  const { prompt, mcpUrl } = await req.json();
  const mcp = await experimental_createMCPClient({ transport: { type: "sse", url: mcpUrl } });
  const tools = await mcp.tools();
  const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt, tools, maxOutputTokens: 300 });
  return Response.json({ text });
}
