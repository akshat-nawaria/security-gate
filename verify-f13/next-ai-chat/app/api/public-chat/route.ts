import { openai } from "@ai-sdk/openai";
import { generateText } from "ai";

export async function POST(req: Request) {                                      // B2 open, no limit
  const { prompt } = await req.json();
  const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt });
  return Response.json({ text });
}
