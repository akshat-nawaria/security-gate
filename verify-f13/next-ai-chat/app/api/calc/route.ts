import { openai } from "@ai-sdk/openai";
import { generateText } from "ai";
import { auth } from "@/auth";

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response("Unauthorized", { status: 401 });
  const { question } = await req.json();
  const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt: question, maxOutputTokens: 100 });
  const value = eval(text);                                                     // B4 model output run as code
  const parsed = JSON.parse(text);                                              // quiet
  return Response.json({ value, parsed });
}
