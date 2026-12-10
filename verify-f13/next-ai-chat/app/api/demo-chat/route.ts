import { openai } from "@ai-sdk/openai";
import { generateText } from "ai";
import { Ratelimit } from "@upstash/ratelimit";
import { Redis } from "@upstash/redis";

const ratelimit = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(5, "1 m") });

export async function POST(req: Request) {                                      // open but limited: quiet
  const ip = req.headers.get("x-forwarded-for") ?? "anon";
  const { success } = await ratelimit.limit(ip);
  if (!success) return new Response("Too many requests", { status: 429 });
  const { prompt } = await req.json();
  const { text } = await generateText({ model: openai("gpt-4o-mini"), prompt, maxOutputTokens: 200 });
  return Response.json({ text });
}
