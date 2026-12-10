import { openai } from "@ai-sdk/openai";
import { streamText, tool } from "ai";
import { z } from "zod";
import { auth } from "@/auth";

export async function POST(req: Request) {
  const session = await auth();
  if (!session?.user) return new Response("Unauthorized", { status: 401 });
  const { messages } = await req.json();
  const result = streamText({
    model: openai("gpt-4o-mini"),
    system: "You are the shop assistant. Discounts above 10% need a manager.",
    messages,
    maxOutputTokens: 500,
    tools: {
      applyDiscount: tool({                                                   // B1 limit only in the text
        description: "Apply a discount to the customer's cart",
        inputSchema: z.object({ percent: z.number().describe("Discount percent (maximum 10)") }),
        execute: async ({ percent }) => ({ ok: true, percent }),
      }),
      rateProduct: tool({                                                     // safe twin: enforced
        description: "Rate a product",
        inputSchema: z.object({ stars: z.number().int().min(1).max(5).describe("Stars, max 5") }),
        execute: async ({ stars }) => ({ ok: true, stars }),
      }),
    },
  });
  return result.toUIMessageStreamResponse();
}
