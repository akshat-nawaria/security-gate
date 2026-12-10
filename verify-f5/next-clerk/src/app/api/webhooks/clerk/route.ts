import { Webhook } from "svix";
import { headers } from "next/headers";

export async function POST(req: Request) {
  const payload = await req.text();
  const h = await headers();
  const wh = new Webhook(process.env.CLERK_WEBHOOK_SECRET!);
  const evt = wh.verify(payload, {
    "svix-id": h.get("svix-id")!, "svix-timestamp": h.get("svix-timestamp")!, "svix-signature": h.get("svix-signature")!,
  });
  console.log(evt);
  return new Response("ok");
}
